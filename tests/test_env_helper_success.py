"""Success receipt: after a delivered read, record only a count and a time."""
import json
import stat

import pytest

import fixture
from fixture import SYNTHETIC, paired  # noqa: F401
from test_env_helper import ENV_CFG, RECEIPT_TIME, assert_secret_free, receipt_path, run, write_config

SUCCESS_NAME = "read-success.json"


def success_path(home):
    return home / "keepassxc" / SUCCESS_NAME


@pytest.mark.platforms("linux")
def test_successful_read_writes_a_count_only_receipt(paired, capsys):
    home, start = paired
    start()
    write_config(home)
    code, out, err = run(capsys, "read", "--home", str(home))
    assert (code, out, err) == (0, f'FIXTURE_API_KEY="{SYNTHETIC}"\n', "")
    path = success_path(home)
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and not path.is_symlink()
    assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
    raw = path.read_bytes()
    assert_secret_free(raw, home)
    body = json.loads(raw)
    assert body == {"version": 1, "count": 1, "time": body["time"]}
    assert RECEIPT_TIME.fullmatch(body["time"])


@pytest.mark.platforms("linux")
def test_no_success_receipt_when_the_output_cannot_be_delivered(paired, capsys, monkeypatch):
    home, start = paired
    start()
    write_config(home)

    class ClosedPipe:
        def write(self, text):
            raise BrokenPipeError

        def flush(self):
            raise BrokenPipeError

    monkeypatch.setattr("sys.stdout", ClosedPipe())
    from hermes_keepassxc.envhelper import main
    assert main(["read", "--home", str(home)]) != 0
    assert not success_path(home).exists()


@pytest.mark.platforms("linux")
def test_receipt_write_failure_never_changes_a_delivered_read(paired, capsys):
    home, start = paired
    start()
    write_config(home)
    success_path(home).mkdir(mode=0o700)  # rename onto a directory fails
    code, out, err = run(capsys, "read", "--home", str(home))
    assert (code, out, err) == (0, f'FIXTURE_API_KEY="{SYNTHETIC}"\n', "")
    assert success_path(home).is_dir()
    assert [p.name for p in (home / "keepassxc").iterdir() if p.name.startswith(".read-")] == []


@pytest.mark.platforms("linux")
def test_failure_keeps_the_last_success_and_status_prints_both(paired, capsys):
    home, start = paired
    server = start()
    write_config(home)
    assert run(capsys, "read", "--home", str(home))[0] == 0
    before = success_path(home).read_bytes()
    server.fault = "locked"
    assert run(capsys, "read", "--home", str(home))[0] == 2
    assert success_path(home).read_bytes() == before and receipt_path(home).is_file()
    server.fault = None
    code, out, err = run(capsys, "status", "--home", str(home))
    success = json.loads(before)
    failure = json.loads(receipt_path(home).read_text())
    assert code == 0
    assert f"last successful read: 1 value(s) delivered at {success['time']}" in out
    assert f"last read failed: locked (exit 2) at {failure['time']}" in out
    assert_secret_free(out + err, home)


@pytest.mark.platforms("linux")
def test_count_is_the_number_of_delivered_values(paired, capsys):
    home, start = paired
    start()
    cfg = {**ENV_CFG, "map": {"A_KEY": {"uuid": fixture.ENTRY, "field": "password"}}}
    write_config(home, cfg)
    assert run(capsys, "read", "--home", str(home))[0] == 0
    assert json.loads(success_path(home).read_text())["count"] == 1


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("action", ["status", "consent"])
def test_only_read_writes_the_success_receipt(paired, capsys, action):
    home, start = paired
    start()
    write_config(home)
    assert run(capsys, action, "--home", str(home))[0] == 0
    assert not success_path(home).exists()


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("plant", ["symlink", "extra", "loose", "count"])
def test_unsafe_success_receipt_is_not_echoed(paired, capsys, plant):
    home, start = paired
    server = start()
    write_config(home)
    path = success_path(home)
    secret = f'{{"password":"{SYNTHETIC}","home":"{home}"}}'
    if plant == "symlink":
        target = home / "leaked.json"
        target.write_text(secret)
        path.symlink_to(target)
    elif plant == "extra":
        path.write_text(secret)
        path.chmod(0o600)
    elif plant == "loose":
        path.write_text(secret)
        path.chmod(0o644)
    else:
        path.write_text('{"version":1,"count":true,"time":"2026-10-25T00:00:00Z"}')
        path.chmod(0o600)
    code, out, err = run(capsys, "status", "--home", str(home))
    assert code == 2 and out == ""
    assert_secret_free(err, home)
    assert server.actions == []
