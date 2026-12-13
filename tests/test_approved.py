"""Local entry approval gate; only synthetic profiles and the encrypted socket fixture."""
import fcntl
import json
import os
import stat
import subprocess
import sys

import pytest

from fixture import ENTRY, HELPER, SYNTHETIC, paired  # noqa: F401
from test_env_helper import ENV_CFG, RECEIPT_TIME, assert_secret_free, receipt_path, run, write_config

pytestmark = pytest.mark.platforms("linux")
OTHER = "e" * 32
ENTRIES = {"SECOND_API_KEY": {"uuid": OTHER, "field": "password"},
           "FIXTURE_API_KEY": {"uuid": ENTRY, "field": "password"}}
TWO = {**ENV_CFG, "map": ENTRIES}


def approved_path(home):
    return home / "keepassxc" / "approved.json"


@pytest.mark.parametrize("action", ["consent", "read"])
def test_success_records_only_validated_uuids_and_time(paired, capsys, action):
    home, start = paired
    start()
    write_config(home, TWO)
    code, out, err = run(capsys, action, "--home", str(home))
    assert code == 0
    if action == "consent":
        assert_secret_free(out + err, home)
    else:
        assert out.count(SYNTHETIC) == 2  # existing 0.3.x homes still work on first use
    path = approved_path(home)
    assert path.is_file()
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
    raw = path.read_bytes()
    assert_secret_free(raw, home)
    body = json.loads(raw)
    assert body == {"version": 1, "uuids": sorted([ENTRY, OTHER]), "time": body["time"]}
    assert RECEIPT_TIME.fullmatch(body["time"])


@pytest.mark.parametrize("action", ["consent", "read"])
def test_partial_fetch_never_marks_any_entry_approved(paired, capsys, action):
    home, start = paired
    server = start("second_empty")
    write_config(home, {**TWO, "map": dict(reversed(ENTRIES.items()))})
    code, out, err = run(capsys, action, "--home", str(home))
    assert code == 2 and not out
    assert_secret_free(err, home)
    assert not approved_path(home).exists()
    assert server.actions.count("get-logins") == 2


def assert_blocked(home, server, capsys):
    before = list(server.actions)
    code, out, err = run(capsys, "read", "--home", str(home))
    assert server.actions == before
    assert code == 2 and not out and "consent" in err
    assert_secret_free(err, home)
    raw = receipt_path(home).read_bytes()
    assert_secret_free(raw, home)
    assert json.loads(raw)["category"] == "unapproved"


def test_added_entry_blocks_whole_read_until_consent(paired, capsys):
    home, start = paired
    server = start()
    write_config(home)
    assert run(capsys, "consent", "--home", str(home))[0] == 0
    write_config(home, TWO)
    assert_blocked(home, server, capsys)
    server.fault = "locked"
    assert run(capsys, "consent", "--home", str(home))[0] == 2
    assert json.loads(approved_path(home).read_bytes())["uuids"] == [ENTRY]
    server.fault = None
    assert_blocked(home, server, capsys)
    assert run(capsys, "consent", "--home", str(home))[0] == 0
    code, out, _ = run(capsys, "read", "--home", str(home))
    assert code == 0 and out.count(SYNTHETIC) == 2 and not receipt_path(home).exists()


@pytest.mark.parametrize("plant", ["symlink", "hardlink", "loose", "large", "uppercase", "unsorted", "empty",
                                   "duplicate", "extra", "version", "time", "calendar", "bad_type", "invalid_json",
                                   "directory"])
def test_untrusted_record_is_not_a_legacy_home(paired, capsys, plant):
    home, start = paired
    server = start()
    write_config(home)
    path = approved_path(home)
    body = {"version": 1, "time": "2026-12-13T00:00:00Z", "uuids": [ENTRY]}
    body.update({"uppercase": {"uuids": [ENTRY.upper()]}, "unsorted": {"uuids": [OTHER, ENTRY]},
                 "duplicate": {"uuids": [ENTRY, ENTRY]}, "empty": {"uuids": []}, "bad_type": {"uuids": [{}]},
                 "extra": {"extra": SYNTHETIC}, "version": {"version": True}, "time": {"time": "invalid"},
                 "calendar": {"time": "2026-02-31T12:00:00Z"}}.get(plant, {}))
    if plant == "directory":
        path.mkdir()
    else:
        path.write_text("{" if plant == "invalid_json" else json.dumps(body) + (" " * 2048 if plant == "large" else ""))
        path.chmod(0o644 if plant == "loose" else 0o600)
        if plant == "symlink":
            path.symlink_to(path.rename(home / "target"))
        elif plant == "hardlink":
            os.link(path, home / "alias")
    assert_blocked(home, server, capsys)


def test_fifo_approval_is_rejected_without_waiting_for_a_writer(paired):
    home, start = paired
    server = start()
    write_config(home)
    os.mkfifo(approved_path(home), 0o600)
    result = subprocess.run([sys.executable, "-I", "-B", str(HELPER), "read", "--home", str(home)],
                            capture_output=True, timeout=5)
    assert result.returncode == 2 and not result.stdout and b"consent" in result.stderr
    assert not server.actions


def test_full_size_approval_is_readable(paired, capsys):
    home, start = paired
    start()
    write_config(home)
    path = approved_path(home)
    path.write_text(json.dumps({"version": 1, "time": "2026-12-13T00:00:00Z",
                                "uuids": [f"{i:032x}" for i in range(31)] + [ENTRY]}))
    path.chmod(0o600)
    assert run(capsys, "read", "--home", str(home))[0] == 0
    assert json.loads(path.read_bytes())["uuids"] == [ENTRY]


@pytest.mark.parametrize("unsafe", [True, False])
def test_status_distinguishes_unapproved_from_unsafe_without_entry_lookups(paired, capsys, unsafe):
    home, start = paired
    server = start()
    write_config(home)
    assert run(capsys, "consent", "--home", str(home))[0] == 0
    if unsafe:
        approved_path(home).chmod(0o644)
    write_config(home, TWO)
    code, out, err = run(capsys, "status", "--home", str(home))
    assert code == 0 and "group verified" in out and "consent" in out
    assert server.actions.count("get-logins") == 1
    assert str(home) not in out + err and SYNTHETIC not in out + err
    if unsafe:
        assert "approval record is unsafe" in out
    else:
        assert "SECOND_API_KEY is mapped but not approved" in out
        assert "FIXTURE_API_KEY is mapped but not approved" not in out
    assert run(capsys, "consent", "--home", str(home))[0] == 0
    assert run(capsys, "read", "--home", str(home))[0] == 0


@pytest.mark.parametrize("name,fields", [("read-success.json", {"count": 1}),
                                         ("read-failure.json", {"category": "locked", "exit": 2})])
def test_impossible_receipt_dates_are_not_reported(paired, capsys, name, fields):
    home, start = paired
    server = start()
    write_config(home)
    path = home / "keepassxc" / name
    path.write_text(json.dumps({"version": 1, "time": "2026-02-31T12:00:00Z", **fields}))
    path.chmod(0o600)
    code, out, err = run(capsys, "status", "--home", str(home))
    assert code == 2 and not out and not server.actions
    assert_secret_free(err, home)


def test_bad_failure_category_is_a_state_error_not_an_exception(paired, capsys):
    home, start = paired
    server = start()
    write_config(home)
    path = receipt_path(home)
    path.write_text(json.dumps({"version": 1, "time": "2026-12-13T00:00:00Z", "exit": 2, "category": [SYNTHETIC]}))
    path.chmod(0o600)
    code, out, err = run(capsys, "status", "--home", str(home))
    assert code == 2 and not out and not server.actions
    assert_secret_free(err, home)


@pytest.mark.parametrize("action", ["read", "consent"])
def test_missing_record_after_migration_needs_explicit_consent(paired, capsys, action):
    home, start = paired
    server = start()
    write_config(home)
    assert run(capsys, action, "--home", str(home))[0] == 0
    approved_path(home).unlink()
    assert_blocked(home, server, capsys)
    assert run(capsys, "consent", "--home", str(home))[0] == 0
    assert run(capsys, "read", "--home", str(home))[0] == 0


@pytest.mark.parametrize("previous", [False, True])
def test_new_pairing_cannot_reuse_previous_approval_or_bootstrap_as_legacy(paired, capsys, previous):
    home, start = paired
    server = start()
    write_config(home)
    if previous:
        assert run(capsys, "consent", "--home", str(home))[0] == 0
    assert run(capsys, "remove", "--home", str(home))[0] == 0
    assert run(capsys, "associate", "--home", str(home))[0] == 0
    assert_blocked(home, server, capsys)
    assert run(capsys, "consent", "--home", str(home))[0] == 0
    assert run(capsys, "read", "--home", str(home))[0] == 0


def test_same_database_rotation_keeps_only_the_previous_approved_set(paired, capsys):
    home, start = paired
    server = start()
    write_config(home)
    assert run(capsys, "consent", "--home", str(home))[0] == 0
    assert run(capsys, "associate", "--replace", "--home", str(home))[0] == 0
    assert run(capsys, "read", "--home", str(home))[0] == 0
    write_config(home, TWO)
    assert_blocked(home, server, capsys)


def test_removed_entry_is_not_reapproved_on_readd(paired, capsys):
    home, start = paired
    server = start()
    write_config(home, TWO)
    assert run(capsys, "consent", "--home", str(home))[0] == 0
    write_config(home)
    assert run(capsys, "read", "--home", str(home))[0] == 0
    write_config(home, TWO)
    assert_blocked(home, server, capsys)


@pytest.mark.parametrize("failure", ["locked", "write"])
def test_smaller_map_retires_old_approval_even_if_refresh_fails(paired, capsys, monkeypatch, failure):
    home, start = paired
    server = start()
    write_config(home, TWO)
    assert run(capsys, "consent", "--home", str(home))[0] == 0
    write_config(home)
    before = list(server.actions)
    rename = os.rename

    def interrupt(src, dst, **kwargs):
        if dst == "approved.json":
            raise OSError("synthetic write failure")
        return rename(src, dst, **kwargs)

    if failure == "write":
        monkeypatch.setattr(os, "rename", interrupt)
    else:
        server.fault = "locked"
    code, out, err = run(capsys, "read", "--home", str(home))
    assert code == 2 and not out
    assert_secret_free(err, home)
    if failure == "write":
        assert server.actions == before
    server.fault = None
    write_config(home, TWO)
    assert_blocked(home, server, capsys)


def test_interrupted_migration_preserves_delivery_but_does_not_repeat_bootstrap(paired, capsys, monkeypatch):
    home, start = paired
    server = start()
    write_config(home)
    rename = os.rename

    def interrupt(src, dst, **kwargs):
        if dst == "approved.json":
            raise OSError("synthetic write failure")
        return rename(src, dst, **kwargs)

    monkeypatch.setattr(os, "rename", interrupt)
    code, out, err = run(capsys, "read", "--home", str(home))
    assert code == 0 and SYNTHETIC in out and not err
    assert not list(approved_path(home).parent.glob(".approved-*"))
    assert_blocked(home, server, capsys)
    code, out, err = run(capsys, "consent", "--home", str(home))
    assert code == 2 and not out
    assert_secret_free(err, home)


@pytest.mark.parametrize("action", ["consent", "read", "remove", "associate"])
def test_pending_writer_prevents_concurrent_changes_without_waiting(paired, action):
    home, start = paired
    server = start()
    write_config(home)
    fd = os.open(home / "keepassxc", os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        proc = subprocess.run([sys.executable, "-I", "-B", str(HELPER), action, "--home", str(home)],
                              capture_output=True, timeout=5)
    finally:
        os.close(fd)
    assert proc.returncode == 2 and not proc.stdout and not server.actions
    assert b"busy" in proc.stderr and b"retry" in proc.stderr
    if action == "read":
        assert json.loads(receipt_path(home).read_bytes())["category"] == "busy"
    assert (home / "keepassxc" / "association.json").exists()
    assert not approved_path(home).exists()
