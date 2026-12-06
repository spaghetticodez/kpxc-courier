"""`associate --replace`: verify a new association for the same database before replacing the old one."""
import json
import stat

import pytest

from fixture import ASSOCIATION, SYNTHETIC, paired  # noqa: F401
from test_env_helper import run, write_config
from hermes_keepassxc import state

ROTATE = ["change-public-keys", "get-databasehash", "associate", "test-associate"]


def association_bytes(home):
    return (home / "keepassxc" / "association.json").read_bytes()


def assert_clean(out, err, home, *keys):
    text = out + err
    assert SYNTHETIC not in text and ASSOCIATION["id"] not in text
    for key in keys:
        assert key not in text


@pytest.mark.platforms("linux")
def test_replace_with_a_new_name_swaps_after_verification(paired, capsys):
    home, start = paired
    server = start()
    server.associate_id = "hermes-rotated"
    write_config(home)
    code, out, err = run(capsys, "associate", "--replace", "--home", str(home))
    assert code == 0 and server.actions == ROTATE
    new = state.load(home)
    assert new["id"] == "hermes-rotated" and new["hash"] == ASSOCIATION["hash"]
    assert new["key"] != ASSOCIATION["key"] and server.known["hermes-rotated"] == new["key"]
    assert "Remove the previous Hermes key" in out
    assert_clean(out, err, home, new["key"], ASSOCIATION["key"], "hermes-rotated")
    path = home / "keepassxc" / "association.json"
    info = path.lstat()
    assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
    assert [p.name for p in (home / "keepassxc").iterdir() if p.name.startswith(".association")] == []
    # The next read authenticates with the new pair.
    code, out, _ = run(capsys, "read", "--home", str(home))
    assert code == 0 and out == f'FIXTURE_API_KEY="{SYNTHETIC}"\n'
    assert server.payloads[-1]["keys"] == [{"id": "hermes-rotated", "key": new["key"]}]


@pytest.mark.platforms("linux")
def test_replace_reusing_the_old_name_says_nothing_is_left_to_remove(paired, capsys):
    home, start = paired
    start()  # associate_id defaults to the old name: KeePassXC overwrites that pair
    write_config(home)
    code, out, err = run(capsys, "associate", "--replace", "--home", str(home))
    assert code == 0
    assert "Remove the previous" not in out and "nothing to remove" in out
    assert state.load(home)["key"] != ASSOCIATION["key"]


@pytest.mark.platforms("linux")
def test_other_active_database_is_refused_before_any_dialog(paired, capsys):
    home, start = paired
    server = start()
    server.database_hash = "personal-vault-hash"
    before = association_bytes(home)
    code, out, err = run(capsys, "associate", "--replace", "--home", str(home))
    assert code == 2 and out == ""
    assert "associate" not in server.actions[2:] and server.actions == ROTATE[:2]
    assert association_bytes(home) == before
    assert_clean(out, err, home)


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("change", ["database_switched", "denied", "not_stored", "concurrent_change"])
def test_failed_rotation_keeps_the_old_association(paired, capsys, change):
    home, start = paired
    server = start("forget_new" if change == "not_stored" else None)
    server.associate_id = "hermes-rotated"
    before = association_bytes(home)
    planted = {**json.loads(before), "id": "concurrent-pairing"}
    if change == "database_switched":
        server.associate_hash = "personal-vault-hash"
    elif change == "denied":
        server.fault = "deny_associate"
    elif change == "concurrent_change":
        def swap():
            path = home / "keepassxc" / "association.json"
            path.unlink()
            path.write_text(json.dumps(planted))
            path.chmod(0o600)
        server.on_associate = swap
    code, out, err = run(capsys, "associate", "--replace", "--home", str(home))
    assert code == 2 and out == ""
    assert_clean(out, err, home)
    if change == "concurrent_change":
        assert json.loads(association_bytes(home)) == planted  # never clobber someone else's write
    else:
        assert association_bytes(home) == before
    assert [p.name for p in (home / "keepassxc").iterdir() if p.name.startswith(".association")] == []


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("change", ["missing", "loose"])
def test_replace_needs_a_safe_existing_association_and_does_no_io_otherwise(paired, capsys, change):
    home, start = paired
    server = start()
    path = home / "keepassxc" / "association.json"
    if change == "missing":
        state.remove(home)
    else:
        path.chmod(0o644)
    code, out, _ = run(capsys, "associate", "--replace", "--home", str(home))
    assert code == 2 and out == "" and server.actions == []


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("action", ["read", "status", "consent", "remove"])
def test_replace_flag_is_only_for_associate(paired, capsys, action):
    home, start = paired
    server = start()
    write_config(home)
    with pytest.raises(SystemExit) as exc:
        run(capsys, action, "--replace", "--home", str(home))
    assert exc.value.code == 2 and server.actions == []


@pytest.mark.platforms("linux")
def test_plain_associate_still_refuses_to_overwrite(paired, capsys):
    home, start = paired
    server = start()
    before = association_bytes(home)
    code, out, _ = run(capsys, "associate", "--home", str(home))
    assert code == 2 and out == "" and server.actions == []
    assert association_bytes(home) == before
