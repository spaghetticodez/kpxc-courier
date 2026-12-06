"""The helper's reader over a real encrypted AF_UNIX socket against the synthetic server; never a live vault."""
import shutil
import time

import pytest

from fixture import ASSOCIATION, CFG, ENTRY, LOOKUP, SYNTHETIC, paired, read_map  # noqa: F401
from hermes_keepassxc import state
from hermes_keepassxc.config import settings
from hermes_keepassxc.errors import MESSAGES, KeePassError
from hermes_keepassxc.service import associate, health

ORDER = ["change-public-keys", "get-databasehash", "test-associate", "get-database-groups", "get-logins"]


@pytest.mark.platforms("linux")
def test_real_socket_fresh_scoped_read(paired):
    home, start = paired
    server = start()
    assert read_map(home, CFG) == {ENTRY: SYNTHETIC}
    assert server.actions == ORDER
    assert read_map(home, CFG) == {ENTRY: SYNTHETIC}
    assert server.actions == ORDER * 2  # every read is fresh: no cache, a new key exchange each time


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("fault", ["hash", "id", "group_duplicate", "group_uuid", "group_wrapper", "entry_uuid",
                                   "entry_group", "empty", "extra", "locked", "revoked", "plain", "inner_nonce",
                                   "success", "mac", "nonce", "action", "base64", "oversize", "utf8", "eof"])
def test_failure_is_atomic_and_sanitized(paired, fault):
    home, start = paired
    server = start(fault)
    with pytest.raises(KeePassError) as error:
        read_map(home, CFG)
    assert str(error.value) == MESSAGES[error.value.category]  # fixed text only
    assert SYNTHETIC not in str(error.value) and ASSOCIATION["key"] not in str(error.value)
    if fault in ("hash", "id", "group_duplicate", "group_uuid", "group_wrapper"):
        assert "get-logins" not in server.actions


@pytest.mark.platforms("linux")
def test_absolute_timeout_and_missing_socket(paired):
    home, start = paired
    with pytest.raises(KeePassError) as error:
        read_map(home, CFG)
    assert error.value.category == "unavailable"
    start("timeout")
    begin = time.monotonic()
    with pytest.raises(KeePassError) as error:
        read_map(home, {**CFG, "timeout_seconds": .1})
    assert error.value.category == "timeout"
    assert time.monotonic() - begin < 2


@pytest.mark.parametrize("change", [
    {"enabled": "true"}, {"group": ""}, {"group_uuid": None}, {"timeout_seconds": float("nan")},
    {"timeout_seconds": True}, {"map": {}},
    {"map": {"BAD-NAME": {"uuid": ENTRY, "url": LOOKUP, "field": "password"}}},
    {"map": {"FIXTURE_API_KEY": {"uuid": ENTRY, "url": "https://personal.example.invalid/", "field": "password"}}},
    {"map": {"A": {"uuid": ENTRY, "url": LOOKUP, "field": "password"},
             "B": {"uuid": ENTRY, "url": LOOKUP, "field": "password"}}},
    {"map": {"FIXTURE_API_KEY": {"uuid": ENTRY, "field": "username"}}},
])
def test_config_fails_before_io(change):
    with pytest.raises(KeePassError) as error:
        settings({**CFG, **change})
    assert error.value.category == "config"


def test_state_permissions_copy_symlink_and_exclusive_save(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    state.save(a, ASSOCIATION)
    assert state.load(a)["id"] == ASSOCIATION["id"]
    assert (a / "keepassxc").stat().st_mode & 0o777 == 0o700
    assert (a / "keepassxc" / "association.json").stat().st_mode & 0o777 == 0o600
    with pytest.raises(KeePassError):
        state.save(a, ASSOCIATION)
    shutil.copytree(a / "keepassxc", b / "keepassxc")
    with pytest.raises(KeePassError):
        state.load(b)
    path = a / "keepassxc" / "association.json"
    path.chmod(0o644)
    with pytest.raises(KeePassError):
        state.load(a)
    path.chmod(0o600)
    state.remove(a)
    path.symlink_to(b / "keepassxc" / "association.json")
    with pytest.raises(KeePassError):
        state.load(a)


@pytest.mark.platforms("linux")
def test_human_association_health_and_remove(paired):
    home, start = paired
    start()
    state.remove(home)
    associate(home, 1)
    assert health(home)
    state.remove(home)
    with pytest.raises(KeePassError):
        state.load(home)

