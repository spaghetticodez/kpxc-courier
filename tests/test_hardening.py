"""Adversarial regression cases for scoped configuration and private state."""
import copy
import os

import pytest

from fixture import ASSOCIATION, CFG, GROUP, paired, read_map  # noqa: F401
from hermes_keepassxc import state
from hermes_keepassxc.errors import KeePassError


@pytest.mark.parametrize("failed_call", [1, 2, 3])
def test_state_fsync_failure_is_sanitized_and_rolls_back(tmp_path, monkeypatch, failed_call):
    home = tmp_path / "home"
    home.mkdir()
    original = os.fsync
    calls = 0

    def fsync(fd):
        nonlocal calls
        calls += 1
        if calls == failed_call:
            raise OSError("synthetic-sensitive-error")
        return original(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    with pytest.raises(KeePassError) as error:
        state.save(home, ASSOCIATION)
    assert "synthetic-sensitive-error" not in str(error.value)
    assert list((home / "keepassxc").iterdir()) == []


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("fault", ["key_length", "nonce_length", "duplicate_json", "slow_drip"])
def test_additional_wire_failures(paired, fault):
    import time
    home, start = paired
    start(fault)
    begin = time.monotonic()
    with pytest.raises(KeePassError):
        read_map(home, {**CFG, "timeout_seconds": .15})
    assert time.monotonic() - begin < 1


@pytest.mark.platforms("linux")
def test_multiple_mappings_are_all_or_none(paired):
    home, start = paired
    server = start("second_empty")
    cfg = copy.deepcopy(CFG)
    cfg["map"]["SECOND_API_KEY"] = {"uuid": "e" * 32, "url": "https://" + "e" * 32 + ".hermes.invalid/", "field": "password"}
    with pytest.raises(KeePassError) as error:
        read_map(home, cfg)
    assert error.value.category == "scope"  # no partial result exists to return
    assert server.actions.count("get-logins") == 2


@pytest.mark.platforms("linux")
def test_coalesced_json_retains_next_frame():
    import socket
    from hermes_keepassxc.protocol import Client
    left, right = socket.socketpair()
    with left, right:
        client = Client(.5)
        client.sock = left
        right.sendall(b'{"first":1}{"second":2}')
        assert client.exchange({"request": 1}) == {"first": 1}
        assert client.exchange({"request": 2}) == {"second": 2}
        client.close()


@pytest.mark.parametrize("fault", ["depth", "nodes", "duplicate_uuid", "missing"])
def test_group_tree_limits(fault):
    from hermes_keepassxc.config import validate_groups
    node = {"uuid": GROUP, "name": "Dedicated", "children": []}
    nodes = [node]
    if fault == "depth":
        for index in range(34):
            nodes = [{"uuid": f"{index:032x}", "name": "Nested", "children": nodes}]
    elif fault == "nodes":
        nodes += [{"uuid": f"{index:032x}", "name": "Other", "children": []} for index in range(4096)]
    elif fault == "duplicate_uuid":
        nodes.append(dict(node))
    else:
        nodes = []
    with pytest.raises(KeePassError):
        validate_groups({"groups": {"groups": nodes}}, CFG)


def test_missing_dependency_and_unsupported_platform(monkeypatch):
    import builtins
    from hermes_keepassxc.protocol import Client, socket_path
    original = builtins.__import__
    def importing(name, *args, **kwargs):
        if name.startswith("nacl"):
            raise ImportError("synthetic-sensitive-error")
        return original(name, *args, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(builtins, "__import__", importing)
        with pytest.raises(KeePassError) as exc:
            with Client():
                pass
        assert exc.value.category == "dependency"
        assert "synthetic-sensitive-error" not in str(exc.value)
    monkeypatch.setattr("hermes_keepassxc.protocol.sys.platform", "darwin")
    with pytest.raises(KeePassError) as exc:
        socket_path()
    assert exc.value.category == "platform"


@pytest.mark.platforms("linux")
def test_unsafe_runtime_and_state_ownership(tmp_path, monkeypatch):
    from hermes_keepassxc.protocol import socket_path
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(runtime)
    with pytest.raises(KeePassError):
        socket_path(str(link))
    runtime.chmod(0o777)
    with pytest.raises(KeePassError):
        socket_path(str(runtime))
    home = tmp_path / "home"
    home.mkdir()
    state.save(home, ASSOCIATION)
    real_fstat = os.fstat
    def fstat(fd):
        info = list(real_fstat(fd))
        info[4] = os.getuid() + 1
        return os.stat_result(info)
    monkeypatch.setattr(os, "fstat", fstat)
    with pytest.raises(KeePassError):
        state.load(home)


@pytest.mark.parametrize("bad_version", [True, 1.0, "1", None])
def test_state_validate_rejects_non_int_version(tmp_path, bad_version):
    home = tmp_path / "home"
    home.mkdir()
    value = {**ASSOCIATION, "version": bad_version, "home": str(home.resolve())}
    with pytest.raises(KeePassError):
        state.validate(value, home)


@pytest.mark.platforms("linux")
def test_directory_swap_before_publication_fails_closed(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    original = os.fsync
    moved = home / "moved"
    def fsync(fd):
        if not moved.exists():
            (home / "keepassxc").rename(moved)
            (home / "keepassxc").mkdir(mode=0o700)
        return original(fd)
    monkeypatch.setattr(os, "fsync", fsync)
    with pytest.raises(KeePassError):
        state.save(home, ASSOCIATION)
    assert list(moved.iterdir()) == []
    assert list((home / "keepassxc").iterdir()) == []


@pytest.mark.platforms("linux")
def test_unlink_failure_does_not_leak_raw_error(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    original = os.unlink
    failed = False
    def unlink(name, **kwargs):
        nonlocal failed
        if name.startswith(".association-") and not failed:
            failed = True
            raise OSError("synthetic-sensitive-error")
        return original(name, **kwargs)
    monkeypatch.setattr(os, "unlink", unlink)
    with pytest.raises(KeePassError) as exc:
        state.save(home, ASSOCIATION)
    assert "synthetic-sensitive-error" not in str(exc.value)
    assert list((home / "keepassxc").iterdir()) == []


@pytest.mark.platforms("linux")
def test_remove_refuses_concurrently_replaced_state(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    state.save(home, ASSOCIATION)
    original = state.read_at
    def read_at(*args):
        result = original(*args)
        path = home / "keepassxc" / "association.json"
        path.rename(path.with_name("old.json"))
        path.write_text("unrelated replacement", encoding="utf-8")
        return result
    monkeypatch.setattr(state, "read_at", read_at)
    with pytest.raises(KeePassError):
        state.remove(home)
    assert (home / "keepassxc" / "association.json").read_text() == "unrelated replacement"
