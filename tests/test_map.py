"""Mapping commands in a disposable profile with synthetic entries only."""
import fcntl
import json
import os
import stat
import subprocess
import sys

import pytest

from fixture import ENTRY, GROUP, HELPER, SYNTHETIC, paired  # noqa: F401
from test_env_helper import ENV_CFG, run, write_config

pytestmark = pytest.mark.platforms("linux")
OTHER = "e" * 32
FIRST = ("--name=FIXTURE_API_KEY", f"--uuid={ENTRY}", "--group=Dedicated")
SECOND = ("--name=SECOND_API_KEY", f"--uuid={OTHER}")
TWO = {**ENV_CFG, "map": {"FIXTURE_API_KEY": {"uuid": ENTRY, "field": "password"},
                         "SECOND_API_KEY": {"uuid": OTHER, "field": "password"}}}


def command(home, capsys, action, *options):
    code, out, err = run(capsys, action, *options, "--home", str(home))
    assert SYNTHETIC not in out + err and str(home) not in out + err
    return code, out, err


def test_list_distinguishes_legacy_approved_and_pending_without_io(paired, capsys):
    home, start = paired
    server = start()
    write_config(home)
    code, out, _ = command(home, capsys, "map-list")
    assert code == 0 and f"group: Dedicated ({GROUP})" in out
    assert f"FIXTURE_API_KEY  {ENTRY}  approval not recorded" in out and not server.actions
    assert command(home, capsys, "consent")[0] == 0
    before = list(server.actions)
    write_config(home, TWO)
    code, out, _ = command(home, capsys, "map-list")
    assert code == 0 and f"FIXTURE_API_KEY  {ENTRY}  approved" in out
    assert f"SECOND_API_KEY  {OTHER}  not approved yet" in out and server.actions == before
    assert not list((home / "keepassxc").glob("read-*.json"))


def private_json(home, name):
    path = home / "keepassxc" / name
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
    raw = path.read_text()
    assert SYNTHETIC not in raw
    return json.loads(raw)


def test_add_resolves_group_and_confirms_before_writing(paired, capsys, monkeypatch):
    from hermes_keepassxc import service
    home, start = paired
    server = start()
    real, budgets = service.Client, []
    monkeypatch.setattr(service, "Client", lambda budget: budgets.append(budget) or real(budget))
    code, out, err = command(home, capsys, "map-add", *FIRST)
    assert code == 0 and "approved" in out and "Remember" in err
    assert server.actions.count("get-logins") == 1 and budgets[-1] == 120
    assert private_json(home, "env.json") == {k: v for k, v in ENV_CFG.items() if k != "timeout_seconds"}
    assert private_json(home, "approved.json")["uuids"] == [ENTRY]
    assert (home / "keepassxc/approval-required").read_bytes() == b""
    assert not list((home / "keepassxc").glob("read-*.json"))
    assert run(capsys, "read", "--home", str(home))[0] == 0


@pytest.mark.parametrize("group,fault", [("Dedicated", "group_duplicate"), ("Missing", None),
                                          ("Dedicated", "group_wrapper"), ("Dedicated", "hash")])
def test_first_add_requires_exact_authenticated_group(paired, capsys, group, fault):
    home, start = paired
    server = start(fault)
    code, out, err = command(home, capsys, "map-add", *FIRST[:2], f"--group={group}")
    assert code == 2 and not out and "get-logins" not in server.actions
    if fault in (None, "group_duplicate"):
        assert "exactly one" in err
    assert not (home / "keepassxc/env.json").exists()


def test_first_add_requires_group_before_socket_io(paired, capsys):
    home, start = paired
    server = start()
    code, out, err = command(home, capsys, "map-add", *FIRST[:2])
    assert code == 2 and not out and "--group" in err and not server.actions


def test_add_keeps_settings_and_normalizes_pasted_uuid(paired, capsys):
    home, start = paired
    server = start()
    write_config(home)
    code, _, _ = command(home, capsys, "map-add", SECOND[0], "--uuid=EEEEEEEE-EEEE-EEEE-EEEE-EEEEEEEEEEEE")
    assert code == 0 and server.actions.count("get-logins") == 2
    assert private_json(home, "env.json") == TWO
    assert private_json(home, "approved.json")["uuids"] == sorted([ENTRY, OTHER])


@pytest.mark.parametrize("options", [(FIRST[0], SECOND[1]), (SECOND[0], FIRST[1]), ("--name=1BAD", SECOND[1]),
                                      (SECOND[0], "--uuid=oops"), (SECOND[0], "--uuid=-" + OTHER),
                                      (*SECOND, "--group=Other"), ("--name=BAD\n", SECOND[1])])
def test_invalid_add_never_opens_socket_or_edits_files(paired, capsys, options):
    home, start = paired
    server = start()
    path = write_config(home)
    before = path.read_bytes()
    code, out, _ = command(home, capsys, "map-add", *options)
    assert code == 2 and not out and path.read_bytes() == before and not server.actions
    assert not list(path.parent.glob("read-*.json"))


@pytest.mark.parametrize("fault", ["locked", "second_empty", "entry_wrong_group", "revoked", "timeout"])
def test_failed_consent_keeps_working_map_and_approvals(paired, capsys, monkeypatch, fault):
    from hermes_keepassxc import envhelper
    from hermes_keepassxc.errors import KeePassError
    home, start = paired
    server = start()
    path = write_config(home)
    assert command(home, capsys, "consent")[0] == 0
    approved = path.parent / "approved.json"
    before = path.read_bytes(), approved.read_bytes()

    def timeout(*args, **kwargs):
        raise KeePassError("timeout")

    with monkeypatch.context() as patch:
        if fault == "timeout":
            patch.setattr(envhelper, "fetch", timeout)
        else:
            server.fault = fault
        code, out, _ = command(home, capsys, "map-add", *SECOND)
    assert code == 2 and not out and before == (path.read_bytes(), approved.read_bytes())
    server.fault = None
    assert not list(path.parent.glob("read-*.json"))
    assert run(capsys, "read", "--home", str(home))[0] == 0


@pytest.mark.parametrize("first", [True, False])
def test_280_requires_new_url_confirmation_for_every_add(paired, capsys, first):
    home, start = paired
    server = start()
    server.version = "2.8.0"
    options = FIRST if first else SECOND
    if not first:
        write_config(home, {**ENV_CFG, "entries_have_urls": True})
    server.urlless.add(ENTRY if first else OTHER)
    code, out, err = command(home, capsys, "map-add", *options)
    assert code == 2 and not out and "URL" in err and "get-logins" not in server.actions and not server.crashed
    assert "--entries-have-urls" in err
    server.urlless.clear()
    assert command(home, capsys, "map-add", *options, "--entries-have-urls")[0] == 0
    assert private_json(home, "env.json")["entries_have_urls"] is True


@pytest.mark.parametrize("legacy", [False, True])
def test_deferred_add_blocks_all_reads_until_consent(paired, capsys, legacy):
    home, start = paired
    server = start()
    write_config(home, {**ENV_CFG, "entries_have_urls": True})
    if not legacy:
        assert command(home, capsys, "consent")[0] == 0
    before = list(server.actions)
    code, out, _ = command(home, capsys, "map-add", *SECOND, "--no-consent")
    assert code == 0 and "consent" in out and "no keys" in out
    assert not private_json(home, "env.json").get("entries_have_urls")
    assert command(home, capsys, "read")[0] == 2 and server.actions == before
    assert command(home, capsys, "consent")[0] == 0
    assert private_json(home, "approved.json")["uuids"] == sorted([ENTRY, OTHER])


def test_deferred_first_add_only_resolves_group_and_cannot_bootstrap(paired, capsys):
    home, start = paired
    server = start()
    server.version = "2.8.0"
    assert command(home, capsys, "map-add", *FIRST, "--no-consent", "--entries-have-urls")[0] == 0
    before = list(server.actions)
    assert "get-database-groups" in before and "get-logins" not in before
    assert command(home, capsys, "read")[0] == 2 and server.actions == before
    assert command(home, capsys, "consent")[0] == 0


def test_deferred_add_without_url_statement_explains_280_recovery(paired, capsys):
    home, start = paired
    server = start()
    server.version = "2.8.0"
    code, out, _ = command(home, capsys, "map-add", *FIRST, "--no-consent")
    assert code == 0 and "2.8.0" in out and "entries_have_urls" in out
    assert command(home, capsys, "consent")[0] == 2 and "get-logins" not in server.actions


def test_remove_retires_approval_offline_and_refuses_last_or_unknown(paired, capsys):
    home, start = paired
    server = start()
    write_config(home, TWO)
    assert command(home, capsys, "consent")[0] == 0
    before = list(server.actions)
    assert command(home, capsys, "map-remove", SECOND[0])[0] == 0
    assert private_json(home, "env.json") == ENV_CFG
    assert private_json(home, "approved.json")["uuids"] == [ENTRY]
    assert command(home, capsys, "map-remove", SECOND[0])[0] == 2
    code, out, err = command(home, capsys, "map-remove", FIRST[0])
    assert code == 2 and not out and "last" in err
    assert command(home, capsys, "map-add", *SECOND, "--no-consent")[0] == 0
    assert not list((home / "keepassxc").glob("read-*.json"))
    assert command(home, capsys, "read")[0] == 2 and server.actions == before


@pytest.mark.parametrize("legacy", [True, False])
def test_removing_an_entry_never_grants_remaining_entries(paired, capsys, legacy):
    home, start = paired
    server = start()
    if not legacy:
        write_config(home)
        assert command(home, capsys, "consent")[0] == 0
    write_config(home, TWO)
    before = list(server.actions)
    assert command(home, capsys, "map-remove", FIRST[0])[0] == 0
    assert not (home / "keepassxc/approved.json").exists()
    assert command(home, capsys, "read")[0] == 2 and server.actions == before


@pytest.mark.parametrize("options", [("read", "--name=X"), ("map-list", "--name=X"), ("map-list", "--notify"),
                                      ("map-remove", "--group=X"), ("map-remove", "--no-consent"),
                                      ("map-add", "--replace"), ("map-add", "--no-con")])
def test_flags_only_apply_to_the_intended_action(paired, capsys, options):
    home, start = paired
    server = start()
    with pytest.raises(SystemExit) as exc:
        command(home, capsys, *options)
    assert exc.value.code == 2 and not server.actions


@pytest.mark.parametrize("action,options", [("map-add", SECOND), ("map-list", ()), ("map-remove", (FIRST[0],))])
def test_locked_profile_never_starts_an_edit(paired, action, options):
    home, start = paired
    server = start()
    path = write_config(home)
    before = path.read_bytes()
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        proc = subprocess.run([sys.executable, "-I", "-B", str(HELPER), action, *options, "--home", str(home)],
                              capture_output=True, timeout=5)
    finally:
        os.close(fd)
    assert proc.returncode == 2 and not proc.stdout and b"busy" in proc.stderr and not server.actions
    assert path.read_bytes() == before


@pytest.mark.parametrize("target", ["env.json", "association.json", "approved.json"])
@pytest.mark.parametrize("action", [("map-add", *SECOND), ("consent",)])
def test_concurrent_change_during_dialog_is_not_overwritten(paired, capsys, monkeypatch, target, action):
    from hermes_keepassxc import envhelper
    home, start = paired
    start()
    path = write_config(home)
    assert command(home, capsys, "consent")[0] == 0
    real = envhelper.fetch

    def concurrent(*args, **kwargs):
        values = real(*args, **kwargs)
        if target == "env.json":
            write_config(home, {**ENV_CFG, "timeout_seconds": 4})
        else:
            (path.parent / target).rename(path.parent / "moved")
        return values

    monkeypatch.setattr(envhelper, "fetch", concurrent)
    code, out, err = command(home, capsys, *action)
    assert code == 2 and not out and "changed" in err
    assert private_json(home, "env.json") == ({**ENV_CFG, "timeout_seconds": 4} if target == "env.json" else ENV_CFG)
    if target != "env.json":
        assert not (path.parent / target).exists()


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("failed", ["approval-required", "approved.json", "env.json"])
def test_write_failure_preserves_working_map(paired, capsys, monkeypatch, failed, legacy):
    home, start = paired
    start()
    path = write_config(home)
    if not legacy:
        assert command(home, capsys, "consent")[0] == 0
    names = ("env.json", "approved.json", "approval-required")

    def snapshot():
        return {name: (path.parent / name).read_bytes() for name in names if (path.parent / name).exists()}

    before = snapshot()
    rename = os.rename

    def interrupt(src, dst, **kwargs):
        if dst == failed:
            raise OSError("synthetic failure")
        return rename(src, dst, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", interrupt)
        code, out, _ = command(home, capsys, "map-add", *SECOND)
    assert code == 2 and not out and snapshot() == before
    assert not list(path.parent.glob(".*-*"))
    assert run(capsys, "read", "--home", str(home))[0] == 0


def test_crash_between_approval_and_map_switch_recovers_old_map(paired, capsys, monkeypatch):
    home, start = paired
    start()
    path = write_config(home)
    assert command(home, capsys, "consent")[0] == 0
    rename = os.rename

    def interrupt(src, dst, **kwargs):
        if dst == "env.json":
            raise SystemExit(99)  # bypass normal error handling as on process loss
        return rename(src, dst, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", interrupt)
        with pytest.raises(SystemExit) as exc:
            command(home, capsys, "map-add", *SECOND)
        assert exc.value.code == 99
    assert json.loads(path.read_bytes()) == ENV_CFG
    assert run(capsys, "read", "--home", str(home))[0] == 0
    assert private_json(home, "approved.json")["uuids"] == [ENTRY]


def test_interrupted_removal_blocks_until_retried(paired, capsys, monkeypatch):
    home, start = paired
    server = start()
    write_config(home, TWO)
    assert command(home, capsys, "consent")[0] == 0
    before = list(server.actions)
    rename = os.rename

    def interrupt(src, dst, **kwargs):
        if dst == "env.json":
            raise SystemExit(99)
        return rename(src, dst, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", interrupt)
        with pytest.raises(SystemExit) as exc:
            command(home, capsys, "map-remove", SECOND[0])
        assert exc.value.code == 99
    assert command(home, capsys, "read")[0] == 2 and server.actions == before
    assert command(home, capsys, "map-remove", SECOND[0])[0] == 0
    assert run(capsys, "read", "--home", str(home))[0] == 0
    assert private_json(home, "approved.json")["uuids"] == [ENTRY]


@pytest.mark.parametrize("fail_at", ["approved.json", "env.json"])
def test_failed_removal_keeps_previous_pair_of_files(paired, capsys, monkeypatch, fail_at):
    home, start = paired
    start()
    path = write_config(home, TWO)
    assert command(home, capsys, "consent")[0] == 0
    rename = os.rename

    def interrupt(src, dst, **kwargs):
        if dst == fail_at:
            raise OSError("synthetic failure")
        return rename(src, dst, **kwargs)

    monkeypatch.setattr(os, "rename", interrupt)
    assert command(home, capsys, "map-remove", SECOND[0])[0] == 2
    assert json.loads(path.read_bytes()) == TWO
    assert private_json(home, "approved.json")["uuids"] == sorted([ENTRY, OTHER])


def test_post_switch_sync_error_never_revives_old_approvals(paired, capsys, monkeypatch):
    home, start = paired
    start()
    write_config(home, TWO)
    assert command(home, capsys, "consent")[0] == 0
    rename = os.rename

    def fail_sync(fd):
        raise OSError("synthetic directory sync failure")

    def interrupt(src, dst, **kwargs):
        rename(src, dst, **kwargs)
        if dst == "env.json":
            monkeypatch.setattr(os, "fsync", fail_sync)

    monkeypatch.setattr(os, "rename", interrupt)
    code, out, err = command(home, capsys, "map-remove", SECOND[0])
    assert code == 2 and not out and "map-list" in err
    assert private_json(home, "env.json") == ENV_CFG
    assert private_json(home, "approved.json")["uuids"] == [ENTRY]


@pytest.mark.parametrize("fault", ["symlink", "mode", "malformed", "limit", "oversize"])
def test_existing_map_is_not_replaced_on_validation_failure(paired, capsys, fault):
    home, start = paired
    server = start()
    path = write_config(home)
    if fault == "symlink":
        path.symlink_to(path.rename(home / "original"))
    elif fault == "mode":
        path.chmod(0o644)
    elif fault == "malformed":
        path.write_text("{")
    elif fault == "limit":
        write_config(home, {**ENV_CFG, "map": {f"K{i}": {"uuid": f"{i:032x}", "field": "password"} for i in range(32)}})
    else:
        write_config(home, {**ENV_CFG, "note": "x" * 65536})
    before = path.read_bytes()
    code, out, _ = command(home, capsys, "map-add", *SECOND, "--group=Dedicated")
    assert code == 2 and not out and not server.actions and path.read_bytes() == before


def test_unsafe_approval_prevents_dialog_before_edit(paired, capsys):
    home, start = paired
    server = start()
    path = write_config(home)
    (path.parent / "approved.json").symlink_to(path)
    code, out, err = command(home, capsys, "map-add", *SECOND)
    assert code == 2 and not out and "consent" in err and not server.actions
    assert json.loads(path.read_bytes()) == ENV_CFG


def test_listing_does_not_render_group_format_controls(paired, capsys):
    home, start = paired
    server = start()
    write_config(home, {**ENV_CFG, "group": "Test\u202eGroup"})
    code, out, err = command(home, capsys, "map-list")
    assert code == 0 and "\u202e" not in out + err and not server.actions


def test_directory_launcher_mapping_round_trip(paired):
    home, start = paired
    server = start()
    for action, options in [("map-add", FIRST), ("map-add", SECOND), ("map-remove", (SECOND[0],)), ("map-list", ())]:
        proc = subprocess.run([sys.executable, "-I", "-B", str(HELPER), action, *options, "--home", str(home)],
                              capture_output=True, text=True, timeout=5)
        assert proc.returncode == 0 and SYNTHETIC not in proc.stdout + proc.stderr
    assert ENTRY in proc.stdout and OTHER not in proc.stdout and "approved" in proc.stdout
    assert server.actions.count("get-logins") == 3
