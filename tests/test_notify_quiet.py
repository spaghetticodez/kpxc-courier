"""Opt-in read-failure notices: one attempt per profile per category each 900 seconds."""
import json
import os
from datetime import datetime, timedelta, timezone
import fcntl
import shlex
import shutil
import stat
import sys

import pytest

import fixture  # side effect: put this tree's helper on the path before other local imports
from fixture import SYNTHETIC, paired
from test_env_helper import assert_secret_free, receipt_path, run, write_config

NOTICE_NAME = "notice-times.json"
QUIET_SECONDS = 900
LOCKED_TEXT = "KeePassXC is locked or unavailable."
PROTOCOL_TEXT = "KeePassXC returned an invalid response."
INTERNAL_TEXT = "KeePassXC helper failed internally."
NOTICE_ARGV = ("--app-name=Hermes", "Hermes: KeePassXC keys not loaded")


class Clock:
    def __init__(self):
        self.now = "2026-12-15T00:00:00Z"

    def __call__(self):
        return self.now

    def advance(self, seconds):
        current = datetime.strptime(self.now, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        self.now = (current + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def notice_path(home):
    return home / "keepassxc" / NOTICE_NAME


def install_notifier(monkeypatch, tmp_path, body=None, probe_dir=None):
    from hermes_keepassxc import envhelper
    script = tmp_path / "notify-send"
    lines = ["#!/bin/sh"]
    if probe_dir is not None:
        probe = tmp_path / "probe_lock.py"
        probe.write_text(
            "import fcntl, os, pathlib, sys\n"
            "fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)\n"
            "try:\n"
            "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "    state = 'free'\n"
            "except BlockingIOError:\n"
            "    state = 'busy'\n"
            "finally:\n"
            "    os.close(fd)\n"
            "pathlib.Path(sys.argv[2]).write_text(state)\n"
        )
        lines.append(" ".join(shlex.quote(part) for part in (
            sys.executable, str(probe), str(probe_dir), str(tmp_path / "lockstate"))))
    if body is None:
        body = 'echo >> "$0.calls"\nprintf \'%s\\n\' "$@" >> "$0.args"'
    lines.append(body)
    script.write_text("\n".join(lines) + "\n")
    script.chmod(0o700)
    monkeypatch.setattr(envhelper, "NOTIFY_SEND", (str(script),))
    return script


def invocations(script):
    path = script.parent / f"{script.name}.calls"
    return path.read_text().count("\n") if path.exists() else 0


def notice_args(script):
    path = script.parent / f"{script.name}.args"
    return path.read_text() if path.exists() else ""


def pin_clock(monkeypatch):
    from hermes_keepassxc import envhelper
    clock = Clock()
    monkeypatch.setattr(envhelper, "_now", clock)
    return clock


def read_notice(home):
    path = notice_path(home)
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and not path.is_symlink()
    assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and info.st_size <= 2048
    raw = path.read_bytes()
    assert_secret_free(raw, home)
    body = json.loads(raw)
    assert isinstance(body, dict) and set(body) <= {
        "association", "busy", "config", "conflict", "dependency", "internal", "keepassxc_bug",
        "locked", "platform", "protocol", "scope", "state", "timeout", "unapproved", "unavailable"}
    for value in body.values():
        assert isinstance(value, str) and len(value) == 20 and value.endswith("Z")
    return body


def plant(home, raw, mode=0o600):
    path = notice_path(home)
    path.write_bytes(raw)
    path.chmod(mode)
    return path


def fail_read(capsys, home):
    return run(capsys, "read", "--notify", "--home", str(home))


@pytest.mark.platforms("linux")
def test_notify_child_gets_only_the_desktop_probe_environment(paired, capsys, monkeypatch, tmp_path):
    from hermes_keepassxc import envhelper
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    monkeypatch.setenv("HTTPS_PROXY", "synthetic-parent-only")
    monkeypatch.setenv("PARENT_ONLY_SECRET", SYNTHETIC)
    calls = []
    real = envhelper.subprocess.run

    def spy(argv, **kwargs):
        calls.append(kwargs.get("env"))
        return real(argv, **kwargs)

    monkeypatch.setattr(envhelper.subprocess, "run", spy)
    assert fail_read(capsys, home)[0] == 2 and invocations(script) == 1
    assert calls == [{"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"]}]


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("runtime", ["missing", "loose", "symlink"])
def test_notify_never_routes_to_an_unverified_runtime(paired, capsys, monkeypatch, tmp_path, runtime):
    home, _ = paired
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    candidate = tmp_path / "other-runtime"
    if runtime == "symlink":
        candidate.symlink_to(os.environ["XDG_RUNTIME_DIR"])
    elif runtime == "loose":
        candidate.mkdir()
        candidate.chmod(0o755)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(candidate))
    code, out, _ = fail_read(capsys, home)
    assert code == 2 and not out and invocations(script) == 0
    assert not notice_path(home).exists()


@pytest.mark.platforms("linux")
def test_notify_locked_failure_uses_fixed_category_text(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    code, out, err = fail_read(capsys, home)
    assert code == 2 and out == ""
    assert notice_args(script).splitlines() == [*NOTICE_ARGV, LOCKED_TEXT]
    assert_secret_free(notice_args(script) + err, home)
    assert "restart" not in notice_args(script).lower() and "/" not in LOCKED_TEXT


@pytest.mark.platforms("linux")
def test_notify_repeat_stays_quiet_but_refreshes_the_read_receipt(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    clock = pin_clock(monkeypatch)
    assert fail_read(capsys, home)[0] == 2 and invocations(script) == 1
    first = clock.now
    clock.advance(100)
    code, out, err = fail_read(capsys, home)
    assert code == 2 and out == "" and invocations(script) == 1
    assert read_notice(home) == {"locked": first}
    receipt = json.loads(receipt_path(home).read_bytes())
    assert receipt["time"] == clock.now and receipt["category"] == "locked" and receipt["exit"] == 2
    assert_secret_free(err, home)
    assert "restart" not in notice_args(script).lower()


@pytest.mark.platforms("linux")
def test_notify_alternating_categories_keep_separate_windows(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    server = start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    clock = pin_clock(monkeypatch)
    assert fail_read(capsys, home)[0] == 2
    locked_at = clock.now
    clock.advance(1)
    server.fault = "revoked"
    code, _, err = fail_read(capsys, home)
    assert code == 2 and json.loads(receipt_path(home).read_bytes())["category"] == "protocol"
    protocol_at = clock.now
    clock.advance(1)
    server.fault = "locked"
    assert fail_read(capsys, home)[0] == 2 and invocations(script) == 2
    assert read_notice(home) == {"locked": locked_at, "protocol": protocol_at}
    args = notice_args(script)
    assert args.count(LOCKED_TEXT) == 1 and args.count(PROTOCOL_TEXT) == 1
    assert_secret_free(args + err, home)


@pytest.mark.platforms("linux")
def test_notify_quiet_boundary_follows_the_last_allowed_attempt(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    clock = pin_clock(monkeypatch)
    assert fail_read(capsys, home)[0] == 2
    allowed = clock.now
    clock.advance(QUIET_SECONDS - 1)
    assert fail_read(capsys, home)[0] == 2 and invocations(script) == 1
    assert read_notice(home) == {"locked": allowed}
    assert json.loads(receipt_path(home).read_bytes())["time"] == clock.now
    clock.advance(1)
    assert fail_read(capsys, home)[0] == 2 and invocations(script) == 2
    assert read_notice(home) == {"locked": clock.now}
    assert json.loads(receipt_path(home).read_bytes())["time"] == clock.now


@pytest.mark.platforms("linux")
def test_notify_active_record_suppresses_without_rewriting_it(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    clock = pin_clock(monkeypatch)
    raw = b'{"locked":"2026-12-15T00:00:00Z"}'
    path = plant(home, raw)
    clock.advance(1)
    code, out, _ = fail_read(capsys, home)
    assert code == 2 and out == "" and invocations(script) == 0
    assert path.read_bytes() == raw and stat.S_IMODE(path.lstat().st_mode) == 0o600
    assert json.loads(receipt_path(home).read_bytes())["time"] == clock.now


@pytest.mark.platforms("linux")
def test_notify_future_time_does_not_suppress_indefinitely(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    clock = pin_clock(monkeypatch)
    plant(home, b'{"locked":"2099-01-01T00:00:00Z"}')
    assert fail_read(capsys, home)[0] == 2 and invocations(script) == 1
    assert read_notice(home) == {"locked": clock.now}
    clock.advance(1)
    assert fail_read(capsys, home)[0] == 2 and invocations(script) == 1
    assert read_notice(home) == {"locked": "2026-12-15T00:00:00Z"}


@pytest.mark.platforms("linux")
def test_notify_blank_record_does_not_block_the_first_attempt(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    clock = pin_clock(monkeypatch)
    plant(home, b"{}")
    assert fail_read(capsys, home)[0] == 2 and invocations(script) == 1
    assert read_notice(home) == {"locked": clock.now}


@pytest.mark.platforms("linux")
def test_notify_disabled_and_success_do_not_consume_quiet_time(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    server = start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    clock = pin_clock(monkeypatch)
    code, out, _ = run(capsys, "read", "--home", str(home))
    server.fault = None
    success = run(capsys, "read", "--notify", "--home", str(home))
    assert code == 2 and out == "" and success[0] == 0 and invocations(script) == 0
    assert not notice_path(home).exists()
    server.fault = "locked"
    assert fail_read(capsys, home)[0] == 2 and invocations(script) == 1
    allowed = clock.now
    clock.advance(30)
    assert run(capsys, "read", "--home", str(home))[0] == 2 and invocations(script) == 1
    server.fault = None
    clock.advance(30)
    assert run(capsys, "read", "--notify", "--home", str(home))[0] == 0 and invocations(script) == 1
    success_receipt = json.loads((home / "keepassxc" / "read-success.json").read_bytes())
    assert success_receipt["time"] == clock.now and read_notice(home) == {"locked": allowed}
    server.fault = "locked"
    clock.advance(30)
    assert fail_read(capsys, home)[0] == 2 and invocations(script) == 1
    assert read_notice(home) == {"locked": allowed}
    assert json.loads(receipt_path(home).read_bytes())["time"] == clock.now


@pytest.mark.platforms("linux")
def test_notify_busy_lock_skips_the_notice_without_changing_the_read(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    server = start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    fd = os.open(home / "keepassxc", os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        code, out, err = fail_read(capsys, home)
    finally:
        os.close(fd)
    assert code == 2 and out == "" and invocations(script) == 0
    assert not notice_path(home).exists() and not server.actions
    receipt = json.loads(receipt_path(home).read_bytes())
    assert receipt["category"] == "busy" and receipt["exit"] == 2
    assert_secret_free(err, home)


@pytest.mark.platforms("linux")
def test_notify_releases_the_lock_before_the_external_call(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path, probe_dir=home / "keepassxc")
    code, out, err = fail_read(capsys, home)
    assert code == 2 and out == "" and invocations(script) == 1
    assert (tmp_path / "lockstate").read_text() == "free"
    assert str(home) not in notice_args(script) and "restart" not in notice_args(script).lower()
    assert_secret_free(err, home)


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("kind", ["symlink", "loose", "malformed", "metadata", "badtime", "unknown",
                                   "oversize", "duplicate", "directory", "hardlink"])
def test_notify_unsafe_state_skips_the_notice_and_keeps_the_read(paired, capsys, monkeypatch, tmp_path, kind):
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    path = notice_path(home)
    secret = f"{SYNTHETIC}:{home}".encode()
    if kind == "directory":
        path.mkdir()
        (path / "leak").write_bytes(secret)

        def unchanged():
            return path.is_dir() and (path / "leak").read_bytes() == secret
    elif kind == "symlink":
        target = home / "leak.json"
        target.write_bytes(secret)
        path.symlink_to(target)

        def unchanged():
            return path.is_symlink() and target.read_bytes() == secret
    else:
        payload = {
            "loose": b'{"locked":"2020-01-01T00:00:00Z"}',
            "malformed": b"{not-json " + secret,
            "metadata": b'{"version":1,"locked":"2020-01-01T00:00:00Z"}',
            "badtime": b'{"locked":"2020-01-01 00:00:00"}',
            "unknown": b'{"nope":"2020-01-01T00:00:00Z"}',
            "oversize": secret + b"x" * 2048,
            "duplicate": b'{"locked":"2020-01-01T00:00:00Z","locked":"2021-01-01T00:00:00Z"}',
            "hardlink": b'{"locked":"2020-01-01T00:00:00Z"}',
        }[kind]
        path.write_bytes(payload)
        path.chmod(0o644 if kind == "loose" else 0o600)
        if kind == "hardlink":
            os.link(path, path.parent / "notice-alias.json")
        before = (path.lstat().st_mode, path.lstat().st_nlink, path.read_bytes())

        def unchanged():
            return (path.lstat().st_mode, path.lstat().st_nlink, path.read_bytes()) == before
    code, out, err = fail_read(capsys, home)
    assert code == 2 and out == "" and invocations(script) == 0 and unchanged()
    assert notice_args(script) == ""
    receipt = json.loads(receipt_path(home).read_bytes())
    assert receipt["category"] == "locked" and receipt["exit"] == 2
    assert_secret_free(err, home)


@pytest.mark.platforms("linux")
def test_notify_unwritable_record_skips_the_send(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    real = os.rename

    def fail_notice(src, dst, *args, **kwargs):
        if dst == NOTICE_NAME:
            raise OSError(30, "Read-only file system")
        return real(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "rename", fail_notice)
    code, out, err = fail_read(capsys, home)
    assert code == 2 and out == "" and invocations(script) == 0
    assert not notice_path(home).exists()
    assert not list((home / "keepassxc").glob(".notice-times-*"))
    assert json.loads(receipt_path(home).read_bytes())["category"] == "locked"
    assert_secret_free(err, home)


@pytest.mark.platforms("linux")
def test_notify_missing_directory_skips_the_notice(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    shutil.rmtree(home / "keepassxc")
    code, out, err = fail_read(capsys, home)
    assert code == 2 and out == "" and invocations(script) == 0
    assert_secret_free(err, home)


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("failure", ["exit", "missing"])
def test_notify_failure_still_starts_the_quiet_period(paired, capsys, monkeypatch, tmp_path, failure):
    home, start = paired
    start("locked")
    write_config(home)
    clock = pin_clock(monkeypatch)
    if failure == "exit":
        script = install_notifier(monkeypatch, tmp_path, body='echo >> "$0.calls"\nexit 7\n')
    else:
        from hermes_keepassxc import envhelper
        script = None
        monkeypatch.setattr(envhelper, "NOTIFY_SEND", (str(tmp_path / "absent-notify-send"),))
    assert fail_read(capsys, home)[0] == 2
    allowed = clock.now
    assert read_notice(home) == {"locked": allowed}
    clock.advance(1)
    code, out, _ = fail_read(capsys, home)
    assert code == 2 and out == "" and read_notice(home) == {"locked": allowed}
    assert json.loads(receipt_path(home).read_bytes())["time"] == clock.now
    if script is not None:
        assert invocations(script) == 1


@pytest.mark.platforms("linux")
def test_notify_internal_failure_uses_a_fixed_message_without_secrets(paired, capsys, monkeypatch, tmp_path):
    home, start = paired
    start("locked")
    write_config(home)
    script = install_notifier(monkeypatch, tmp_path)
    clock = pin_clock(monkeypatch)

    def explode(_home):
        raise RuntimeError(f"{SYNTHETIC} {home} restart Hermes")

    from hermes_keepassxc import envhelper
    monkeypatch.setattr(envhelper, "load_config", explode)
    code, out, err = fail_read(capsys, home)
    assert (code, out) == (3, "")
    assert notice_args(script).splitlines() == [*NOTICE_ARGV, INTERNAL_TEXT]
    assert_secret_free(notice_args(script), home)
    assert "RuntimeError" not in notice_args(script) and "restart" not in notice_args(script).lower()
    assert SYNTHETIC not in err and str(home) not in err
    clock.advance(1)
    again, out, _ = fail_read(capsys, home)
    assert again == 3 and out == "" and invocations(script) == 1
    assert read_notice(home) == {"internal": "2026-12-15T00:00:00Z"}
