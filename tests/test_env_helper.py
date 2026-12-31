"""Hermes-free env helper for stock ``secrets.command``: a separate short-lived process."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

import pytest

import fixture
from fixture import ASSOCIATION, CFG, ENTRY, SYNTHETIC, paired  # noqa: F401

PLUGIN = fixture.HELPER  # the directory that holds the helper package
HERMES_ROOTS = {"agent", "hermes_cli", "hermes_constants", "hermes_platform", "tools", "gateway"}
ORDER = ["change-public-keys", "get-databasehash", "test-associate", "get-database-groups", "get-logins"]
ENV_CFG = {key: value for key, value in CFG.items()}
ENV_CFG["map"] = {"FIXTURE_API_KEY": {"uuid": ENTRY, "field": "password"}}


def write_config(home, cfg=ENV_CFG, mode=0o600):
    path = home / "keepassxc" / "env.json"
    path.write_text(json.dumps(cfg))
    path.chmod(mode)
    return path


def run(capsys, *argv):
    from hermes_keepassxc.envhelper import main
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


@pytest.mark.platforms("linux")
def test_read_prints_exact_quoted_lines_only(paired, capsys):
    home, start = paired
    server = start()
    write_config(home)
    code, out, err = run(capsys, "read", "--home", str(home))
    assert (code, out, err) == (0, f'FIXTURE_API_KEY="{SYNTHETIC}"\n', "")
    assert server.actions == ORDER


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("value", ["line\nINJECTED=1", "car\rriage", "tab\tbed", "nul\x00", "ünïcødé", "del\x7f"])
def test_read_refuses_values_hermes_would_split_or_strip(paired, capsys, monkeypatch, value):
    home, start = paired
    monkeypatch.setattr(fixture, "SYNTHETIC", value)
    start()
    write_config(home)
    code, out, err = run(capsys, "read", "--home", str(home))
    assert code == 2 and out == "" and value not in err
    assert "scope" in err.lower() or "could not be verified" in err


@pytest.mark.platforms("linux")
def test_read_is_all_or_nothing(paired, capsys):
    home, start = paired
    start("second_empty")
    cfg = {**ENV_CFG, "map": {"A_KEY": {"uuid": ENTRY, "field": "password"},
                              "B_KEY": {"uuid": "e" * 32, "field": "password"}}}
    write_config(home, cfg)
    code, out, _ = run(capsys, "read", "--home", str(home))
    assert code == 2 and out == ""


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("fault", ["locked", "revoked", "entry_wrong_group", "group_duplicate", "extra", "mac"])
def test_read_failures_print_no_values(paired, capsys, fault):
    home, start = paired
    start(fault)
    write_config(home)
    code, out, err = run(capsys, "read", "--home", str(home))
    assert code == 2 and out == "" and SYNTHETIC not in err


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("change", ["mode", "symlink", "oversize", "missing", "json", "duplicate_key", "relative"])
def test_config_file_is_private_strict_and_checked_before_io(paired, capsys, change):
    home, start = paired
    server = start()
    path = write_config(home)
    home_arg = str(home)
    if change == "mode":
        path.chmod(0o644)
    elif change == "symlink":
        target = home / "elsewhere.json"
        path.rename(target)
        path.symlink_to(target)
    elif change == "oversize":
        path.write_text(json.dumps({**ENV_CFG, "pad": "x" * 70000}))
    elif change == "missing":
        path.unlink()
    elif change == "json":
        path.write_text("{not json")
    elif change == "duplicate_key":
        path.write_text('{"enabled": true, "enabled": true}')
    elif change == "relative":
        home_arg = os.path.relpath(home)
    code, out, _ = run(capsys, "read", "--home", home_arg)
    assert code == 2 and out == ""
    assert server.actions == []


def test_env_names_reject_trailing_newline_and_bad_shapes():
    from hermes_keepassxc.config import settings
    from hermes_keepassxc.errors import KeePassError
    for name in ("A\n", "1A", "A-B", "", "A B"):
        with pytest.raises(KeePassError) as exc:
            settings({**ENV_CFG, "map": {name: {"uuid": ENTRY, "field": "password"}}})
        assert exc.value.category == "config"


@pytest.mark.platforms("linux")
def test_status_checks_association_and_group_without_reading_secrets(paired, capsys, monkeypatch):
    home, start = paired
    server = start()
    write_config(home)
    (home / ".env").write_text("FIXTURE_API_KEY=stale-value\n")
    monkeypatch.delenv("FIXTURE_API_KEY", raising=False)
    code, out, err = run(capsys, "status", "--home", str(home))
    assert code == 0 and "get-logins" not in server.actions
    assert "ready" in out and "FIXTURE_API_KEY" in out and ".env" in out
    assert "override_existing" in out and "secrets.command" not in out  # true for either delivery mode
    assert "stale-value" not in out + err and SYNTHETIC not in out + err


@pytest.mark.platforms("linux")
def test_remove_then_associate_round_trip(paired, capsys):
    home, start = paired
    start()
    assert run(capsys, "remove", "--home", str(home))[0] == 0
    assert not (home / "keepassxc" / "association.json").exists()
    code, out, err = run(capsys, "associate", "--home", str(home))
    assert code == 0 and "associated" in out.lower()
    code, _, err = run(capsys, "associate", "--home", str(home))
    assert code == 2  # never silently overwrites


@pytest.mark.platforms("linux")
def test_module_entry_point_runs_under_isolated_mode(paired):
    """Recommended command form is ``python -I -m hermes_keepassxc.envhelper`` (ignores PYTHONPATH)."""
    home, start = paired
    start()
    write_config(home)
    code = ("import runpy, sys\n"
            f"sys.path.insert(0, {str(PLUGIN)!r})\n"
            f"sys.argv = ['helper', 'read', '--home', {str(home)!r}]\n"
            "runpy.run_module('hermes_keepassxc.envhelper', run_name='__main__')\n")
    proc = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True,
                          env={"XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"]}, timeout=30)
    assert (proc.returncode, proc.stdout) == (0, f'FIXTURE_API_KEY="{SYNTHETIC}"\n')


@pytest.mark.platforms("linux")
def test_separate_isolated_process_never_imports_hermes(paired, tmp_path):
    home, start = paired
    server = start()
    write_config(home)
    code = ("import json, sys\n"
            f"sys.path.insert(0, {str(PLUGIN)!r})\n"
            "from hermes_keepassxc.envhelper import main\n"
            f"rc = main(['read', '--home', {str(home)!r}])\n"
            f"loaded = sorted(m for m in sys.modules if m.split('.')[0] in {sorted(HERMES_ROOTS)!r})\n"
            "print(json.dumps({'rc': rc, 'hermes_modules': loaded}), file=sys.stderr)\n")
    proc = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True,
                          env={"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"]},
                          timeout=30)
    report = json.loads(proc.stderr.strip().splitlines()[-1])
    assert report == {"rc": 0, "hermes_modules": []}
    assert proc.stdout == f'FIXTURE_API_KEY="{SYNTHETIC}"\n'
    assert server.actions == ORDER


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("value", [SYNTHETIC, "  lead and trail  ", 'in "quotes"', '"wrapped"', r"a\tb", "a=b#c ' $HOME `id`"])
def test_stock_command_source_injects_exact_value(paired, tmp_path, monkeypatch, value):
    apply_all = pytest.importorskip("agent.secret_sources.registry").apply_all  # needs a Hermes core
    home, start = paired
    monkeypatch.setattr(fixture, "SYNTHETIC", value)
    start()
    write_config(home)
    launcher = tmp_path / "launch.py"
    launcher.write_text(f"import sys\nsys.path.insert(0, {str(PLUGIN)!r})\n"
                        "from hermes_keepassxc.envhelper import main\nsys.exit(main())\n")
    command = f"{sys.executable} -I -B {launcher} read --home {home}"
    # apply_all's env is the per-fetch view the helper inherits: give it the fixture runtime.
    env = {"XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"]}
    report = apply_all({"command": {"enabled": True, "command": command, "helper_timeout_seconds": 5}}, home, env)
    assert len(report.sources) == 1 and report.sources[0].result.ok
    assert (home / "keepassxc" / "read-success.json").is_file()
    # Only the optional command transport uses Hermes' dotenv parser. Keep its known losses visible
    # without accepting any other failure. The actual plugin must round-trip all of these verbatim.
    from agent.secret_sources.command import _parse_dotenv_map
    if "parse_dotenv_bindings_text" in _parse_dotenv_map.__code__.co_names:
        known = {'in "quotes"': {}, '"wrapped"': {}, r"a\tb": {"FIXTURE_API_KEY": "a\tb"}}
        if value in known and env == {"XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"], **known[value]}:
            assert _parse_dotenv_map(f'FIXTURE_API_KEY="{value}"\n') == known[value]
            pytest.xfail("Hermes secrets.command interprets dotenv quoting; use kpxc_courier (docs/HELPER.md)")
    assert env == {"XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"], "FIXTURE_API_KEY": value}


@pytest.mark.platforms("linux")
def test_stock_command_source_empty_per_fetch_env_does_not_reach_fixture(paired, tmp_path):
    """Multiplex hands the helper only the per-fetch view; without XDG_RUNTIME_DIR it uses the
    default user runtime (sandboxed to an empty tmpfs here) and applies nothing."""
    apply_all = pytest.importorskip("agent.secret_sources.registry").apply_all  # needs a Hermes core
    home, start = paired
    server = start()
    write_config(home)
    launcher = tmp_path / "launch.py"
    launcher.write_text(f"import sys\nsys.path.insert(0, {str(PLUGIN)!r})\n"
                        "from hermes_keepassxc.envhelper import main\nsys.exit(main())\n")
    env = {}
    apply_all({"command": {"enabled": True, "command": f"{sys.executable} -I -B {launcher} read --home {home}",
                           "helper_timeout_seconds": 5}}, home, env)
    assert env == {} and server.actions == []


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("fault", ["association", "config"])
def test_diagnostics_name_the_helper_action_and_its_config_file(paired, capsys, fault):
    home, start = paired
    start()
    write_config(home, {**ENV_CFG, "enabled": False} if fault == "config" else ENV_CFG)
    if fault == "association":
        (home / "keepassxc" / "association.json").unlink()
    code, out, err = run(capsys, "read", "--home", str(home))
    assert code == 2 and out == ""
    assert err.startswith("kpxc-courier helper: ")
    assert ("associate action" if fault == "association" else "keepassxc/env.json") in err


def test_no_diagnostic_names_a_command_that_is_not_shipped():
    """No console script and no in-process plugin exist in this tree; fixed texts must not send users there."""
    from hermes_keepassxc.envhelper import main  # noqa: F401  (the module must not carry its own overrides)
    from hermes_keepassxc import envhelper
    from hermes_keepassxc.errors import MESSAGES
    assert not hasattr(envhelper, "HINTS")
    for text in MESSAGES.values():
        assert "hermes-keepassxc-env" not in text and "hermes keepassxc" not in text
        assert "in-process" not in text and "docs/" not in text
    assert "env.json" in MESSAGES["keepassxc_bug"] and "PyNaCl" in MESSAGES["dependency"]


def test_usage_names_the_launcher_form(capsys):
    from hermes_keepassxc.envhelper import main
    with pytest.raises(SystemExit):
        main(["--help"])
    out = capsys.readouterr().out
    assert "python -I -B" in out and "hermes-keepassxc-env" not in out


@pytest.mark.platforms("linux")
def test_consent_reads_every_entry_with_long_budget_and_prints_no_values(paired, capsys, monkeypatch):
    from hermes_keepassxc import service
    home, start = paired
    server = start()
    write_config(home)
    budgets, real = [], service.Client
    monkeypatch.setattr(service, "Client", lambda budget, **kw: budgets.append(budget) or real(budget, **kw))
    code, out, err = run(capsys, "consent", "--home", str(home))
    assert code == 0 and budgets == [120]
    assert "approved" in out and "1" in out and SYNTHETIC not in out + err
    assert server.actions == ORDER


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("fault", ["locked", "revoked", "entry_wrong_group", "value"])
def test_consent_fails_closed_like_read(paired, capsys, monkeypatch, fault):
    home, start = paired
    if fault == "value":
        monkeypatch.setattr(fixture, "SYNTHETIC", "line\nINJECTED=1")
    start(None if fault == "value" else fault)
    write_config(home)
    code, out, err = run(capsys, "consent", "--home", str(home))
    assert code == 2 and "approved" not in out and fixture.SYNTHETIC not in out + err


def fake_notifier(tmp_path, body="printf '%s\\n' \"$@\" > \"$0.args\"\n"):
    script = tmp_path / "notify-send"
    script.write_text("#!/bin/sh\n" + body)
    script.chmod(0o700)
    return script


@pytest.mark.platforms("linux")
def test_notify_on_read_failure_sends_fixed_text_once(paired, capsys, monkeypatch, tmp_path):
    from hermes_keepassxc import envhelper
    home, start = paired
    start("locked")
    write_config(home)
    script = fake_notifier(tmp_path)
    monkeypatch.setattr(envhelper, "NOTIFY_SEND", (str(script),))
    code, out, err = run(capsys, "read", "--notify", "--home", str(home))
    assert code == 2 and out == ""
    args = (tmp_path / "notify-send.args").read_text()
    assert "KeePassXC keys not loaded" in args and "locked" in args
    assert SYNTHETIC not in args and str(home) not in args


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("case", ["success", "no_flag"])
def test_notify_only_for_failed_read_with_flag(paired, capsys, monkeypatch, tmp_path, case):
    from hermes_keepassxc import envhelper
    home, start = paired
    start(None if case == "success" else "locked")
    write_config(home)
    script = fake_notifier(tmp_path)
    monkeypatch.setattr(envhelper, "NOTIFY_SEND", (str(script),))
    argv = {"success": ["read", "--notify"], "no_flag": ["read"]}[case]
    code, _, _ = run(capsys, *argv, "--home", str(home))
    assert code == (0 if case == "success" else 2)
    assert not (tmp_path / "notify-send.args").exists()


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("action", ["status", "associate", "consent", "remove", "map-list", "map-add", "map-remove"])
def test_notify_rejected_for_non_read_actions(paired, capsys, action):
    home, start = paired
    server = start()
    write_config(home)
    with pytest.raises(SystemExit) as exc:
        run(capsys, action, "--notify", "--home", str(home))
    assert exc.value.code == 2 and not server.actions


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("notifier", ["hangs", "fails", "missing"])
def test_notify_problems_never_change_or_delay_the_read_result(paired, capsys, monkeypatch, tmp_path, notifier):
    import time
    from hermes_keepassxc import envhelper
    home, start = paired
    start("locked")
    write_config(home)
    if notifier == "missing":
        path = str(tmp_path / "absent-notify-send")
    else:
        path = str(fake_notifier(tmp_path, "sleep 30\n" if notifier == "hangs" else "exit 7\n"))
    monkeypatch.setattr(envhelper, "NOTIFY_SEND", (path,))
    started = time.monotonic()
    code, out, _ = run(capsys, "read", "--notify", "--home", str(home))
    assert code == 2 and out == "" and time.monotonic() - started < 3


RECEIPT_NAME = "read-failure.json"
RECEIPT_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


def receipt_path(home):
    return home / "keepassxc" / RECEIPT_NAME


def assert_secret_free(blob, home):
    text = blob if isinstance(blob, str) else blob.decode()
    assert SYNTHETIC not in text and str(home) not in text
    assert "notify-send" not in text and "FIXTURE_API_KEY" not in text


@pytest.mark.platforms("linux")
def test_failed_read_writes_secret_free_receipt(paired, capsys):
    home, start = paired
    start("locked")
    write_config(home)
    code, out, err = run(capsys, "read", "--home", str(home))
    assert code == 2 and out == ""
    path = receipt_path(home)
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and not path.is_symlink()
    assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
    raw = path.read_bytes()
    assert_secret_free(raw, home)
    assert_secret_free(err, home)
    body = json.loads(raw)
    assert set(body) == {"version", "category", "exit", "time"}
    assert body == {"version": 1, "category": "locked", "exit": 2, "time": body["time"]}
    assert RECEIPT_TIME.fullmatch(body["time"])


@pytest.mark.platforms("linux")
def test_status_prints_receipt_without_values_or_paths(paired, capsys):
    home, start = paired
    server = start("locked")
    write_config(home)
    assert run(capsys, "read", "--home", str(home))[0] == 2
    server.fault = None
    code, out, err = run(capsys, "status", "--home", str(home))
    body = json.loads(receipt_path(home).read_text())
    assert code == 0
    assert f"last read failed: locked (exit 2) at {body['time']}" in out
    assert_secret_free(out + err, home)


@pytest.mark.platforms("linux")
def test_successful_read_clears_receipt_before_printing(paired, capsys):
    home, start = paired
    server = start("locked")
    write_config(home)
    assert run(capsys, "read", "--home", str(home))[0] == 2
    assert receipt_path(home).is_file()
    server.fault = None
    code, out, err = run(capsys, "read", "--home", str(home))
    assert code == 0 and out == f'FIXTURE_API_KEY="{SYNTHETIC}"\n' and err == ""
    assert not receipt_path(home).exists()
    code, out, err = run(capsys, "status", "--home", str(home))
    assert code == 0 and "last read failed" not in out and SYNTHETIC not in out + err


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("action", ["status", "consent"])
def test_non_read_failures_do_not_write_a_receipt(paired, capsys, action):
    home, start = paired
    start("locked")
    write_config(home)
    code, out, _ = run(capsys, action, "--home", str(home))
    assert code == 2 and out == ""
    assert not receipt_path(home).exists()


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("plant", ["symlink", "extra", "loose"])
def test_unsafe_receipt_is_not_echoed(paired, capsys, plant):
    home, start = paired
    server = start()
    write_config(home)
    path = receipt_path(home)
    secret = f'{{"password":"{SYNTHETIC}","home":"{home}"}}'
    if plant == "symlink":
        target = home / "leaked.json"
        target.write_text(secret)
        path.symlink_to(target)
    elif plant == "extra":
        path.write_text(secret)
        path.chmod(0o600)
    else:
        path.write_text(secret)
        path.chmod(0o644)
    code, out, err = run(capsys, "status", "--home", str(home))
    assert code == 2 and out == ""
    assert_secret_free(err, home)
    assert server.actions == []


@pytest.mark.parametrize("success, change", [(True, {"version": True}), (True, {"version": 1.0}),
                                           (False, {"version": True}), (False, {"exit": 2.0})])
def test_status_receipt_types_match_local_slash_contract(paired, capsys, success, change):
    home, start = paired
    server = start()
    write_config(home)
    path = home / "keepassxc" / ("read-success.json" if success else "read-failure.json")
    fields = {"count": 1} if success else {"category": "locked", "exit": 2}
    path.write_text(json.dumps({"version": 1, "time": "2026-12-13T01:02:03Z", **fields, **change}))
    path.chmod(0o600)
    code, out, err = run(capsys, "status", "--home", str(home))
    assert code == 2 and not out and server.actions == []
    assert_secret_free(err, home)


def write_hermes_config(home, text, *, mode=0o644):
    path = home / "config.yaml"
    path.write_text(text)
    path.chmod(mode)
    return path


PLUGIN_ON = """\
secrets:
  command:
    enabled: true
vault:
  keepassxc:
    enabled: true
    group: Dedicated
"""
PLUGIN_OFF = """\
secrets:
  command:
    enabled: true
  keepassxc:
    enabled: false
vault:
  keepassxc:
    enabled: false
"""


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("action", ["read", "status"])
def test_another_keepassxc_plugin_section_is_refused_before_io(paired, capsys, action):
    home, start = paired
    server = start()
    write_config(home)
    write_hermes_config(home, PLUGIN_ON if action == "read" else PLUGIN_ON.replace("vault:", "secrets:", 1))
    code, out, err = run(capsys, action, "--home", str(home))
    assert code == 2 and out == ""
    assert "secrets.keepassxc or vault.keepassxc" in err and "disable" in err
    assert_secret_free(err, home)
    assert server.actions == []


@pytest.mark.platforms("linux")
def test_unrelated_yaml_without_a_colon_does_not_block_the_helper(paired, capsys):
    home, start = paired
    server = start()
    write_config(home)
    write_hermes_config(home, "model:\n  - listed\n" + PLUGIN_OFF)
    code, out, err = run(capsys, "read", "--home", str(home))
    assert (code, out, err) == (0, f'FIXTURE_API_KEY="{SYNTHETIC}"\n', "")
    assert server.actions == ORDER


@pytest.mark.platforms("linux")
def test_disabled_plugin_and_command_source_still_read(paired, capsys):
    home, start = paired
    server = start()
    write_config(home)
    write_hermes_config(home, PLUGIN_OFF + "# keepassxc enabled: true is a comment\n")
    code, out, err = run(capsys, "read", "--home", str(home))
    assert (code, out, err) == (0, f'FIXTURE_API_KEY="{SYNTHETIC}"\n', "")
    assert server.actions == ORDER


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("text", [
    "vault:\n  keepassxc: {enabled: true}\n",
    "secrets:\n  keepassxc:\n    enabled: yes\n",
    "vault:\n  keepassxc:\n    enabled: true # still on\n",
])
def test_ambiguous_plugin_config_is_refused_before_io(paired, capsys, text):
    home, start = paired
    server = start()
    write_config(home)
    write_hermes_config(home, text)
    code, out, err = run(capsys, "read", "--home", str(home))
    assert code == 2 and out == "" and server.actions == []
    assert_secret_free(err, home)


@pytest.mark.platforms("linux")
def test_symlinked_hermes_config_is_refused_before_io(paired, capsys):
    home, start = paired
    server = start()
    write_config(home)
    target = home / "elsewhere.yaml"
    target.write_text(PLUGIN_OFF)
    (home / "config.yaml").symlink_to(target)
    code, out, _ = run(capsys, "status", "--home", str(home))
    assert code == 2 and server.actions == []


@pytest.mark.platforms("linux")
def test_untested_interpreter_fails_before_io(paired, capsys, monkeypatch):
    from hermes_keepassxc import envhelper
    home, start = paired
    server = start()
    write_config(home)
    monkeypatch.setattr(envhelper.sys, "version_info", (3, 15, 0))
    code, out, err = run(capsys, "read", "--home", str(home))
    assert code == 2 and out == "" and server.actions == []
    assert "3.14" in err and "3.15" in err
    assert_secret_free(err, home)
    assert not receipt_path(home).exists()


def _fallback_runtime():
    """Where the helper looks when multiplex strips XDG_RUNTIME_DIR. Never a live socket dir."""
    runtime = Path(f"/run/user/{os.getuid()}")
    taken = runtime.exists() and any(runtime.iterdir())
    if taken:
        pytest.skip("refusing a non-empty /run/user; this proof runs only in the isolated runner")
    runtime.mkdir(mode=0o700, exist_ok=True)
    runtime.chmod(0o700)
    return runtime


def _release_runtime(runtime):
    socket_path = runtime / fixture.SOCKET_NAME
    if socket_path.exists() or socket_path.is_symlink():
        socket_path.unlink()
    try:
        runtime.rmdir()
    except OSError:
        pass


def write_multiplex_files(home, tmp_path):
    launcher = tmp_path / "launch.py"
    launcher.write_text(chr(10).join([
        "import sys",
        f"sys.path.insert(0, {str(PLUGIN)!r})",
        "from hermes_keepassxc.envhelper import main",
        "sys.exit(main())",
        "",
    ]))
    command = f"{sys.executable} -I -B {launcher} read --home {home}"
    (home / "config.yaml").write_text(chr(10).join([
        "secrets:",
        "  command:",
        "    enabled: true",
        "    command: " + json.dumps(command),
        "    helper_timeout_seconds: 5",
        "",
    ]))


@pytest.mark.platforms("linux")
def test_multiplex_hydration_applies_the_mapped_key(paired, tmp_path):
    """The gateway path is hydrate_profile_secret_sources, not a CLI dotenv load.

    Multiplex gives the helper no XDG_RUNTIME_DIR, so the socket is the uid fallback.
    """
    pytest.importorskip("hermes_cli.env_loader")  # needs a Hermes core
    from hermes_cli.env_loader import hydrate_profile_secret_sources, reset_secret_source_cache
    from agent.secret_scope import (
        build_profile_secret_scope, get_secret, reset_secret_scope, set_multiplex_active, set_secret_scope,
    )
    from hermes_constants import reset_hermes_home_override, set_hermes_home_override
    home, _start = paired
    runtime = _fallback_runtime()
    server = fixture.Server(runtime)
    write_config(home)
    write_multiplex_files(home, tmp_path)
    set_multiplex_active(True)
    home_token = set_hermes_home_override(str(home))
    scope_token = None
    try:
        hydrated = hydrate_profile_secret_sources(home)
        scope_token = set_secret_scope(build_profile_secret_scope(home), profile_home=str(home))
        assert hydrated.get("FIXTURE_API_KEY") == SYNTHETIC
        assert get_secret("FIXTURE_API_KEY") == SYNTHETIC
        assert "get-logins" in server.actions
    finally:
        if scope_token is not None:
            reset_secret_scope(scope_token)
        reset_hermes_home_override(home_token)
        reset_secret_source_cache(home)
        set_multiplex_active(False)
        server.close()
        _release_runtime(runtime)


@pytest.mark.platforms("linux")
def test_multiplex_hydration_applies_nothing_when_the_helper_fails(paired, tmp_path):
    pytest.importorskip("hermes_cli.env_loader")  # needs a Hermes core
    from hermes_cli.env_loader import hydrate_profile_secret_sources, reset_secret_source_cache
    home, _start = paired
    runtime = _fallback_runtime()
    server = fixture.Server(runtime, "locked")
    write_config(home)
    write_multiplex_files(home, tmp_path)
    try:
        hydrated = hydrate_profile_secret_sources(home)
    finally:
        reset_secret_source_cache(home)
        server.close()
        _release_runtime(runtime)
    assert hydrated == {}
    assert SYNTHETIC not in hydrated.values()
