"""kpxc-courier: stdlib secret source that runs the helper in its own interpreter, never PyNaCl in Hermes.

A fake helper directory (a stdlib ``__main__.py`` driven by plan.json) stands in for ``helper/``, the way
peer plugins test against a fake CLI. The helper's own protocol is covered by test_env_helper.py.
"""
import json
import os
from pathlib import Path
import sys

import pytest

pytest.importorskip("agent.secret_sources.base", reason="needs a Hermes source checkout on PYTHONPATH")
from agent.secret_sources.base import ErrorKind  # noqa: E402
from tests.secret_sources.conformance import SecretSourceConformance  # noqa: E402

PLUGIN = Path(__file__).resolve().parents[1] / "kpxc-courier"
sys.path.insert(0, str(PLUGIN))  # the plugin directory itself, as installed
import courier  # noqa: E402
from courier import CourierSource  # noqa: E402

FAKE = '''import json, os, sys, time, signal
from pathlib import Path
here = Path(__file__).resolve().parent
plan = json.loads((here / "plan.json").read_text())
(here / "seen.json").write_text(json.dumps({"argv": sys.argv[1:], "stdin_is_devnull": os.path.samefile("/dev/null", "/proc/self/fd/0"),
    "parent_secret_visible": "PARENT_ONLY_SECRET" in os.environ, "executable": sys.executable,
    "isolated": bool(sys.flags.isolated), "no_bytecode": bool(sys.flags.dont_write_bytecode)}))
home = Path(sys.argv[sys.argv.index("--home") + 1])
if plan.get("receipt"):
    tmp = home / "keepassxc" / ".r-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, json.dumps({"version": 1, "category": plan["receipt"], "exit": plan.get("exit", 2),
                             "time": "2026-11-21T00:00:00Z"}).encode())
    os.close(fd)
    os.chmod(tmp, plan.get("receipt_mode", 0o600))
    if plan.get("receipt_symlink"):
        os.rename(tmp, here / "elsewhere.json")
        os.symlink(here / "elsewhere.json", home / "keepassxc" / "read-failure.json")
    else:
        os.rename(tmp, home / "keepassxc" / "read-failure.json")
sys.stdout.write(plan.get("stdout", ""))
sys.stderr.write(plan.get("stderr", ""))
sys.stdout.flush()
time.sleep(plan.get("sleep", 0))
if plan.get("kill"):
    os.kill(os.getpid(), signal.SIGKILL)
sys.exit(plan.get("exit", 0))
'''


@pytest.fixture
def helper(tmp_path, monkeypatch):
    """A fake ``helper/`` directory that the courier starts with the configured interpreter."""
    directory = tmp_path / "plugin" / "helper"
    directory.mkdir(parents=True)
    (directory / "__main__.py").write_text(FAKE)
    monkeypatch.setattr(courier, "HELPER_DIR", directory)

    def plan(**kwargs):
        (directory / "plan.json").write_text(json.dumps(kwargs))
    plan.directory = directory
    plan.seen_path = directory / "seen.json"
    plan.seen = lambda: json.loads(plan.seen_path.read_text())
    return plan


@pytest.fixture
def home(tmp_path):
    path = tmp_path / "profile-home"
    (path / "keepassxc").mkdir(parents=True, mode=0o700)
    return path


def cfg(helper, **extra):
    return {"enabled": True, "python": sys.executable, **extra}


@pytest.mark.platforms("linux")
def test_reads_helper_values_for_the_given_profile_home(helper, home):
    helper(stdout='FIXTURE_API_KEY="fixture-value-1"\n')
    result = CourierSource().fetch(cfg(helper), home)
    assert result.ok and result.secrets == {"FIXTURE_API_KEY": "fixture-value-1"}
    assert helper.seen()["argv"] == ["read", "--home", str(home)]


class TestSidecarConformance(SecretSourceConformance):
    @pytest.fixture
    def source(self):
        return CourierSource()


@pytest.mark.platforms("linux")
def test_helper_runs_isolated_without_bytecode_on_the_configured_interpreter(helper, home):
    helper(stdout='FIXTURE_API_KEY="fixture-value-1"\n')
    assert CourierSource().fetch(cfg(helper), home).ok
    seen = helper.seen()
    assert seen["isolated"] and seen["no_bytecode"]
    assert os.path.samefile(seen["executable"], sys.executable)
    assert not list(helper.directory.rglob("__pycache__"))


def test_default_helper_directory_is_inside_the_installed_plugin(monkeypatch):
    monkeypatch.undo()
    assert courier.HELPER_DIR == PLUGIN / "helper"
    assert (courier.HELPER_DIR / "__main__.py").is_file()


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("problem", ["missing", "relative", "nonexistent", "directory", "not_executable", "not_text"])
def test_python_must_be_an_absolute_executable_file(helper, home, tmp_path, problem):
    helper(stdout='FIXTURE_API_KEY="fixture-value-1"\n')
    plain = tmp_path / "plain-file"
    plain.write_text("not a program\n")
    plain.chmod(0o600)
    value = {"missing": None, "relative": "bin/python", "nonexistent": str(home / "absent"),
             "directory": str(home), "not_executable": str(plain), "not_text": 3}[problem]
    config = {"enabled": True} if value is None else {"enabled": True, "python": value}
    source = CourierSource()
    result = source.fetch(config, home)
    assert not result.ok and not result.secrets
    assert result.error_kind is ErrorKind.BINARY_MISSING
    assert "python" in source.remediation(result.error_kind, config)
    assert not helper.seen_path.exists()


@pytest.mark.platforms("linux")
def test_old_helper_key_alone_is_not_a_configuration(helper, home):
    helper(stdout='FIXTURE_API_KEY="fixture-value-1"\n')
    result = CourierSource().fetch({"enabled": True, "helper": sys.executable}, home)
    assert not result.ok and result.error_kind is ErrorKind.BINARY_MISSING
    assert not helper.seen_path.exists()


@pytest.mark.platforms("linux")
def test_missing_helper_directory_is_binary_missing_and_runs_nothing(helper, home):
    helper(stdout='FIXTURE_API_KEY="fixture-value-1"\n')
    (helper.directory / "__main__.py").unlink()
    result = CourierSource().fetch(cfg(helper), home)
    assert not result.ok and result.error_kind is ErrorKind.BINARY_MISSING
    assert not helper.seen_path.exists()


EXPECTED_KINDS = {"locked": ErrorKind.AUTH_FAILED, "association": ErrorKind.AUTH_FAILED,
                  "unapproved": ErrorKind.AUTH_FAILED,
                  "state": ErrorKind.AUTH_FAILED, "unavailable": ErrorKind.NETWORK, "timeout": ErrorKind.TIMEOUT,
                  "config": ErrorKind.REF_INVALID, "scope": ErrorKind.REF_INVALID,
                  "conflict": ErrorKind.REF_INVALID, "keepassxc_bug": ErrorKind.REF_INVALID,
                  "dependency": ErrorKind.BINARY_MISSING,
                  "platform": ErrorKind.BINARY_MISSING, "protocol": ErrorKind.INTERNAL,
                  "busy": ErrorKind.INTERNAL, "internal": ErrorKind.INTERNAL}


def test_every_helper_category_has_a_kind():
    """Against the helper shipped in this plugin directory, loaded privately so no other test's imports move."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("_kpxc_courier_helper_errors",
                                                  PLUGIN / "helper" / "hermes_keepassxc" / "errors.py")
    errors = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(errors)
    assert set(EXPECTED_KINDS) == set(errors.MESSAGES) | {"internal"}
    assert set(courier.KINDS) == set(EXPECTED_KINDS)


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("category", sorted(EXPECTED_KINDS))
def test_fresh_failure_receipt_sets_kind_and_hint(helper, home, category):
    helper(receipt=category, exit=3 if category == "internal" else 2,
           stdout='LEAK_NAME="fixture-stdout-secret"\n', stderr="fixture-stderr-secret\n")
    source = CourierSource()
    result = source.fetch(cfg(helper), home)
    assert not result.ok and not result.secrets
    assert result.error_kind is EXPECTED_KINDS[category]
    assert category in result.error
    assert "fixture-stdout-secret" not in result.error and "fixture-stderr-secret" not in result.error
    assert source.remediation(result.error_kind, cfg(helper))


@pytest.mark.platforms("linux")
def test_stale_failure_receipt_is_not_trusted(helper, home):
    helper(receipt="locked", exit=2)
    assert CourierSource().fetch(cfg(helper), home).error_kind is ErrorKind.AUTH_FAILED
    helper(exit=2)  # fails again without writing a receipt: the old "locked" one is stale
    result = CourierSource().fetch(cfg(helper), home)
    assert result.error_kind is ErrorKind.INTERNAL and "locked" not in result.error


@pytest.mark.platforms("linux")
def test_killed_helper_is_internal_and_returns_nothing(helper, home):
    helper(stdout='FIXTURE_API_KEY="fixture-value-1"\n', kill=True)
    result = CourierSource().fetch(cfg(helper), home)
    assert not result.ok and not result.secrets and result.error_kind is ErrorKind.INTERNAL


@pytest.mark.platforms("linux")
def test_fetch_deadline_never_caps_the_helper_timeout(helper, home, monkeypatch):
    """The helper's env.json deadline (max 10s) must not be cut short by a smaller plugin timeout."""
    calls = []
    real = courier.run_secret_cli

    def spy(argv, **kwargs):
        calls.append(kwargs)
        return real(argv, **kwargs)

    monkeypatch.setattr(courier, "run_secret_cli", spy)
    helper(stdout='FIXTURE_API_KEY="fixture-value-1"\n')
    source = CourierSource()
    assert source.fetch_timeout_seconds(cfg(helper, timeout_seconds=0.5)) == 12
    assert source.fetch(cfg(helper, timeout_seconds=0.5), home).ok
    assert calls == [{"allow_env": ("XDG_RUNTIME_DIR",), "timeout": 10}]
    assert source.fetch_timeout_seconds(cfg(helper, timeout_seconds=20)) == 22
    assert source.fetch(cfg(helper, timeout_seconds=20), home).ok
    assert calls[-1] == {"allow_env": ("XDG_RUNTIME_DIR",), "timeout": 20}


@pytest.mark.platforms("linux")
def test_helper_timeout_exception_is_timeout_kind(helper, home, monkeypatch):
    import subprocess

    def raise_timeout(argv, **kwargs):
        raise RuntimeError("timed out") from subprocess.TimeoutExpired(argv, 1)

    monkeypatch.setattr(courier, "run_secret_cli", raise_timeout)
    helper(stdout='FIXTURE_API_KEY="fixture-value-1"\n')
    result = CourierSource().fetch(cfg(helper, timeout_seconds=0.5), home)
    assert not result.ok and not result.secrets and result.error_kind is ErrorKind.TIMEOUT


@pytest.mark.platforms("linux")
def test_unrunnable_interpreter_is_binary_missing_not_timeout(helper, home, tmp_path):
    helper(stdout='FIXTURE_API_KEY="fixture-value-1"\n')
    broken = tmp_path / "python"
    broken.write_text("#!/nonexistent/interpreter\n")
    broken.chmod(0o700)
    result = CourierSource().fetch(cfg(helper, python=str(broken)), home)
    assert not result.ok and result.error_kind is ErrorKind.BINARY_MISSING


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("stdout", [
    "", "FIXTURE_API_KEY=fixture-value-1\n", 'FIXTURE_API_KEY="fixture-value-1"\njunk line\n',
    'FIXTURE_API_KEY="fixture-value-1"\nFIXTURE_API_KEY="fixture-value-2"\n',
    'FIXTURE_API_KEY="fixture\tvalue-1"\n', '1BAD="fixture-value-1"\n'])
def test_malformed_helper_output_returns_nothing(helper, home, stdout):
    helper(stdout=stdout)
    result = CourierSource().fetch(cfg(helper), home)
    assert not result.ok and not result.secrets and result.error_kind is ErrorKind.INTERNAL
    assert "fixture-value" not in result.error


@pytest.mark.platforms("linux")
def test_value_with_inner_quote_is_kept_exactly(helper, home):
    helper(stdout='FIXTURE_API_KEY="fix"ture"\nSECOND_KEY="x y"\n')
    assert CourierSource().fetch(cfg(helper), home).secrets == {"FIXTURE_API_KEY": 'fix"ture',
                                                                     "SECOND_KEY": "x y"}


@pytest.mark.platforms("linux")
def test_helper_gets_closed_stdin_and_no_parent_secrets(helper, home, monkeypatch):
    monkeypatch.setenv("PARENT_ONLY_SECRET", "parent-value")
    helper(stdout='FIXTURE_API_KEY="fixture-value-1"\n')
    assert CourierSource().fetch(cfg(helper), home).ok
    seen = helper.seen()
    assert seen["stdin_is_devnull"] and not seen["parent_secret_visible"]


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("unsafe", [{"receipt_mode": 0o644}, {"receipt_symlink": True}])
def test_unsafe_failure_receipt_is_ignored(helper, home, unsafe):
    helper(receipt="locked", exit=2, **unsafe)
    result = CourierSource().fetch(cfg(helper), home)
    assert result.error_kind is ErrorKind.INTERNAL and "locked" not in result.error


def test_module_imports_without_pynacl():
    import subprocess
    code = ("import sys; sys.modules['nacl'] = None; sys.path.insert(0, sys.argv[1]); import courier; "
            "print(sorted(m for m in sys.modules if m.startswith(('hermes_keepassxc', 'nacl', 'courier'))))")
    out = subprocess.run([sys.executable, "-c", code, str(PLUGIN)], capture_output=True, text=True, check=True).stdout
    assert out.strip() == "['courier', 'nacl']"  # 'nacl' is only the None blocker set above, never imported


def test_hints_name_the_active_profile_commands_not_the_interpreter(helper, home):
    source = CourierSource()
    for kind in (ErrorKind.AUTH_FAILED, ErrorKind.REF_INVALID, ErrorKind.INTERNAL):
        hint = source.remediation(kind, cfg(helper))
        assert "hermes kpxc status" in hint and "hermes -p <profile> kpxc" in hint
        assert sys.executable not in hint and str(courier.HELPER_DIR) not in hint
    assert "hermes kpxc associate" in source.remediation(ErrorKind.AUTH_FAILED, cfg(helper))
    assert "hermes kpxc consent" in source.remediation(ErrorKind.AUTH_FAILED, cfg(helper))
    assert "hermes kpxc map list" in source.remediation(ErrorKind.REF_INVALID, cfg(helper))
    assert "retry" in source.remediation(ErrorKind.INTERNAL, cfg(helper))


def test_non_string_receipt_category_is_not_a_diagnostic(helper, home):
    helper(receipt=["unapproved"], exit=2)
    result = CourierSource().fetch(cfg(helper), home)
    assert result.error_kind is ErrorKind.INTERNAL and "unapproved" not in result.error


@pytest.mark.parametrize("config", [{}, {"python": "relative/python"}, {"python": 7}, None])
def test_hints_never_echo_a_bad_path(config):
    source = CourierSource()
    for kind in ErrorKind:
        text = source.remediation(kind, config)
        assert "hermes-keepassxc-env" not in text and "relative/python" not in text
    assert "hermes kpxc status" in source.remediation(ErrorKind.INTERNAL, config)


def test_config_schema_names_the_venv_interpreter():
    schema = CourierSource().config_schema()
    assert set(schema) == {"enabled", "python", "timeout_seconds", "override_existing", "notify"}
    assert "venv" in schema["python"]["description"] and "PyNaCl" in schema["python"]["description"]
    assert schema["enabled"]["default"] is False and schema["override_existing"]["default"] is False
    assert schema["notify"]["default"] is False


_OMIT = object()


@pytest.mark.platforms("linux")
@pytest.mark.parametrize(("notify", "opted_in"), [
    (True, True),
    (False, False),
    (None, False),
    pytest.param(_OMIT, False, id="missing"),
    ("true", False),
    ("True", False),
    ("yes", False),
    ("on", False),
    ("false", False),
    ("null", False),
    (1, False),
    ("1", False),
])
def test_notify_flag_and_grace_only_for_boolean_true(helper, home, monkeypatch, notify, opted_in):
    calls = []
    real = courier.run_secret_cli

    def spy(argv, **kwargs):
        calls.append((list(argv), kwargs))
        return real(argv, **kwargs)

    monkeypatch.setattr(courier, "run_secret_cli", spy)
    helper(stdout='FIXTURE_API_KEY="fixture-value-1"\n')
    config = cfg(helper, timeout_seconds=4)
    if notify is not _OMIT:
        config["notify"] = notify
    result = CourierSource().fetch(config, home)
    expected = ["read", "--notify", "--home", str(home)] if opted_in else ["read", "--home", str(home)]
    (argv, options), = calls
    assert result.ok and result.secrets == {"FIXTURE_API_KEY": "fixture-value-1"}
    assert helper.seen()["argv"] == expected and argv[4:] == expected
    assert options == {"allow_env": ("XDG_RUNTIME_DIR",), "timeout": 10 + (1.25 if opted_in else 0)}


@pytest.mark.platforms("linux")
def test_notified_read_failure_keeps_receipt_category(helper, home, monkeypatch):
    calls = []
    real = courier.run_secret_cli

    def spy(argv, **kwargs):
        calls.append(kwargs)
        return real(argv, **kwargs)

    monkeypatch.setattr(courier, "run_secret_cli", spy)
    helper(receipt="locked", exit=2, stdout='LEAK_NAME="fixture-stdout-secret"\n',
           stderr="notify-send failed: fixture-stderr-secret\n")
    result = CourierSource().fetch(cfg(helper, notify=True, timeout_seconds=4), home)
    assert not result.ok and not result.secrets
    assert result.error_kind is ErrorKind.AUTH_FAILED
    assert result.error == "KeePassXC read failed: locked."
    assert "fixture" not in result.error and "notify" not in result.error
    assert helper.seen()["argv"] == ["read", "--notify", "--home", str(home)]
    assert calls == [{"allow_env": ("XDG_RUNTIME_DIR",), "timeout": 10 + 1.25}]
