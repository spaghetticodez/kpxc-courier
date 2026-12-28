"""Static drift check of a Hermes source tree; modified copies of the core under test only."""
import importlib.util
import os
from pathlib import Path
import re
import shutil
import sys

import pytest

agent = pytest.importorskip("agent", reason="needs a Hermes source checkout on PYTHONPATH")
import fixture  # noqa: E402
from hermes_keepassxc import envhelper  # noqa: E402
sys.path.insert(0, str(fixture.HELPER.parent))
import courier as source  # noqa: E402  (the plugin's secret source maps categories onto ErrorKind)

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "hermes_drift_check.py"
CORE = Path(agent.__file__).resolve().parent.parent
FILES = ("agent/secret_sources/base.py", "agent/secret_sources/command.py", "agent/secret_sources/registry.py",
         "agent/redact.py", "agent/redact_secret_sources.py", "hermes_cli/env_loader.py")
# A private pre-0.23.2 edit that registered applied values; it must not count as exact redaction any more.
HOOK_DEF = "\n\ndef _register_applied_secret(value) -> None:\n    return None\n"


def load():
    spec = importlib.util.spec_from_file_location("hermes_drift_check", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def results(module, root):
    return {name: ok for name, ok, _detail in module.run(root)}


def copy_core(tmp_path):
    """The files the check reads, copied from the Hermes core under test (never modified in place)."""
    root = tmp_path / "core"
    for relative in FILES:
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(CORE / relative, root / relative)
    return root


def edit(root, relative, old, new, *, every=False):
    path = root / relative
    text = path.read_text(encoding="utf-8")
    assert (text.count(old) >= 1) if every else (text.count(old) == 1), (relative, old, text.count(old))
    path.write_text(text.replace(old, new), encoding="utf-8")


def test_core_under_test_passes_every_check(tmp_path, capsys):
    module = load()
    assert all(results(module, CORE).values())
    root = copy_core(tmp_path)
    assert module.main(["--hermes-source", str(root)]) == 0
    assert "PASS exact_redaction" in capsys.readouterr().out


@pytest.mark.parametrize("relative, old, new", [
    ("hermes_cli/env_loader.py", "publish_secret_source_values", "renamed_publish"),
    ("agent/redact.py", "redact_secret_source_values", "renamed_scrub"),
    ("agent/redact_secret_sources.py", "def redact_secret_source_values(", "def renamed_scrub("),
    ("agent/redact_secret_sources.py", "def publish_secret_source_values(", "def renamed_publish("),
])
def test_incomplete_exact_redaction_fails_only_that_check(tmp_path, relative, old, new):
    module = load()
    root = copy_core(tmp_path)
    edit(root, relative, old, new, every=True)
    found = results(module, root)
    assert found.pop("exact_redaction") is False
    assert all(found.values())


DIRECT = "redact_secret_source_values(redact_registered_vault_values(text))"
DELEGATE = "_redact_exact_values(text)"


@pytest.mark.parametrize("entry, helper, expected", [
    (f"text = {DIRECT}", None, True),
    (f"text = {DELEGATE}", f"return {DIRECT}", True),
    (f"text = {DELEGATE}", None, False),
    ("pass", f"return {DIRECT}", False),
    (DIRECT, None, False),
    (DELEGATE, f"return {DIRECT}", False),
    (f"text = {DELEGATE}", f"{DIRECT}; return text", False),
    (f"text = {DELEGATE}", "return redact_registered_vault_values(text)", False),
    ("text = _redact_exact_values(other)", f"return {DIRECT}", False),
    (f"if False: text = {DIRECT}", None, False),
    (f"return text; text = {DIRECT}", None, False),
    (f"text = {DELEGATE}", f"return text; return {DIRECT}", False),
])
def test_exact_redaction_requires_connected_scrub(tmp_path, entry, helper, expected):
    module = load()
    root = copy_core(tmp_path)
    code = f"def redact_sensitive_text(text):\n    {entry}\n    return text\n"
    if helper:
        code += f"def _redact_exact_values(text):\n    {helper}\n"
    (root / "agent/redact.py").write_text(code, encoding="utf-8")
    assert results(module, root)["exact_redaction"] is expected


def test_a_tree_without_the_redaction_module_fails_even_with_a_private_hook(tmp_path, capsys):
    module = load()
    root = copy_core(tmp_path)
    (root / "agent/redact_secret_sources.py").unlink()
    registry = root / "agent/secret_sources/registry.py"
    text = registry.read_text(encoding="utf-8")
    header = re.search(r"^class _Applier[^\n]*:\n", text, re.M)
    assert header is not None
    wired = "    def _hooked(self):\n        _register_applied_secret(None)\n\n"
    registry.write_text(text[:header.end()] + wired + text[header.end():] + HOOK_DEF, encoding="utf-8")
    assert results(module, root)["exact_redaction"] is False
    assert module.main(["--hermes-source", str(root)]) == 1
    assert "0.23.2" in capsys.readouterr().out


@pytest.mark.parametrize("relative, old, new, check", [
    ("agent/secret_sources/base.py", "SECRET_SOURCE_API_VERSION = 1", "SECRET_SOURCE_API_VERSION = 2",
     "api_version"),
    ("agent/secret_sources/base.py", '    NETWORK = "network"', "", "error_kinds"),
    ("agent/secret_sources/base.py", "def run_secret_cli(", "def renamed_cli(", "helper_cli"),
    ("agent/secret_sources/base.py", "def run_secret_cli(argv: Sequence[str], *, allow_env:",
     "def run_secret_cli(argv: Sequence[str], *, renamed_env:", "helper_cli"),
    ("agent/secret_sources/base.py", "timeout: float = DEFAULT_CLI_TIMEOUT_SECONDS) -> subprocess.CompletedProcess:",
     "renamed_timeout: float = DEFAULT_CLI_TIMEOUT_SECONDS) -> subprocess.CompletedProcess:", "helper_cli"),
])
def test_each_drift_fails_only_its_own_check(tmp_path, relative, old, new, check):
    module = load()
    root = copy_core(tmp_path)
    edit(root, relative, old, new)
    found = results(module, root)
    assert found.pop(check) is False
    assert all(found.values())
    assert module.main(["--hermes-source", str(root)]) == 1


# Keep legacy checks testable even when the real core uses python-dotenv (Hermes 1.0.1+).
LEGACY_COMMAND = r'''
_ENV_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")

def fetch(cfg):
    return cfg.get("helper_timeout_seconds", 3)

def unquote_dotenv_value(raw):
    t = raw.strip()
    return t[1:-1]

def _parse_dotenv_map(stdout):
    out = {}
    for line in stdout.splitlines():
        match = _ENV_LINE.match(line)
        if match:
            out[match.group(1)] = unquote_dotenv_value(match.group(2))
    return out
'''


def test_command_parser_is_separate_from_plugin_checks(tmp_path, capsys):
    module = load()
    root = copy_core(tmp_path)
    args = ["--hermes-source", str(root)]
    command = root / module.COMMAND
    command.write_text(LEGACY_COMMAND, encoding="utf-8")
    assert module.main([*args, "--command"]) == 0
    assert "PASS command_parser" in capsys.readouterr().out
    command.write_text('def _parse_dotenv_map(stdout):\n    return parse_dotenv_bindings_text(stdout)\n'
                       'timeout = cfg.get("helper_timeout_seconds")\n', encoding="utf-8")
    assert module.main(args) == 0
    assert not re.search(r"^(PASS|FAIL) command_parser\b", capsys.readouterr().out, re.M)
    assert module.main([*args, "--command"]) == 1
    assert "FAIL command_parser: secrets.command" in capsys.readouterr().out


@pytest.mark.parametrize("old, new", [
    ("return t[1:-1]", "return t[1:-1].strip()"),
    ("helper_timeout_seconds", "helper_timeout"),
    ("[A-Za-z_][A-Za-z0-9_]*", "[A-Z]+"),
    ("t = raw.strip()", "open('marker', 'w')\n    t = raw.strip()"),
])
def test_legacy_command_drift_is_still_refused(tmp_path, monkeypatch, old, new):
    module = load()
    root = copy_core(tmp_path)
    monkeypatch.chdir(tmp_path)
    (root / module.COMMAND).write_text(LEGACY_COMMAND.replace(old, new), encoding="utf-8")
    with pytest.raises(module.Drift):
        module.check_command_parser(root)
    assert not (tmp_path / "marker").exists()


def test_command_check_tracks_real_core_round_trip():
    from agent.secret_sources.command import _parse_dotenv_map
    module = load()
    faithful = all(_parse_dotenv_map(raw) == expected for raw, expected in module.PARSER_VECTORS)
    report = {name: ok for name, ok, _ in module.run(CORE, command=True)}
    assert report["command_parser"] is faithful
    assert all(source.parse(raw) == expected for raw, expected in module.PARSER_VECTORS)


def test_unreadable_or_non_hermes_tree_is_a_usage_error(tmp_path, capsys):
    module = load()
    assert module.main(["--hermes-source", str(tmp_path)]) == 2
    assert "not a Hermes source tree" in capsys.readouterr().err
    root = copy_core(tmp_path)
    (root / "agent/secret_sources/base.py").write_text("def broken(:\n", encoding="utf-8")
    assert results(module, root)["api_version"] is False


def test_output_is_one_fixed_line_per_check_without_file_contents(tmp_path, capsys):
    module = load()
    root = copy_core(tmp_path)
    sentinel = "synthetic-drift-sentinel-value"
    edit(root, "agent/secret_sources/base.py", "SECRET_SOURCE_API_VERSION = 1",
         f"SECRET_SOURCE_API_VERSION = 2  # {sentinel}")
    assert module.main(["--hermes-source", str(root)]) == 1
    out = capsys.readouterr().out
    assert sentinel not in out
    lines = out.splitlines()
    assert [line.split()[1].rstrip(":") for line in lines[-4:]] == [
        "api_version", "error_kinds", "helper_cli", "exact_redaction"]
    assert lines[-4].startswith("FAIL api_version: ")
    assert all(line.startswith("PASS ") for line in lines[-3:])


def test_required_error_kinds_track_the_source_mapping():
    module = load()
    used = {kind.name for kind in source.KINDS.values()} | {kind.name for kind in source.HINTS}
    assert set(module.REQUIRED_ERROR_KINDS) == used


def test_parser_vectors_are_exactly_what_the_env_helper_prints():
    module = load()
    assert module.PARSER_VECTORS
    for raw, expected in module.PARSER_VECTORS:
        cfg = {"map": {name: {"uuid": format(i, "032x")} for i, name in enumerate(expected)}}
        values = {format(i, "032x"): value for i, value in enumerate(expected.values())}
        assert envhelper.render(cfg, values) == raw


def test_default_source_is_the_operator_hermes_checkout(monkeypatch, tmp_path):
    module = load()
    monkeypatch.setenv("HOME", str(tmp_path))
    assert module.default_source() == Path(os.path.expanduser("~")) / ".hermes" / "hermes-agent"
