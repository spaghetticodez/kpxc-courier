"""`kpxc-courier/` installs as the catalog plugin: dependency-free for Hermes, registers the stdlib
secret source and its commands, validates cleanly on unmodified stock Hermes (public surfaces only), and
carries the helper source plus a hash-locked requirements file for the user's own venv. The repository
root is neither a directory plugin nor a Python package."""
from pathlib import Path
import re
import shutil
import sys
import tomllib

import pytest

pytest.importorskip("hermes_cli.plugin_validate", reason="needs a Hermes source checkout on PYTHONPATH")
from hermes_cli.plugin_validate import validate_plugin_dir  # noqa: E402
from hermes_cli.plugins_manifest import parse_manifest_file, version_satisfies  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PLUGIN = REPO / "kpxc-courier"
FLOOR = ">=0.23.2"  # oldest release that exact-redacts applied secret-source values


def stage(tmp_path):
    """Exactly what a catalog install (`subdir: kpxc-courier`) receives."""
    target = tmp_path / "kpxc-courier"
    shutil.copytree(PLUGIN, target, ignore=shutil.ignore_patterns("__pycache__"))
    return target


def manifest():
    parsed = parse_manifest_file(PLUGIN / "plugin.yaml", PLUGIN, "user", "")
    assert parsed is not None
    return parsed


def test_manifest_names_the_unofficial_courier_without_python_dependencies():
    parsed = manifest()
    assert parsed.name == "kpxc-courier" and parsed.kind == "standalone"
    assert parsed.python_dependencies == []
    assert re.fullmatch(r"\d+\.\d+\.\d+", parsed.version)  # the one version: plugin and helper ship together
    assert "github.com/spaghetticodez/kpxc-courier" in (PLUGIN / "plugin.yaml").read_text(encoding="utf-8")
    assert "unofficial" in parsed.description.lower() and "KeePassXC" in parsed.description
    assert parsed.requires_hermes == FLOOR and parsed.license == "MIT"


def test_version_floor_admits_the_tested_base_and_refuses_older():
    spec = manifest().requires_hermes
    assert version_satisfies(spec, "0.23.2") and version_satisfies(spec, "0.23.6")
    assert not version_satisfies(spec, "0.23.1") and not version_satisfies(spec, "0.22.9")


def test_plugin_directory_ships_its_license_and_readme():
    assert (PLUGIN / "LICENSE").read_bytes() == (REPO / "LICENSE").read_bytes()
    assert (PLUGIN / "README.md").is_file()


def test_repository_root_is_not_a_directory_plugin_or_a_python_package():
    assert not (REPO / "plugin.yaml").exists() and not (REPO / "__init__.py").exists()
    root = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    assert set(root) == {"tool"}  # lint configuration only: nothing to build, install or resolve
    assert not (PLUGIN / "pyproject.toml").exists()


def test_helper_requirements_are_exact_pins_with_hashes():
    """Catalog rule 17: what the user's machine fetches at setup time is pinned by checksum."""
    text = (PLUGIN / "helper" / "requirements.txt").read_text(encoding="utf-8")
    assert "--only-binary" in text  # never build native code from an sdist
    logical = re.sub(r"\\\n\s*", " ", text)
    pins = {}
    for line in logical.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "--only-binary")):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([0-9][0-9.]*)((?:\s+--hash=sha256:[0-9a-f]{64})+)", line)
        assert match, line[:60]
        pins[match.group(1).lower()] = match.group(2)
    assert set(pins) == {"pynacl", "cffi", "pycparser"}
    assert pins["pynacl"].startswith("1.6.")  # the range the helper was written and tested against


def test_plugin_registers_the_courier_source_and_commands():
    calls = []

    class Ctx:
        def __getattr__(self, name):
            return lambda *args, **kwargs: calls.append((name, args))

    before = set(sys.modules)
    sys.path.insert(0, str(REPO))
    try:
        module = __import__(PLUGIN.name)  # the directory plugin package, as Hermes loads it
        module.register(Ctx())
        loaded = set(sys.modules) - before
    finally:
        sys.path.remove(str(REPO))
        for name in [m for m in sys.modules if m == PLUGIN.name or m.startswith(PLUGIN.name + ".")]:
            del sys.modules[name]
    assert [name for name, _args in calls] == ["register_secret_source", "register_cli_command", "register_command"]
    assert calls[1][1][0] == calls[2][1][0] == "kpxc"
    source = calls[0][1][0]
    assert source.name == "kpxc_courier" and "KeePassXC" in source.label
    # Loading and registering the plugin pulls in neither PyNaCl nor the helper package.
    assert not [m for m in loaded if m.split(".")[0] in ("nacl", "hermes_keepassxc")]


def test_catalog_validation_passes_cleanly(tmp_path):
    report = validate_plugin_dir(stage(tmp_path))
    assert report.ok, report.failures
    checks = {name: (ok, detail) for name, ok, detail in report.checks}
    assert checks["python dependencies"] == (True, "external runtime (plugin manages its own)")
    assert checks["requires_hermes"] == (True, f"spec {FLOOR!r} parses")
    assert checks["security scan"] == (True, "safe"), report.warnings
    assert (PLUGIN / "helper" / "hermes_keepassxc" / "protocol.py").is_file()
    assert not [w for w in report.warnings if w.startswith("private core imports")], report.warnings


def test_validation_still_flags_a_new_private_core_import(tmp_path):
    target = stage(tmp_path)
    (target / "private_probe.py").write_text("from agent.redact import register_vault_redaction_value\n",
                                             encoding="utf-8")
    report = validate_plugin_dir(target)
    assert any("agent.redact.register_vault_redaction_value" in w for w in report.warnings
               if w.startswith("private core imports"))


def test_pm_installs_nothing_and_builds_no_environment_for_the_courier(tmp_path):
    from pm.plugin_declarations import read_python_declaration
    declaration = read_python_declaration(stage(tmp_path))
    assert declaration.external and declaration.install_requirements == ()
    # PM's "puts packages in the shared environment" verdict; older cores call it is_member.
    verdict = getattr(declaration, "installs_packages", None)
    assert (declaration.is_member if verdict is None else verdict) is False
