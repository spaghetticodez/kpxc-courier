"""The helper ships inside the plugin directory, imports nothing from Hermes and starts from there.

A catalog install delivers `kpxc-courier/` at the reviewed commit, so the helper source is covered by
the same pin and scan as the plugin. The user's venv holds only PyNaCl; the helper is started as
`<venv>/bin/python -I -B <plugin dir>/helper <action> --home <profile home>`.
"""
import ast
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

import fixture
from fixture import SYNTHETIC, paired  # noqa: F401

REPO = Path(__file__).resolve().parents[1]
HELPER = REPO / "kpxc-courier" / "helper"
PACKAGE = HELPER / "hermes_keepassxc"
HERMES_ROOTS = {"agent", "hermes_cli", "hermes_constants", "hermes_platform", "tools", "gateway", "pm"}
ENV_CFG = {**fixture.CFG, "map": {"FIXTURE_API_KEY": {"uuid": fixture.ENTRY, "field": "password"}}}


def hermes_imports(path):
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        names = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module]
        found += [f"{path.name}:{node.lineno}:{name}" for name in names if name.split(".")[0] in HERMES_ROOTS]
    return found


def test_helper_package_is_inside_the_plugin_directory_only():
    assert sorted(p.name for p in PACKAGE.glob("*.py")) == [
        "__init__.py", "config.py", "envhelper.py", "errors.py", "protocol.py", "service.py", "state.py"]
    assert (HELPER / "__main__.py").is_file()
    assert not (REPO / "hermes_keepassxc").exists()  # one copy: no second package to drift


def test_no_helper_module_imports_hermes():
    sources = sorted(PACKAGE.glob("*.py")) + [HELPER / "__main__.py", Path(fixture.__file__)]
    assert [hit for path in sources for hit in hermes_imports(path)] == []


def test_tests_exercise_the_plugin_directory_copy():
    import hermes_keepassxc
    assert Path(hermes_keepassxc.__file__).resolve().is_relative_to(PACKAGE.resolve())


def launch(*argv, runtime):
    """The documented command form, from another directory, with only the socket location inherited."""
    return subprocess.run([sys.executable, "-I", "-B", str(HELPER), *argv], capture_output=True, text=True,
                          cwd="/", env={"XDG_RUNTIME_DIR": runtime, "PYTHONPATH": "/nonexistent"}, timeout=30)


@pytest.mark.platforms("linux")
def test_launcher_reads_under_isolated_mode_without_hermes_or_bytecode(paired):
    home, start = paired
    server = start()
    (home / "keepassxc" / "env.json").write_text(json.dumps(ENV_CFG))
    (home / "keepassxc" / "env.json").chmod(0o600)
    proc = launch("read", "--home", str(home), runtime=os.environ["XDG_RUNTIME_DIR"])
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, f'FIXTURE_API_KEY="{SYNTHETIC}"\n', "")
    assert "get-logins" in server.actions
    assert not list(HELPER.rglob("__pycache__"))


@pytest.mark.platforms("linux")
def test_launcher_failure_is_a_fixed_diagnostic_with_exit_2(paired):
    home, start = paired
    start("locked")
    (home / "keepassxc" / "env.json").write_text(json.dumps(ENV_CFG))
    (home / "keepassxc" / "env.json").chmod(0o600)
    proc = launch("read", "--home", str(home), runtime=os.environ["XDG_RUNTIME_DIR"])
    assert proc.returncode == 2 and proc.stdout == ""
    assert "locked" in proc.stderr and SYNTHETIC not in proc.stderr and "Traceback" not in proc.stderr
