"""kpxc-courier with the REAL helper shipped in the plugin directory, against the encrypted socket fixture."""
import json
import sys

import pytest

pytest.importorskip("agent.secret_sources.base", reason="needs a Hermes source checkout on PYTHONPATH")
import fixture  # noqa: E402
from fixture import SYNTHETIC, paired  # noqa: F401, E402
from test_env_helper import ENV_CFG, write_config  # noqa: E402
from agent.secret_sources.base import ErrorKind  # noqa: E402
sys.path.insert(0, str(fixture.HELPER.parent))
import courier  # noqa: E402
from courier import CourierSource  # noqa: E402

# The test interpreter has PyNaCl, like the user's helper venv; the plugin's own helper/ is started.
CONFIG = {"enabled": True, "python": sys.executable}


def test_the_real_helper_directory_is_the_one_started():
    assert courier.HELPER_DIR == fixture.HELPER


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("value", [SYNTHETIC, 'in "quotes"', '"wrapped"', r"a\tb"])
def test_real_helper_value_reaches_the_source(paired, monkeypatch, value):
    home, start = paired
    monkeypatch.setattr(fixture, "SYNTHETIC", value)
    write_config(home, ENV_CFG)
    server = start()
    result = CourierSource().fetch(CONFIG, home)
    assert result.ok and result.secrets == {"FIXTURE_API_KEY": value}
    assert "get-logins" in server.actions
    assert not list(fixture.HELPER.rglob("__pycache__"))


@pytest.mark.platforms("linux")
def test_real_helper_rejects_new_uuid_before_socket_access(paired):
    home, start = paired
    server = start()
    write_config(home)
    source = CourierSource()
    assert source.fetch(CONFIG, home).ok
    before = list(server.actions)
    write_config(home, {**ENV_CFG, "map": {"FIXTURE_API_KEY": {"uuid": "e" * 32, "field": "password"}}})
    result = source.fetch(CONFIG, home)
    assert not result.ok and not result.secrets and server.actions == before
    assert result.error_kind is ErrorKind.AUTH_FAILED and "unapproved" in result.error
    assert SYNTHETIC not in result.error and "FIXTURE_API_KEY" not in result.error


@pytest.mark.platforms("linux")
def test_real_helper_locked_gui_is_auth_failed_with_fresh_receipt(paired):
    home, start = paired
    write_config(home, ENV_CFG)
    start("locked")
    result = CourierSource().fetch(CONFIG, home)
    assert not result.ok and not result.secrets
    assert result.error_kind is ErrorKind.AUTH_FAILED and "locked" in result.error
    assert SYNTHETIC not in result.error
    receipt = json.loads((home / "keepassxc" / "read-failure.json").read_text())
    assert receipt["category"] == "locked"


@pytest.mark.platforms("linux")
def test_an_installed_copy_of_the_plugin_directory_is_self_contained(paired, tmp_path):
    """What a catalog install receives (the subdirectory alone) can read without the rest of the repository."""
    import os
    import shutil
    import subprocess
    home, start = paired
    write_config(home, ENV_CFG)
    start()
    installed = tmp_path / "plugins" / "kpxc-courier"
    shutil.copytree(fixture.HELPER.parent, installed, ignore=shutil.ignore_patterns("__pycache__"))
    proc = subprocess.run([sys.executable, "-I", "-B", str(installed / "helper"), "read", "--home", str(home)],
                          capture_output=True, text=True, cwd="/", timeout=30,
                          env={"XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"]})
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, f'FIXTURE_API_KEY="{SYNTHETIC}"\n', "")
