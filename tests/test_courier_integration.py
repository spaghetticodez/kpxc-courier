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
def test_notification_attempts_across_helper_processes_preserve_auth_failure(paired, tmp_path, monkeypatch):
    """Use the real plugin and helper subprocess, but never a desktop bus or real notifier."""
    import shutil
    from test_env_helper import fake_notifier

    home, start = paired
    server = start("locked")
    write_config(home)
    staged = tmp_path / "helper"
    shutil.copytree(fixture.HELPER, staged, ignore=shutil.ignore_patterns("__pycache__"))
    stub = fake_notifier(tmp_path, 'printf "%s\\n" "$*" >> "$0.args"\nexit 7\n')
    (staged / "__main__.py").write_text(
        "import sys\nfrom hermes_keepassxc import envhelper\n"
        f"envhelper.NOTIFY_SEND = ({str(stub)!r},)\nsys.exit(envhelper.main())\n", encoding="utf-8")
    monkeypatch.setattr(courier, "HELPER_DIR", staged)
    source = CourierSource()
    opted_in = {**CONFIG, "notify": True}
    notices = tmp_path / "notify-send.args"
    state = home / "keepassxc"

    def failed(cfg, category):
        previous = courier.receipt_identity(home)
        result = source.fetch(cfg, home)
        assert not result.ok and not result.secrets and result.error_kind is ErrorKind.AUTH_FAILED
        assert category in result.error and courier.fresh_category(home, previous) == category

    failed(CONFIG, "locked")
    assert not notices.exists() and not (state / "notice-times.json").exists()
    failed(opted_in, "locked")
    assert notices.is_file()
    failed(opted_in, "locked")
    server.fault = None
    assert source.fetch(opted_in, home).secrets == {"FIXTURE_API_KEY": SYNTHETIC}
    before = list(server.actions)
    write_config(home, {**ENV_CFG, "map": {"FIXTURE_API_KEY": {"uuid": "e" * 32, "field": "password"}}})
    failed(opted_in, "unapproved")
    assert server.actions == before
    write_config(home)
    server.fault = "locked"
    failed(opted_in, "locked")
    text = notices.read_text(encoding="utf-8")
    assert len(text.splitlines()) == 2
    for private in (SYNTHETIC, "FIXTURE_API_KEY", fixture.ENTRY, str(home), "env.json"):
        assert private not in text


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


@pytest.mark.platforms("linux")
def test_manual_cli_round_trip_real_helper(paired, monkeypatch, capsys):
    import argparse
    import hermes_cli.config
    import hermes_constants
    import io

    home, start = paired
    server = start()
    server.version = "2.8.0"
    parser = argparse.ArgumentParser()
    courier.setup_cli(parser)
    monkeypatch.setattr(hermes_constants, "get_hermes_home", lambda: home)
    monkeypatch.setattr(hermes_cli.config, "load_config", lambda: {"secrets": {"kpxc_courier": CONFIG}})
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    def invoke(*args, expected=0):
        rc = courier.cli_main(parser.parse_args(args))
        out, err = capsys.readouterr()
        assert rc == expected and SYNTHETIC not in out + err and str(home) not in out + err
        return err if expected else out

    first = ("map", "add", "EXAMPLE_KEY", fixture.ENTRY)
    assert "--group" in invoke(*first, expected=2)
    assert "--entries-have-urls" in invoke(*first, "--group", "Dedicated", expected=2)
    assert "get-logins" not in server.actions
    assert "approved" in invoke(*first, "--group", "Dedicated", "--entries-have-urls")
    assert "already mapped" in invoke(*first, expected=2)
    assert "last" in invoke("map", "remove", "EXAMPLE_KEY", expected=2)
    before = list(server.actions)
    assert "no keys" in invoke("map", "add", "NEXT_KEY", "e" * 32, "--no-consent", "--entries-have-urls")
    assert "not approved yet" in invoke("map", "list") and server.actions == before
    assert "NEXT_KEY" in invoke("status")
    assert "2 configured" in invoke("consent")
    assert "Removed NEXT_KEY" in invoke("map", "remove", "NEXT_KEY")
    assert "ready" in invoke("status")
    assert "association removed" in invoke("unpair")
    assert "associated" in invoke("associate")
    assert "association replaced" in invoke("associate", "--replace")
