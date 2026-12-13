"""Local /kpxc reads only the owning profile's bounded helper receipts."""
import json
import os

import pytest

pytest.importorskip("agent.secret_sources.base", reason="needs a Hermes source checkout on PYTHONPATH")
from test_courier import home  # noqa: E402,F401
from hermes_cli.plugin_command_dispatch import invoke_plugin_command  # noqa: E402
import courier  # noqa: E402

SUCCESS = {"version": 1, "time": "2026-12-13T01:02:03Z", "count": 2}
FAILURE = {"version": 1, "time": "2026-12-13T01:03:04Z", "category": "locked", "exit": 2}


def plant(home, body, *, failure=False):
    path = home / "keepassxc" / ("read-failure.json" if failure else "read-success.json")
    path.write_text(json.dumps(body))
    path.chmod(0o600)
    return path


def test_reports_delivery_not_application(home):
    assert "no load recorded" in courier.load_status(home)
    plant(home, SUCCESS)
    assert courier.load_status(home) == "KeePassXC: last delivery: 2 value(s) at 2026-12-13T01:02:03Z."
    plant(home, FAILURE, failure=True)
    text = courier.load_status(home)
    assert "last read failed: locked at 2026-12-13T01:03:04Z" in text
    assert "Previous delivery: 2 value(s) at 2026-12-13T01:02:03Z" in text
    assert "applied" not in text


@pytest.mark.parametrize("category", sorted(courier.KINDS))
def test_fixed_categories_no_names_or_paths(home, category):
    plant(home, {**FAILURE, "category": category, "exit": 3 if category == "internal" else 2}, failure=True)
    text = courier.load_status(home)
    assert category in text and "/" not in text and "env.json" not in text and "EXAMPLE_KEY" not in text
    if category == "unapproved":
        assert "hermes kpxc consent" in text and "Unlock" not in text


@pytest.mark.parametrize("change", [{"count": True}, {"count": 0}, {"count": 33}, {"count": "2"}, {"count": 1.5},
                                    {"version": True}, {"version": 2}, {"time": "2026-02-31T12:00:00Z"},
                                    {"time": "2026-12-13T01:00:00Z\n"}, {"time": ["synthetic-canary"]},
                                    {"extra": "synthetic-canary"}])
def test_bad_success_is_ignored(home, change):
    plant(home, {**SUCCESS, **change})
    assert "no load recorded" in courier.load_status(home)


@pytest.mark.parametrize("change", [{"category": []}, {"category": {}}, {"category": "synthetic-canary"},
                                    {"time": "not a time"}, {"time": None}, {"version": True}, {"exit": True},
                                    {"exit": 0}, {"exit": 2.0}, {"extra": "synthetic-canary"}])
def test_bad_failure_not_used_for_status_or_fresh_error(home, change):
    plant(home, {**FAILURE, **change}, failure=True)
    assert courier.fresh_category(home, None) is None
    assert "no load recorded" in courier.load_status(home)


@pytest.mark.parametrize("problem", ["mode", "symlink", "hardlink", "fifo", "directory", "dir_link", "home_link",
                                     "dir_mode", "oversized", "duplicate", "encoding", "non_object"])
def test_unsafe_receipts_fail_closed(home, problem):
    path = plant(home, SUCCESS)
    if problem == "mode":
        path.chmod(0o644)
    elif problem == "symlink":
        path.symlink_to(path.rename(home / "other"))
    elif problem == "hardlink":
        os.link(path, home / "other")
    elif problem == "dir_link":
        path.parent.symlink_to(path.parent.rename(home / "other"))
    elif problem == "home_link":
        home.symlink_to(home.rename(home.parent / "other"))
    elif problem == "dir_mode":
        path.parent.chmod(0o755)
    elif problem in ("fifo", "directory"):
        path.unlink()
        if problem == "fifo":
            os.mkfifo(path, 0o600)
        else:
            path.mkdir()
    elif problem == "oversized":
        path.write_text(json.dumps(SUCCESS) + " " * 513)
    elif problem == "duplicate":
        path.write_text('{"count":9,' + json.dumps(SUCCESS)[1:])
    elif problem == "encoding":
        path.write_bytes(b"\xff")
    else:
        path.write_text("[]")
    assert "no load recorded" in courier.load_status(home)


def registered(home, monkeypatch):
    import hermes_constants
    monkeypatch.setattr(hermes_constants, "get_hermes_home", lambda: home)
    handlers = {}

    class Context:
        def register_secret_source(self, source):
            pass

        def register_cli_command(self, name, **kwargs):
            pass

        def register_command(self, name, handler, **kwargs):
            handlers[name] = handler

    courier.register(Context())
    return handlers["kpxc"]


def test_register_binds_owner_even_after_context_switch(home, monkeypatch):
    second = home.parent / "other"
    (second / "keepassxc").mkdir(mode=0o700, parents=True)
    plant(home, SUCCESS)
    plant(second, {**SUCCESS, "count": 8})
    first_handler = registered(home, monkeypatch)
    other_handler = registered(second, monkeypatch)
    monkeypatch.setattr(courier, "run_secret_cli", lambda *a, **k: pytest.fail("unexpected helper"))
    for surface in ("local", "cli"):
        for handler, expected in ((first_handler, 2), (other_handler, 8), (first_handler, 2)):
            response = invoke_plugin_command(handler, "", platform=surface, session_id="synthetic")
            assert f"{expected} value(s)" in response
    assert "synthetic-canary" not in invoke_plugin_command(first_handler, "synthetic-canary", platform="local")


@pytest.mark.parametrize("platform", [None, "", "telegram", "discord", "unknown"])
def test_no_remote_or_unattributed_status(home, monkeypatch, platform):
    handler = registered(home, monkeypatch)
    monkeypatch.setattr(courier, "load_status", lambda *_: pytest.fail("remote receipt access"))
    assert invoke_plugin_command(handler, "", platform=platform) is None
