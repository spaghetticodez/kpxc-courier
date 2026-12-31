"""Manual actions of the active profile; never make the secret-bearing read a CLI action."""
import argparse
import io
from pathlib import Path
import sys

import pytest

pytest.importorskip("agent.secret_sources.base", reason="needs a Hermes source checkout on PYTHONPATH")
from test_courier import helper, home  # noqa: E402,F401
import courier  # noqa: E402

UUID = "a" * 32


def parse(*args):
    parser = argparse.ArgumentParser(prog="hermes kpxc")
    courier.setup_cli(parser)
    return parser.parse_args(args)


@pytest.mark.parametrize("args, expected", [
    (("status",), ["status"]),
    (("associate",), ["associate"]),
    (("associate", "--replace"), ["associate", "--replace"]),
    (("consent",), ["consent"]),
    (("unpair",), ["remove"]),
    (("map", "list"), ["map-list"]),
    (("map", "remove", "EXAMPLE_KEY"), ["map-remove", "--name=EXAMPLE_KEY"]),
    (("map", "add", "EXAMPLE_KEY", UUID), ["map-add", "--name=EXAMPLE_KEY", "--uuid=" + UUID]),
    (("map", "add", "EXAMPLE_KEY", UUID, "--group=--home", "--entries-have-urls", "--no-consent"),
     ["map-add", "--name=EXAMPLE_KEY", "--uuid=" + UUID, "--group=--home", "--entries-have-urls", "--no-consent"]),
])
def test_exact_argv(args, expected):
    assert courier.helper_args(parse(*args)) == expected


@pytest.mark.parametrize("args", [(), ("read",), ("remove",), ("map",), ("map", "read"), ("status", "--home=/"),
                                  ("associate", "--rep"), ("map", "add", "X", UUID, "--no-con"),
                                  ("map", "remove", "X", "--replace"), ("map", "list", "--notify")])
def test_no_raw_helper_or_ambiguous_options(args):
    with pytest.raises(SystemExit) as exc:
        parse(*args)
    assert exc.value.code == 2


@pytest.fixture
def profile(monkeypatch, home):
    import hermes_cli.config
    import hermes_constants
    section = {"python": sys.executable, "enabled": False}
    monkeypatch.setattr(hermes_constants, "get_hermes_home", lambda: home)
    monkeypatch.setattr(hermes_cli.config, "load_config", lambda: {"secrets": {"kpxc_courier": section}})
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    return section


@pytest.mark.parametrize("args", [("associate",), ("associate", "--replace"), ("unpair",), ("consent",),
                                  ("map", "add", "X", UUID), ("map", "add", "X", UUID, "--no-consent"),
                                  ("map", "remove", "X")])
def test_mutations_require_interactive_parent(profile, helper, capsys, args):
    helper()
    assert courier.cli_main(parse(*args)) == 2
    assert "interactive terminal" in capsys.readouterr().err and not helper.seen_path.exists()


@pytest.mark.parametrize("args, text", [(("status",), "KeePassXC env helper: ready (1 configured, group verified; entries not read)."),
                                        (("map", "list"), f"group: Dedicated ({UUID})\nEXAMPLE_KEY  {UUID}  approved")])
def test_inspection_uses_active_home_and_minimal_env(profile, helper, home, monkeypatch, capsys, args, text):
    monkeypatch.setenv("PARENT_ONLY_SECRET", "synthetic")
    helper(stdout=text + "\n")
    assert courier.cli_main(parse(*args)) == 0
    seen = helper.seen()
    assert seen["argv"] == ["-".join(args), "--home", str(home)]
    assert seen["isolated"] and seen["no_bytecode"] and seen["stdin_is_devnull"] and not seen["parent_secret_visible"]
    out, err = capsys.readouterr()
    assert text in out and not err
    if args == ("status",):
        assert "secrets.kpxc_courier.enabled" in out


@pytest.mark.parametrize("args, dialog", [(("associate", "--replace"), True), (("consent",), True),
                                          (("map", "add", "X", UUID, "--group", "Dedicated"), True),
                                          (("map", "add", "X", UUID, "--no-consent"), False),
                                          (("unpair",), False), (("map", "remove", "X"), False)])
def test_dialog_warning_and_deadline_before_launch(profile, helper, home, monkeypatch, args, dialog):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", err)
    calls = []
    real = courier.run_secret_cli

    def spy(argv, **kwargs):
        calls.append((argv, kwargs, err.getvalue()))
        return real(argv, **kwargs)

    monkeypatch.setattr(courier, "run_secret_cli", spy)
    helper(exit=2)
    parsed = parse(*args)
    assert courier.cli_main(parsed) == 2
    (cmd, options, warning), = calls
    assert cmd[4:] == courier.helper_args(parsed) + ["--home", str(home)]
    assert ("KeePassXC window" in warning) is dialog
    assert options["allow_env"] == ("XDG_RUNTIME_DIR",)
    assert options["timeout"] == (130 if dialog else 12)


@pytest.mark.parametrize("value", [None, "relative/python", "/bad\x00path", 42])
def test_bad_interpreter_is_not_run_or_echoed(profile, helper, value, capsys):
    profile["python"] = value
    helper()
    assert courier.cli_main(parse("status")) == 2 and not helper.seen_path.exists()
    err = capsys.readouterr().err
    assert "secrets.kpxc_courier.python" in err and str(value) not in err


@pytest.mark.parametrize("rc", [0, 1, 2, 3, 137])
def test_never_forward_unexpected_output(profile, helper, capsys, rc):
    helper(exit=rc, stdout='EXAMPLE_KEY="synthetic-canary"\n', stderr="kpxc-courier helper: synthetic-canary\n")
    result = courier.cli_main(parse("status"))
    assert result == (rc or 2)
    out, err = capsys.readouterr()
    assert not out and err and "synthetic-canary" not in err


def test_manual_error_covers_every_helper_category():
    import importlib.util
    from types import SimpleNamespace

    spec = importlib.util.spec_from_file_location("_kpxc_manual_errors",
                                                  Path(__file__).resolve().parents[1] /
                                                  "kpxc-courier/helper/hermes_keepassxc/errors.py")
    errors = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(errors)
    generic = "Helper failed. Check the pairing, mapping and KeePassXC window before retrying."
    for message in errors.MESSAGES.values():
        proc = SimpleNamespace(returncode=2, stderr=f"kpxc-courier helper: {message}\n", stdout="")
        assert courier._manual_error(proc) != generic, message
    for message in ("Unsafe approval record. Check the existing mapping and run consent before editing.",
                    "Could not save the mapping. Check storage and retry."):
        proc = SimpleNamespace(returncode=2, stderr=f"kpxc-courier helper: {message}\n", stdout="")
        assert courier._manual_error(proc) != generic, message


def test_bad_action_cannot_invoke_read(profile, helper):
    helper()
    with pytest.raises(ValueError):
        courier.helper_args(argparse.Namespace(kpxc_action="read"))
    assert not helper.seen_path.exists()


def test_timeout_is_bounded_and_no_partial_output_survives(profile, helper, capsys, monkeypatch):
    import subprocess

    def raise_timeout(argv, **kwargs):
        raise RuntimeError("timed out") from subprocess.TimeoutExpired(argv, 1)

    monkeypatch.setattr(courier, "run_secret_cli", raise_timeout)
    helper(stdout="synthetic-canary", sleep=5)
    profile["timeout_seconds"] = 0.1
    assert courier.cli_main(parse("status")) == 2
    out, err = capsys.readouterr()
    assert not out and "timed out" in err and "synthetic-canary" not in err


@pytest.mark.parametrize("stdout", ["synthetic-canary\n", "KeePassXC env helper: ready\nsynthetic-canary\n",
                                     "\x1b[31msynthetic-canary\n", "group: synthetic-canary\n"])
def test_wrong_success_shape_is_not_relayed(profile, helper, capsys, stdout):
    helper(stdout=stdout, stderr="synthetic-canary")
    assert courier.cli_main(parse("status")) == 2
    out, err = capsys.readouterr()
    assert not out and "synthetic-canary" not in err


def test_error_diagnostic_does_not_relay_trailing_child_text(profile, helper, capsys):
    helper(exit=2, stderr="kpxc-courier helper: KeePassXC is locked or unavailable; synthetic-canary\n")
    assert courier.cli_main(parse("status")) == 2
    out, err = capsys.readouterr()
    assert not out and "unlock" in err.lower() and "synthetic-canary" not in err


@pytest.mark.parametrize("where", [".env", "environment", ".env and environment", "other"])
def test_status_preserves_only_known_shadow_warnings(profile, helper, capsys, where):
    warning = (f"warning: EXAMPLE_KEY is also set in {where}; that value wins unless "
               "override_existing is true for this secret source.")
    helper(stdout="KeePassXC env helper: ready (1 configured, group verified; entries not read).\n" + warning + "\n")
    assert courier.cli_main(parse("status")) == (2 if where == "other" else 0)
    assert (warning in capsys.readouterr().out) is (where != "other")


@pytest.mark.parametrize("args, output", [
    (("status",), "KeePassXC env helper: ready (1 configured, group verified; entries not read).\nwarning: "),
    (("status",), "KeePassXC env helper: ready (1 configured, group verified; entries not read).\nlast read failed: "),
    (("associate",), "KeePassXC env helper: associated. "),
    (("consent",), "KeePassXC env helper: access approved for "),
    (("map", "add", "X", UUID), "Mapped X. "),
    (("map", "remove", "X"), "Removed X. "),
    (("unpair",), "KeePassXC env helper: association removed "),
])
def test_valid_prefix_cannot_smuggle_child_output(profile, monkeypatch, helper, capsys, args, output):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    helper(stdout=output + 'OTHER_KEY="synthetic-canary"\n')
    assert courier.cli_main(parse(*args)) == 2
    out, err = capsys.readouterr()
    assert not out and "synthetic-canary" not in err
