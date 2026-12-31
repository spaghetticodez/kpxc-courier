"""KeePassXC 2.8.0 dies on a by-uuid lookup of an entry without a URL (KeePassXC issue 13865).

The reader must refuse before it sends that lookup, unless the configuration states that every
mapped entry has a URL. The fixture models the dead GUI as a connection closed without a reply.
"""
import json

import pytest

from fixture import CFG, ENTRY, SYNTHETIC, paired  # noqa: F401
from fixture import read_map as direct_read
from test_env_helper import ENV_CFG, receipt_path, run, write_config

from hermes_keepassxc.config import settings
from hermes_keepassxc.errors import KeePassError

ACK = "entries_have_urls"
CATEGORY = "keepassxc_bug"


def affected(start, *, urlless=True):
    server = start()
    server.version = "2.8.0"
    if urlless:
        server.urlless = {ENTRY}
    return server


@pytest.mark.platforms("linux")
def test_fixture_models_the_crash_when_the_statement_is_wrong(paired):
    home, start = paired
    server = affected(start)
    with pytest.raises(KeePassError) as error:
        direct_read(home, {**CFG, ACK: True})
    assert server.crashed and error.value.category == "protocol"


@pytest.mark.platforms("linux")
def test_read_refuses_before_the_crashing_lookup(paired):
    home, start = paired
    server = affected(start)
    with pytest.raises(KeePassError) as error:
        direct_read(home, CFG)
    assert error.value.category == CATEGORY
    assert "get-logins" not in server.actions and not server.crashed


@pytest.mark.platforms("linux")
def test_explicit_false_is_not_a_statement(paired):
    home, start = paired
    server = affected(start)
    with pytest.raises(KeePassError) as error:
        direct_read(home, {**CFG, ACK: False})
    assert error.value.category == CATEGORY and not server.crashed


@pytest.mark.platforms("linux")
def test_stated_entries_are_read_on_2_8_0(paired):
    home, start = paired
    server = affected(start, urlless=False)
    assert direct_read(home, {**CFG, ACK: True}) == {ENTRY: SYNTHETIC}
    assert not server.crashed


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("version", ["2.7.12", "2.8.1", "2.8.0-snapshot"])
def test_other_versions_are_not_refused(paired, version):
    home, start = paired
    server = start()
    server.version, server.urlless = version, {ENTRY}
    assert direct_read(home, CFG) == {ENTRY: SYNTHETIC}
    assert not server.crashed


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("version", [None, ["2.8.0"], 280])
def test_unknown_version_is_refused_before_the_lookup(paired, version):
    home, start = paired
    server = start()
    server.version, server.urlless = version, {ENTRY}
    with pytest.raises(KeePassError) as error:
        direct_read(home, CFG)
    assert error.value.category == CATEGORY
    assert "get-logins" not in server.actions and not server.crashed
    # The operator's URL statement still permits the lookup on an unknown version.
    assert direct_read(home, {**CFG, ACK: True}) == {ENTRY: SYNTHETIC}


@pytest.mark.parametrize("value", ["true", 1, 0, None, [], {}])
def test_statement_must_be_a_boolean(value):
    with pytest.raises(KeePassError) as error:
        settings({**CFG, ACK: value})
    assert error.value.category == "config"


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("action", ["read", "consent", "status"])
def test_helper_refuses_with_its_own_hint(paired, capsys, action):
    home, start = paired
    server = affected(start)
    write_config(home)
    code, out, err = run(capsys, action, "--home", str(home))
    assert code == 2 and out == ""
    assert "2.8.0" in err and ACK in err and "env.json" in err and SYNTHETIC not in err
    assert "get-logins" not in server.actions and not server.crashed
    if action == "read":
        assert json.loads(receipt_path(home).read_bytes())["category"] == CATEGORY


@pytest.mark.platforms("linux")
def test_helper_reads_and_status_warns_once_stated(paired, capsys):
    home, start = paired
    server = affected(start, urlless=False)
    write_config(home, {**ENV_CFG, ACK: True})
    code, out, err = run(capsys, "read", "--home", str(home))
    assert (code, out, err) == (0, f'FIXTURE_API_KEY="{SYNTHETIC}"\n', "")
    code, out, err = run(capsys, "status", "--home", str(home))
    assert code == 0 and "ready" in out
    warning = [line for line in out.splitlines() if line.startswith("warning: KeePassXC 2.8.0")]
    assert len(warning) == 1 and "URL" in warning[0]
    assert not server.crashed


@pytest.mark.platforms("linux")
def test_status_has_no_version_warning_on_other_releases(paired, capsys):
    home, start = paired
    start()
    write_config(home, {**ENV_CFG, ACK: True})
    code, out, _ = run(capsys, "status", "--home", str(home))
    assert code == 0 and "2.8.0" not in out
