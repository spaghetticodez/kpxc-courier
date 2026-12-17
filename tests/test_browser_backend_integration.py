"""End-to-end browser-vault backend test against the encrypted KeePassXC fixture socket."""
import sys

import pytest

pytest.importorskip("agent.vault_store", reason="needs a Hermes source checkout on PYTHONPATH")
import hermes_cli.config  # noqa: E402
import fixture  # noqa: E402
from fixture import paired, write_config  # noqa: F401, E402

sys.path.insert(0, str(fixture.HELPER.parent))
import browser_backend  # noqa: E402
from agent.vault_store import totp_now  # noqa: E402


@pytest.mark.platforms("linux")
def test_keepassxc_browser_backend_lists_fills_password_and_mints_totp(paired, monkeypatch):
    home, start = paired
    server = start()
    otp_uuid = "e" * 32
    password = "keycloak-fixture-password"
    seed = "JBSWY3DPEHPK3PXP"
    server.values[fixture.ENTRY] = password
    server.values[otp_uuid] = seed

    helper_cfg = {
        "enabled": True,
        "python": sys.executable,
        "group": "Dedicated",
        "group_uuid": fixture.GROUP,
        "timeout_seconds": 1,
        "entries_have_urls": True,
        "map": {
            "KEYCLOAK_PASSWORD": {"uuid": fixture.ENTRY, "url": fixture.LOOKUP, "field": "password"},
            "KEYCLOAK_OTP": {"uuid": otp_uuid, "url": "https://" + otp_uuid + ".hermes.invalid/", "field": "password"},
        },
    }
    config = {
        "secrets": {"kpxc_courier": helper_cfg},
        "vault": {
            "kpxc_courier": {
                "enabled": True,
                "logins": {
                    "keycloak": {
                        "origin": "https://auth.example.org",
                        "identifier": "walle",
                        "identifier_type": "username",
                        "uuid": fixture.ENTRY,
                        "otp_uuid": otp_uuid,
                    }
                },
            }
        },
    }
    monkeypatch.setattr(hermes_cli.config, "load_config_readonly", lambda: config)
    backend = browser_backend.KeePassXCLoginBackend(home)

    items = backend.list_items()
    assert len(items) == 1
    assert items[0].id == "kpxc:keycloak"
    assert items[0].identifier == "walle"
    assert items[0].has_otp is True
    assert backend.get_meta("kpxc:keycloak").origin == "https://auth.example.org"

    assert backend.resolve_password("kpxc:keycloak") == password
    code = backend.resolve_otp("kpxc:keycloak")
    assert code == totp_now(seed)
    assert server.actions.count("get-logins") == 2
    assert password not in repr(items)
    assert seed not in repr(items)
    assert password not in repr(code)


@pytest.mark.platforms("linux")
def test_keepassxc_browser_backend_fails_closed_for_unmapped_or_disabled(paired, monkeypatch):
    home, start = paired
    server = start()
    helper_cfg = {"enabled": True, "python": sys.executable, "group": "Dedicated",
                  "group_uuid": fixture.GROUP, "timeout_seconds": 1, "map": {}}
    monkeypatch.setattr(hermes_cli.config, "load_config_readonly",
                        lambda: {"secrets": {"kpxc_courier": helper_cfg},
                                 "vault": {"kpxc_courier": {"enabled": False}}})
    backend = browser_backend.KeePassXCLoginBackend(home)
    assert backend.list_items() == []
    with pytest.raises(RuntimeError, match="KeePassXC login backend failed"):
        backend.resolve_password("kpxc:missing")
    assert server.actions == []
