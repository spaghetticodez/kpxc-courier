"""UUID-derived selection over real encrypted sockets, not a live KeePassXC GUI."""
import copy

import pytest

from fixture import CFG, ENTRY, LOOKUP, SYNTHETIC, paired, read_map  # noqa: F401
from hermes_keepassxc.errors import KeePassError

SELECTOR = "keepassxc://by-uuid/" + ENTRY


def lookups(server):
    return [payload["url"] for payload in server.payloads if payload["action"] == "get-logins"]


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("input_url", [None, LOOKUP, SELECTOR])
@pytest.mark.parametrize("stored_url", ["", "https://ordinary.example.invalid/login", "not a URL"])
def test_uuid_read_is_independent_of_stored_url(paired, input_url, stored_url):
    home, start = paired
    server = start()
    server.entry_urls[ENTRY] = stored_url
    # A decoy owns the legacy alias: a fallback would select the wrong entry.
    server.entry_urls["e" * 32] = LOOKUP
    cfg = copy.deepcopy(CFG)
    ref = cfg["map"]["FIXTURE_API_KEY"]
    ref.pop("url")
    if input_url is not None:
        ref["url"] = input_url
    before = copy.deepcopy(cfg)
    assert read_map(home, cfg) == {ENTRY: SYNTHETIC}
    assert cfg == before
    assert lookups(server) == [SELECTOR]


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("change", [
    {"uuid": "A" * 32}, {"uuid": "a" * 31}, {"uuid": "a" * 32 + "/"}, {"uuid": None},
    {"url": None}, {"url": ""}, {"url": "keepassxc://by-path/Dedicated/Entry"},
    {"url": "keepassxc://by-uuid/" + "d" * 32}, {"url": SELECTOR + "/"},
    {"url": SELECTOR + "?query=1"}, {"url": SELECTOR + "#fragment"},
    {"url": "https://shared.example.invalid/"}, {"url": "https://" + "d" * 32 + ".hermes.invalid/"},
])
def test_invalid_selector_fails_before_socket(paired, change):
    home, start = paired
    server = start()
    cfg = copy.deepcopy(CFG)
    ref = cfg["map"]["FIXTURE_API_KEY"]
    ref.pop("url")
    ref.update(change)
    with pytest.raises(KeePassError) as error:
        read_map(home, cfg)
    assert error.value.category == "config"
    assert not server.actions


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("fault", [None, "entry_uuid", "entry_group", "entry_wrong_group", "extra", "expired"])
def test_invalid_uuid_result_never_falls_back_to_alias(paired, fault):
    home, start = paired
    server = start(fault)
    if fault is None:
        # The UUID is missing but the configured old alias still matches a decoy.
        server.entry_urls.pop(ENTRY)
        server.entry_urls["e" * 32] = LOOKUP
    with pytest.raises(KeePassError) as error:
        read_map(home, CFG)
    assert error.value.category == "scope" and SYNTHETIC not in str(error.value)
    assert lookups(server) == [SELECTOR]


@pytest.mark.platforms("linux")
def test_all_uuid_references_are_validated_before_io(paired):
    home, start = paired
    server = start()
    cfg = copy.deepcopy(CFG)
    cfg["map"]["SECOND_API_KEY"] = {"uuid": "e" * 32, "url": SELECTOR, "field": "password"}
    with pytest.raises(KeePassError):
        read_map(home, cfg)
    assert not server.actions
