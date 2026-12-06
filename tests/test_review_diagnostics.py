"""Review regressions; disposable homes and synthetic material only."""
import pytest

from fixture import CFG, read_map
from hermes_keepassxc import state
from hermes_keepassxc.errors import KeePassError, MESSAGES


def test_missing_association_directory_is_actionable(tmp_path):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    with pytest.raises(KeePassError) as error:
        state.load(home)
    assert error.value.category == "association"
    with pytest.raises(KeePassError) as error:
        read_map(home, CFG)
    assert error.value.category == "association" and str(error.value) == MESSAGES["association"]
    assert not (home / "keepassxc").exists()


def test_missing_association_file_is_actionable(tmp_path):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    directory = home / "keepassxc"
    directory.mkdir(mode=0o700)
    with pytest.raises(KeePassError) as error:
        state.load(home)
    assert error.value.category == "association"
    with pytest.raises(KeePassError) as error:
        read_map(home, CFG)
    assert error.value.category == "association" and str(error.value) == MESSAGES["association"]
    assert list(directory.iterdir()) == []


def test_existing_unsafe_directory_is_not_called_unpaired(tmp_path):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    directory = home / "keepassxc"
    directory.mkdir(mode=0o700)
    directory.chmod(0o755)
    with pytest.raises(KeePassError) as error:
        state.load(home)
    assert error.value.category == "state"
    assert directory.stat().st_mode & 0o777 == 0o755


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("code, category", [("1", "locked"), ("999", "protocol"), (1, "protocol")])
def test_protocol_error_classification_is_fixed_and_fails_closed(code, category):
    import json
    import socket
    from nacl.public import Box, PrivateKey
    from hermes_keepassxc.protocol import Client

    left, right = socket.socketpair()
    with left, right:
        ours, peer = PrivateKey.generate(), PrivateKey.generate()
        client = Client(timeout=1)
        client.sock = left
        client.box = Box(ours, peer.public_key)
        raw_error = "synthetic-sensitive-error-text"
        right.sendall(json.dumps({"action": "get-logins", "errorCode": code,
                                  "error": raw_error}).encode())
        with pytest.raises(KeePassError) as error:
            client.request("get-logins", url="https://test.hermes.invalid/")
        assert error.value.category == category
        assert str(error.value) == MESSAGES[category]
        assert raw_error not in str(error.value)
        assert client.sock is None and client.box is None
