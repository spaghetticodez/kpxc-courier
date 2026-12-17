"""Synthetic KeePassXC Browser Integration server on a real AF_UNIX socket; never a live vault.

Shared by the helper and plugin tests. Imports nothing from Hermes, so the helper tests also run
with no Hermes on the path.
"""
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import threading

import pytest
from nacl.public import Box, PrivateKey, PublicKey

# The helper ships inside the plugin directory; exercise that copy, never an installed one.
HELPER = Path(__file__).resolve().parents[1] / "kpxc-courier" / "helper"
sys.path.insert(0, str(HELPER))
from hermes_keepassxc import state  # noqa: E402
from hermes_keepassxc.config import settings  # noqa: E402
from hermes_keepassxc.protocol import MAX_FRAME, SOCKET_NAME, encode, increment  # noqa: E402
from hermes_keepassxc.service import fetch  # noqa: E402

ENTRY = "a" * 32
GROUP = "b" * 32
ROOT = "c" * 32
SYNTHETIC = "synthetic-fixture-password"
LOOKUP = f"https://{ENTRY}.hermes.invalid/"
CFG = {"enabled": True, "group": "Dedicated", "group_uuid": GROUP,
       "timeout_seconds": 1, "map": {"FIXTURE_API_KEY": {"uuid": ENTRY, "url": LOOKUP, "field": "password"}}}
ASSOCIATION = {"id": "fixture-association", "hash": "fixture-database-hash", "key": encode(b"k" * 32)}


def read_map(home, cfg):
    """What the helper's ``read`` does before rendering: validate the mapping, then fetch it fresh."""
    return fetch(home, cfg, settings(cfg))


class Server:
    def __init__(self, runtime, fault=None):
        self.runtime, self.fault = runtime, fault
        self.actions, self.payloads, self.errors = [], [], []
        self.entry_urls = {ENTRY: LOOKUP, "e" * 32: "https://" + "e" * 32 + ".hermes.invalid/"}
        self.values = {ENTRY: SYNTHETIC, "e" * 32: SYNTHETIC}
        # Association model: id -> key pairs KeePassXC knows; associate stores under the name the
        # operator types (associate_id), overwriting an existing pair with that name.
        self.known = {ASSOCIATION["id"]: ASSOCIATION["key"]}
        self.database_hash, self.associate_id, self.associate_hash = ASSOCIATION["hash"], ASSOCIATION["id"], None
        self.on_associate = None
        # KeePassXC puts its version in every encrypted reply. ``urlless`` entries have no URL:
        # 2.8.0 dies on a by-uuid match of one (KeePassXC issue 13865), earlier releases answer.
        self.version, self.urlless, self.crashed = "2.7.12", set(), False
        self.stop = threading.Event()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(runtime / SOCKET_NAME))
        self.listener.listen()
        self.listener.settimeout(0.1)
        self.worker = threading.Thread(target=self.run, daemon=True)
        self.worker.start()

    def close(self):
        self.stop.set()
        self.worker.join(2)
        self.listener.close()
        assert not self.worker.is_alive()
        assert not self.errors

    def run(self):
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            try:
                with connection:
                    connection.settimeout(0.2)
                    self.handle(connection)
            except (BrokenPipeError, ConnectionResetError, socket.timeout):
                pass  # malicious fixtures deliberately cause client closure
            except Exception as exc:
                self.errors.append(exc)

    def handle(self, connection):
        buf, box = "", None
        while not self.stop.is_set():
            try:
                outer, end = json.JSONDecoder().raw_decode(buf)
                buf = buf[end:]
            except json.JSONDecodeError:
                chunk = connection.recv(16384)
                if not chunk:
                    return
                buf += chunk.decode()
                continue
            action = outer["action"]
            self.actions.append(action)
            assert "triggerUnlock" not in outer
            nonce = __import__("base64").b64decode(outer["nonce"])
            reply_nonce = increment(nonce)
            if action == "change-public-keys":
                private = PrivateKey.generate()
                box = Box(private, PublicKey(__import__("base64").b64decode(outer["publicKey"])))
                reply = {"action": action, "success": "true", "nonce": encode(reply_nonce),
                         "publicKey": encode(bytes(private.public_key))}
                if self.fault == "key_length":
                    reply["publicKey"] = encode(b"k")
                if self.fault == "nonce_length":
                    reply["nonce"] = encode(b"n")
            else:
                payload = json.loads(box.decrypt(__import__("base64").b64decode(outer["message"]), nonce))
                self.payloads.append(payload)
                assert payload["action"] == action and "triggerUnlock" not in payload
                inner: dict = {"success": "true", "nonce": encode(reply_nonce)}
                if self.version is not None:
                    inner["version"] = self.version
                if action == "get-databasehash":
                    inner["hash"] = "wrong" if self.fault == "hash" else self.database_hash
                elif action == "associate":
                    if self.on_associate is not None:
                        self.on_associate()
                    if self.fault not in ("forget_new", "deny_associate"):
                        self.known[self.associate_id] = payload["idKey"]
                    inner.update(id=self.associate_id, hash=self.associate_hash or self.database_hash)
                    if self.fault == "id":
                        inner["id"] = "wrong"
                elif action == "test-associate":
                    if self.known.get(payload["id"]) != payload["key"]:
                        reply = {"action": action, "errorCode": "8", "error": SYNTHETIC}
                        raw = json.dumps(reply, separators=(",", ":")).encode()
                        connection.sendall(raw)
                        continue
                    inner.update(id=payload["id"], hash=self.database_hash)
                    if self.fault == "id":
                        inner["id"] = "wrong"
                elif action == "get-database-groups":
                    nodes = [{"uuid": ROOT, "name": "Root", "children": [
                        {"uuid": GROUP, "name": "Dedicated", "children": []}]}]
                    if self.fault == "group_duplicate":
                        nodes.append({"uuid": "d" * 32, "name": "Dedicated", "children": []})
                    if self.fault == "group_uuid":
                        nodes[0]["children"][0]["uuid"] = "d" * 32
                    inner["groups"] = {"groups": nodes} if self.fault != "group_wrapper" else nodes
                elif action == "get-logins":
                    # Model the official by-uuid predicate (same in 2.7.12 and 2.8.0) independently
                    # of stored URLs; keep legacy matching to detect an unintended fallback.
                    lookup = payload["url"]
                    if lookup.startswith("keepassxc://by-uuid/"):
                        selected = lookup.removeprefix("keepassxc://by-uuid/")
                        if self.version == "2.8.0" and selected in self.urlless:
                            self.crashed = True  # the GUI is gone: no reply, connection closed
                            return
                    else:
                        selected = next((key for key, url in self.entry_urls.items() if url == lookup), None)
                    keys = payload["keys"]
                    assert len(keys) == 1 and self.known.get(keys[0]["id"]) == keys[0]["key"]
                    entry = {"uuid": selected, "group": "Dedicated",
                             "password": self.values.get(selected, SYNTHETIC)}
                    if self.fault == "second_empty" and entry["uuid"] != ENTRY:
                        entry["password"] = ""
                    if self.fault == "entry_uuid":
                        entry["uuid"] = "d" * 32
                    if self.fault == "entry_group":
                        entry.pop("group")
                    if self.fault == "entry_wrong_group":
                        entry["group"] = "Other"
                    if self.fault == "expired":
                        entry["expired"] = "true"
                    if self.fault == "empty":
                        entry["password"] = ""
                    inner.update(id=keys[0]["id"], hash=self.database_hash,
                                 entries=[entry] if selected in self.entry_urls else [])
                    if self.fault == "extra":
                        inner["entries"].append(dict(entry))
                else:
                    raise AssertionError(action)
                if self.fault == "locked":
                    reply = {"action": action, "errorCode": "1", "error": SYNTHETIC}
                elif self.fault == "deny_associate" and action == "associate":
                    reply = {"action": action, "errorCode": "6", "error": SYNTHETIC}
                elif self.fault == "revoked":
                    reply = {"action": action, "errorCode": "8", "error": SYNTHETIC}
                elif self.fault == "plain":
                    reply = {"action": action, **inner}
                else:
                    if self.fault == "inner_nonce":
                        inner["nonce"] = encode(nonce)
                    if self.fault == "success":
                        inner["success"] = "false"
                    ciphertext = box.encrypt(json.dumps(inner).encode(), reply_nonce).ciphertext
                    if self.fault == "mac":
                        ciphertext = b"x" + ciphertext[1:]
                    reply = {"action": action, "nonce": encode(reply_nonce), "message": encode(ciphertext)}
                    if self.fault == "nonce":
                        reply["nonce"] = encode(nonce)
                    if self.fault == "action":
                        reply["action"] = "get-logins" if action != "get-logins" else "associate"
                    if self.fault == "base64":
                        reply["message"] = "%%%"
            raw = json.dumps(reply, separators=(",", ":")).encode()
            if self.fault == "duplicate_json":
                raw = b'{"action":"forged",' + raw[1:]
            if self.fault == "slow_drip":
                for byte in raw:
                    connection.sendall(bytes([byte]))
                    if self.stop.wait(.025):
                        return
                continue
            if self.fault == "timeout":
                self.stop.wait(1.5)
                return
            if self.fault == "oversize":
                connection.sendall(b'{"padding":"' + b"x" * (MAX_FRAME + 1))
                return
            if self.fault == "utf8":
                connection.sendall(b"\xff")
                return
            if self.fault == "eof":
                return
            # Fragmented JSON without a newline, matching the real socket's framing.
            connection.sendall(raw[:3])
            connection.sendall(raw[3:])


@pytest.fixture
def paired(tmp_path, monkeypatch):
    # Keep AF_UNIX path below Linux's 108-byte limit; no personal runtime socket.
    runtime = Path(tempfile.mkdtemp(prefix="kpx-", dir=os.environ.get("TMPDIR")))
    runtime.chmod(0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    state.save(home, ASSOCIATION)
    servers = []

    def start(fault=None):
        server = Server(runtime, fault)
        servers.append(server)
        return server
    yield home, start
    for server in servers:
        server.close()
    shutil.rmtree(runtime)
