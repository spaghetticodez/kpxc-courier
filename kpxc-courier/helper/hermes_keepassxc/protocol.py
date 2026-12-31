"""KeePassXC BrowserServer JSON stream; no native-stdio length framing."""
from __future__ import annotations

import base64
import codecs
import json
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import time

from .errors import KeePassError

MAX_FRAME = 1024 * 1024
SOCKET_NAME = "org.keepassxc.KeePassXC.BrowserServer"


def encode(value):
    return base64.b64encode(value).decode("ascii")


def decode(value, length=None):
    try:
        raw = base64.b64decode(value, validate=True)
        if not isinstance(value, str) or (length is not None and len(raw) != length):
            raise ValueError
        return raw
    except (ValueError, TypeError):
        raise KeePassError() from None


def increment(nonce):
    return ((int.from_bytes(nonce, "little") + 1) % (1 << 192)).to_bytes(24, "little")


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise KeePassError()
        result[key] = value
    return result


DECODER = json.JSONDecoder(object_pairs_hook=strict_object,
                           parse_constant=lambda _: (_ for _ in ()).throw(KeePassError()))


def parse_object(text):
    try:
        value, end = DECODER.raw_decode(text)
        if not isinstance(value, dict) or text[end:].strip():
            raise KeePassError()
        return value
    except (ValueError, RecursionError):
        raise KeePassError() from None


def validate_dir(path, *, private=False):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise KeePassError("unavailable")
    if info.st_mode & (0o077 if private else 0o022):
        raise KeePassError("unavailable")


def socket_path(runtime=None):
    if not sys.platform.startswith("linux"):
        raise KeePassError("platform")
    runtime = Path(runtime or os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}")
    try:
        validate_dir(runtime, private=True)
        if not runtime.is_absolute() or runtime.resolve() != runtime:
            raise KeePassError("unavailable")
        canonical = runtime / "app" / "org.keepassxc.KeePassXC" / SOCKET_NAME
        legacy = runtime / SOCKET_NAME
        if canonical.exists():
            validate_dir(canonical.parent.parent)
            validate_dir(canonical.parent)
            selected = canonical
        elif legacy.is_symlink():
            if legacy.lstat().st_uid != os.getuid() or legacy.resolve() != canonical:
                raise KeePassError("unavailable")
            validate_dir(canonical.parent.parent)
            validate_dir(canonical.parent)
            selected = canonical
        else:
            selected = legacy
        info = selected.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            raise KeePassError("unavailable")
        return selected
    except OSError:
        raise KeePassError("unavailable") from None


class Client:
    """One in-flight operation at a time, with one absolute deadline."""
    def __init__(self, timeout=3, *, runtime=None):
        self.deadline = time.monotonic() + timeout
        self.sock = None
        self.box = None
        self.text = ""
        self.decoder = codecs.getincrementaldecoder("utf-8")("strict")
        self.client_id = encode(os.urandom(16))
        self.runtime = runtime
        self.version = None
        self.version_unknown = True

    def __repr__(self):
        return "<KeePassXC Client>"

    def remaining(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise KeePassError("timeout")
        return left

    def __enter__(self):
        try:
            from nacl.public import Box, PrivateKey, PublicKey
        except ImportError:
            raise KeePassError("dependency") from None
        try:
            path = socket_path(self.runtime)
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(self.remaining())
            self.sock.connect(str(path))
            _, uid, _ = struct.unpack("3i", self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != os.getuid():
                raise KeePassError("unavailable")
            private = PrivateKey.generate()
            self.public = encode(bytes(private.public_key))
            nonce = os.urandom(24)
            reply = self.exchange({"action": "change-public-keys", "publicKey": self.public,
                                   "nonce": encode(nonce), "clientID": self.client_id})
            if (reply.get("action") != "change-public-keys" or reply.get("success") != "true"
                    or decode(reply.get("nonce"), 24) != increment(nonce)):
                raise KeePassError()
            self.box = Box(private, PublicKey(decode(reply.get("publicKey"), 32)))
            return self
        except Exception as exc:
            self.close()
            if isinstance(exc, KeePassError):
                raise
            raise KeePassError("unavailable") from None

    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None
        self.box = None
        self.text = ""

    def __exit__(self, *args):
        self.close()

    def exchange(self, payload):
        try:
            self.sock.settimeout(self.remaining())
            data = json.dumps(payload, separators=(",", ":")).encode()
            if len(data) > MAX_FRAME:
                raise KeePassError()
            self.sock.sendall(data)
            received = len(self.text.encode())
            while True:
                self.remaining()
                try:
                    value, end = DECODER.raw_decode(self.text.lstrip())
                except json.JSONDecodeError:
                    value = None
                if value is not None:
                    if not isinstance(value, dict):
                        raise KeePassError()
                    self.text = self.text.lstrip()[end:]
                    return value
                self.sock.settimeout(self.remaining())
                chunk = self.sock.recv(16384)
                if not chunk:
                    raise KeePassError()
                received += len(chunk)
                if received > MAX_FRAME:
                    raise KeePassError()
                self.text += self.decoder.decode(chunk)
        except (TimeoutError, socket.timeout):
            self.close()
            raise KeePassError("timeout") from None
        except KeePassError:
            self.close()
            raise
        except (OSError, ValueError, RecursionError):
            self.close()
            raise KeePassError() from None

    def request(self, action, **fields):
        try:
            nonce = os.urandom(24)
            expected = increment(nonce)
            payload = {"action": action, **fields}
            message = self.box.encrypt(json.dumps(payload, separators=(",", ":")).encode(), nonce).ciphertext
            reply = self.exchange({"action": action, "message": encode(message),
                                   "nonce": encode(nonce), "clientID": self.client_id})
            if reply.get("action") != action:
                raise KeePassError()
            if "errorCode" in reply:
                # Unauthenticated errors only terminate safely; never accept their text.
                raise KeePassError("locked" if reply.get("errorCode") == "1" else "protocol")
            if decode(reply.get("nonce"), 24) != expected:
                raise KeePassError()
            inner = parse_object(self.box.decrypt(decode(reply.get("message")), expected).decode("utf-8"))
            if inner.get("success") != "true" or decode(inner.get("nonce"), 24) != expected:
                raise KeePassError()
            return inner
        except KeePassError:
            self.close()
            raise
        except Exception:
            self.close()
            raise KeePassError() from None
