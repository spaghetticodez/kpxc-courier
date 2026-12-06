"""Hermes-free KeePassXC helper for the kpxc-courier plugin (and for stock Hermes ``secrets.command``).

Runs as a separate short-lived process and never imports Hermes; the association key and the
protocol stay outside the Hermes process. It is started from the plugin directory on the
interpreter of a venv that holds only PyNaCl::

    <venv>/bin/python -I -B <plugin dir>/helper <action> --home <profile home>

The plugin runs ``read`` this way. The same form serves the manual actions (``status``,
``associate``, ``consent``, ``remove``) and a stock ``secrets.command`` entry, where the profile
home must be explicit because Hermes passes the helper its process environment, not the routed home.
Use an absolute interpreter path (a per-fetch environment may carry no PATH), ``-I`` (ignores any
inherited PYTHONPATH) and ``-B`` (no bytecode written into the plugin directory).

``read`` prints ``NAME="value"`` lines all-or-nothing. Hermes' line parser strips one quote layer,
so leading/trailing spaces and inner quotes survive. Values that the line format cannot carry, or
that Hermes would silently strip (non-ASCII in ``*_KEY``-style names), are refused. Only fixed
diagnostics go to stderr; Hermes discards it anyway, so ``read --notify`` can also raise a
bounded, fixed-text desktop notification when the read fails.
"""
import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys

from . import state
from .config import settings, timeout, validate_groups
from .errors import MESSAGES, KeePassError
from .protocol import parse_object
from .service import (associate, authenticated, crashes_without_url, fetch, identity, reassociate,
                      refuse_urlless_crash)

CONFIG_NAME = "env.json"
RECEIPT_NAME = "read-failure.json"
SUCCESS_NAME = "read-success.json"
MAX_MAPPED = 32  # config.settings accepts at most 32 mapped names
MAX_CONFIG = 64 * 1024
MAX_RECEIPT = 512
RECEIPT_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
RECEIPT_CATEGORIES = set(MESSAGES) | {"internal"}
MAX_HERMES_CONFIG = 256 * 1024
MAX_DOTENV = 1024 * 1024
_TRUE = {"true", "yes", "on"}
_FALSE = {"false", "no", "off"}
CONSENT_BUDGET = 120  # seconds for the operator's per-entry Allow click, same as associate
# Absolute paths only: a per-fetch environment may carry no PATH.
NOTIFY_SEND = ("/usr/bin/notify-send", "/bin/notify-send")
NOTIFY_TIMEOUT = 1
NOTIFY_TITLE = "Hermes: KeePassXC keys not loaded"
# Only 3.14 has been executed. A later minor must fail here, not start Hermes with no keys.
SUPPORTED_PYTHON = (3, 14)


def notify(text):
    """Best-effort desktop notice after a failed ``read --notify``: fixed text only, bounded time,
    and never able to change the read's exit code or output."""
    executable = next((path for path in NOTIFY_SEND if os.access(path, os.X_OK)), None)
    if executable is None:
        return
    body = f"{text} Hermes started without these keys; fix it, then restart Hermes."
    try:
        subprocess.run([executable, "--app-name=Hermes", NOTIFY_TITLE, body], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=NOTIFY_TIMEOUT,
                       check=False)
    except (OSError, subprocess.SubprocessError):
        pass


def validate_receipt(body):
    if (not isinstance(body, dict) or set(body) != {"version", "category", "exit", "time"}
            or body.get("version") != 1 or body.get("exit") not in (2, 3)
            or body.get("category") not in RECEIPT_CATEGORIES
            or not isinstance(body.get("time"), str) or RECEIPT_TIME.fullmatch(body["time"]) is None):
        raise KeePassError("state")
    return body


def validate_success(body):
    count = body.get("count") if isinstance(body, dict) else None
    if (not isinstance(body, dict) or set(body) != {"version", "count", "time"} or body.get("version") != 1
            or isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_MAPPED
            or not isinstance(body.get("time"), str) or RECEIPT_TIME.fullmatch(body["time"]) is None):
        raise KeePassError("state")
    return body


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_receipt(home, name, validate):
    """Owner-only receipt, or None. Unsafe contents are a state error and are never returned."""
    with state.directory(home) as directory_fd:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        except FileNotFoundError:
            return None
        except OSError:
            raise KeePassError("state") from None
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                    or info.st_size > MAX_RECEIPT):
                raise KeePassError("state")
            raw = stream.read(MAX_RECEIPT + 1)
    if len(raw) > MAX_RECEIPT:
        raise KeePassError("state")
    try:
        return validate(parse_object(raw.decode("utf-8")))
    except (KeePassError, UnicodeDecodeError):
        raise KeePassError("state") from None


def _write_receipt(home, name, body, validate):
    """Atomic owner-only write through a private temporary name in the state directory."""
    raw = json.dumps(validate(body), separators=(",", ":")).encode()
    with state.directory(home) as directory_fd:
        temporary = "." + name.removesuffix(".json") + "-" + secrets.token_hex(8)
        created = False
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                         dir_fd=directory_fd)
            created = True
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.rename(temporary, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            created = False
            os.fsync(directory_fd)
        except OSError:
            if created:
                try:
                    os.unlink(temporary, dir_fd=directory_fd)
                except OSError:
                    pass
            raise KeePassError("state") from None


def read_failure_receipt(home):
    return _read_receipt(home, RECEIPT_NAME, validate_receipt)


def read_success_receipt(home):
    return _read_receipt(home, SUCCESS_NAME, validate_success)


def write_failure_receipt(home, category, code):
    body = {"version": 1, "category": category if category in RECEIPT_CATEGORIES else "protocol",
            "exit": code if code in (2, 3) else 2, "time": _now()}
    _write_receipt(home, RECEIPT_NAME, body, validate_receipt)


def write_success_receipt(home, count):
    _write_receipt(home, SUCCESS_NAME, {"version": 1, "count": count, "time": _now()}, validate_success)


def clear_failure_receipt(home):
    with state.directory(home) as directory_fd:
        try:
            os.unlink(RECEIPT_NAME, dir_fd=directory_fd)
        except FileNotFoundError:
            return
        except OSError:
            raise KeePassError("state") from None
        try:
            os.fsync(directory_fd)
        except OSError:
            raise KeePassError("state") from None


def _enabled_token(raw):
    if "#" in raw:
        raw = raw.split("#", 1)[0]
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        raw = raw[1:-1].strip()
    if not raw or any(c in raw for c in "{}[]&*|><"):
        raise KeePassError("config")
    token = raw.lower()
    if token in _TRUE:
        return True
    if token in _FALSE:
        return False
    raise KeePassError("config")


def plugin_enabled(text):
    """True when ``vault.keepassxc`` or ``secrets.keepassxc`` is enabled.

    A comment is not a setting. Flow style, anchors and anything other than a
    plain boolean are refused rather than guessed.
    """
    section = None
    in_plugin = False
    plugin_indent = 0
    for line in text.splitlines():
        if "\t" in line or "\x00" in line:
            raise KeePassError("config")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if ":" not in stripped:
            if in_plugin:
                raise KeePassError("config")
            continue
        key, _, rest = stripped.partition(":")
        key = key.strip()
        if not key or any(c in key for c in "{}[]&*"):
            raise KeePassError("config")
        if indent == 0:
            section = key if key in ("secrets", "vault") else None
            in_plugin = False
            if "keepassxc" in rest:
                raise KeePassError("config")
            continue
        if section is None:
            continue
        if in_plugin and indent <= plugin_indent:
            in_plugin = False
        if not in_plugin and key == "keepassxc":
            if rest.strip() and not rest.strip().startswith("#"):
                raise KeePassError("config")
            in_plugin = True
            plugin_indent = indent
            continue
        if in_plugin and key == "enabled" and _enabled_token(rest):
            return True
    return False


def refuse_combined(home):
    """Fail closed before socket I/O when this home also enables another KeePassXC plugin's sections
    (``secrets.keepassxc`` / ``vault.keepassxc``), which would use the same association."""
    try:
        fd = os.open(Path(home) / "config.yaml", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return
    except OSError:
        raise KeePassError("config") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_size > MAX_HERMES_CONFIG):
            raise KeePassError("config")
        raw = stream.read(MAX_HERMES_CONFIG + 1)
    if len(raw) > MAX_HERMES_CONFIG or b"\x00" in raw:
        raise KeePassError("config")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise KeePassError("config") from None
    if plugin_enabled(text):
        raise KeePassError("conflict")


def format_receipt(receipt):
    return f"last read failed: {receipt['category']} (exit {receipt['exit']}) at {receipt['time']}"


def format_success(receipt):
    # "Delivered", not "applied": Hermes may still keep an existing .env/shell value instead.
    return f"last successful read: {receipt['count']} value(s) delivered at {receipt['time']}"


def interpreter_refusal():
    running = sys.version_info[:2]
    if running == SUPPORTED_PYTHON:
        return None
    found = f"{running[0]}.{running[1]}"
    tested = f"{SUPPORTED_PYTHON[0]}.{SUPPORTED_PYTHON[1]}"
    return f"Python {found} is outside the tested floor {tested}; no secrets were read."


def home_path(value):
    home = Path(value)
    if not home.is_absolute():
        raise KeePassError("config")
    return home


def load_config(home):
    """Owner-only, regular, single-link, size-capped strict JSON under the private state dir."""
    with state.directory(home) as directory_fd:
        try:
            fd = os.open(CONFIG_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        except FileNotFoundError:
            raise KeePassError("config") from None
        except OSError:
            raise KeePassError("state") from None
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > MAX_CONFIG):
                raise KeePassError("state")
            raw = stream.read(MAX_CONFIG + 1)
    if len(raw) > MAX_CONFIG:
        raise KeePassError("state")
    try:
        return parse_object(raw.decode("utf-8"))
    except (KeePassError, UnicodeDecodeError):
        raise KeePassError("config") from None


def render(cfg, values):
    lines = []
    for name, ref in cfg["map"].items():
        value = values[ref["uuid"]]
        if not value.isascii() or not value.isprintable():
            raise KeePassError("scope")
        lines.append(f'{name}="{value}"\n')
    return "".join(lines)


def dotenv_names(home):
    """Names defined in the profile's .env (values never kept); best-effort, symlinks ignored."""
    try:
        fd = os.open(Path(home) / ".env", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return set()
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            return set()
        raw = stream.read(MAX_DOTENV)
    names = set()
    for line in raw.decode("utf-8", errors="replace").splitlines():
        line = line.strip().removeprefix("export ").lstrip()
        if "=" in line and not line.startswith("#"):
            names.add(line.split("=", 1)[0].strip())
    return names


def command_read(home):
    cfg = load_config(home)
    refs = settings(cfg)
    output = render(cfg, fetch(home, cfg, refs))
    clear_failure_receipt(home)  # before any value is printed; a failed clear prints nothing
    sys.stdout.write(output)  # single write after every value validated
    sys.stdout.flush()
    try:  # only after delivery, and never able to change a delivered read's result
        write_success_receipt(home, len(cfg["map"]))
    except KeePassError:
        pass


def command_status(home):
    receipt = read_failure_receipt(home)
    success = read_success_receipt(home)
    cfg = load_config(home)
    settings(cfg)
    with authenticated(home, timeout(cfg)) as (client, association):
        groups = client.request("get-database-groups")
        identity(groups, association)
        validate_groups(groups, cfg)
        refuse_urlless_crash(client, cfg)  # "ready" must not be printed when read would refuse
        urlless_crash = crashes_without_url(client)
    print(f"KeePassXC env helper: ready ({len(cfg['map'])} configured, group verified; entries not read).")
    if urlless_crash:
        print("warning: KeePassXC 2.8.0 crashes when a looked-up entry has no URL (KeePassXC issue 13865); "
              "keep a URL on every mapped entry.")
    if success:
        print(format_success(success))
    if receipt:
        print(format_receipt(receipt))
    shadow = dotenv_names(home)
    for name in sorted(cfg["map"]):
        where = [label for label, present in ((".env", name in shadow), ("environment", name in os.environ))
                 if present]
        if where:
            print(f"warning: {name} is also set in {' and '.join(where)}; that value wins unless "
                  "override_existing is true for this secret source.")


def command_associate(home):
    print("Approve the association request in the unlocked KeePassXC window.", file=sys.stderr)
    associate(home)
    print("KeePassXC env helper: associated.")


def command_reassociate(home):
    """Rotate the association key; the current one keeps working until the new one is verified."""
    print("Approve the new association request in the unlocked KeePassXC window. The current "
          "association stays in place until the new one is verified.", file=sys.stderr)
    if reassociate(home):
        print("KeePassXC env helper: association replaced. KeePassXC stored it under the previous "
              "name, so the old key is already gone; nothing to remove.")
    else:
        print("KeePassXC env helper: association replaced. Remove the previous Hermes key in KeePassXC "
              "(Database Settings > Browser Integration); it keeps working until you do.")


def command_consent(home):
    """One interactive fresh read so the operator can Allow + Remember each entry; prints no values."""
    cfg = load_config(home)
    refs = settings(cfg)
    print("Approve access to each entry (tick Remember) in the unlocked KeePassXC window.", file=sys.stderr)
    render(cfg, fetch(home, cfg, refs, budget=CONSENT_BUDGET))  # same value checks as read; discarded
    print(f"KeePassXC env helper: access approved for {len(refs)} configured entries; values not printed.")


def command_remove(home):
    state.remove(home)
    print("KeePassXC env helper: association removed (also remove it in KeePassXC settings).")


COMMANDS = {"read": command_read, "status": command_status, "associate": command_associate,
            "consent": command_consent, "remove": command_remove}
PROG = "kpxc-courier helper"
USAGE = "<venv>/bin/python -I -B <plugin dir>/helper {read,status,associate,consent,remove} --home HOME"


def main(argv=None):
    parser = argparse.ArgumentParser(prog=PROG, usage=USAGE + " [--notify] [--replace]",
                                     description="KeePassXC helper of the kpxc-courier Hermes plugin")
    parser.add_argument("action", choices=sorted(COMMANDS))
    parser.add_argument("--home", required=True, help="absolute Hermes profile home")
    parser.add_argument("--notify", action="store_true",
                        help="read only: show a desktop notification (fixed text) if the read fails")
    parser.add_argument("--replace", action="store_true",
                        help="associate only: pair again with the same database and replace the current "
                             "association after the new one is verified")
    args = parser.parse_args(argv)
    if args.replace and args.action != "associate":
        parser.error("--replace is only valid with associate")
    refusal = interpreter_refusal()
    if refusal:
        print(f"{PROG}: {refusal}", file=sys.stderr)
        return 2
    home = None
    try:
        home = home_path(args.home)
        refuse_combined(home)
        if args.replace:
            command_reassociate(home)
        else:
            COMMANDS[args.action](home)
    except KeePassError as exc:
        message, code, category = str(exc), 2, exc.category
    except Exception as exc:  # never echo values or paths
        message, code, category = f"internal error ({type(exc).__name__}).", 3, "internal"
    else:
        return 0
    print(f"{PROG}: {message}", file=sys.stderr)
    if args.action == "read" and home is not None:
        try:
            write_failure_receipt(home, category, code)
        except KeePassError:
            pass  # the read's own exit code stays authoritative
    if args.notify and args.action == "read":
        notify(message)
    return code


if __name__ == "__main__":
    sys.exit(main())
