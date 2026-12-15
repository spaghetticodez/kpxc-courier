"""Hermes-free KeePassXC helper for the kpxc-courier plugin (and for stock Hermes ``secrets.command``).

Runs as a separate short-lived process and never imports Hermes; the association key and the
protocol stay outside the Hermes process. It is started from the plugin directory on the
interpreter of a venv that holds only PyNaCl::

    <venv>/bin/python -I -B <plugin dir>/helper <action> --home <profile home>

The plugin runs ``read`` this way. The same form serves the manual actions (``status``,
``associate``, ``consent``, ``remove``, ``map-list``, ``map-add``, ``map-remove``) and a stock
``secrets.command`` entry. The profile home must be explicit because Hermes passes the helper its
process environment, not the routed home.
Use an absolute interpreter path (a per-fetch environment may carry no PATH), ``-I`` (ignores any
inherited PYTHONPATH) and ``-B`` (no bytecode written into the plugin directory).

``read`` prints ``NAME="value"`` lines all-or-nothing. The plugin strips one quote layer, so spaces
and inner quotes survive. Stock ``secrets.command`` may reinterpret quotes and escapes instead.
Values that the format cannot carry or Hermes would strip (non-ASCII in ``*_KEY``) are refused. Only fixed
diagnostics go to stderr; Hermes discards it anyway, so ``read --notify`` can also raise a
bounded, fixed-text desktop notification when the read fails. The same category is offered at
most once every 15 minutes, counting from the last attempt that was allowed to notify.
"""
import argparse
import fcntl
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
from .config import ENV_NAME, UUID, group_name, group_uuids, settings, timeout, validate_groups
from .errors import MESSAGES, KeePassError
from .protocol import parse_object, validate_dir
from .service import (associate, authenticated, crashes_without_url, fetch, identity, reassociate,
                      refuse_urlless_crash)

CONFIG_NAME = "env.json"
RECEIPT_NAME = "read-failure.json"
SUCCESS_NAME = "read-success.json"
APPROVED_NAME = "approved.json"
APPROVAL_REQUIRED = "approval-required"  # empty marker: absence of approved.json no longer means legacy
MAX_MAPPED = 32  # config.settings accepts at most 32 mapped names
MAX_CONFIG = 64 * 1024
MAX_RECEIPT = 512
MAX_APPROVED = 2048  # room for all 32 UUIDs and JSON framing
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
QUIET_SECONDS = 900
NOTICE_NAME = "notice-times.json"
MAX_NOTICE = 2048
# Category sentences only. No values, names, paths, exception text, or a claim that Hermes
# already started or that a restart will load keys.
NOTIFY_TEXT = {
    "association": "KeePassXC association is not usable.",
    "busy": "KeePassXC helper is busy.",
    "config": "KeePassXC helper configuration is invalid.",
    "conflict": "Another KeePassXC integration conflicts with this helper.",
    "dependency": "KeePassXC helper dependency is missing.",
    "internal": "KeePassXC helper failed internally.",
    "keepassxc_bug": "KeePassXC could not read an entry safely.",
    "locked": "KeePassXC is locked or unavailable.",
    "platform": "This KeePassXC helper supports Linux only.",
    "protocol": "KeePassXC returned an invalid response.",
    "scope": "KeePassXC entry scope could not be verified.",
    "state": "KeePassXC helper state is unsafe.",
    "timeout": "KeePassXC operation timed out.",
    "unapproved": "Mapped KeePassXC entries are not approved.",
    "unavailable": "KeePassXC GUI socket is unavailable.",
}
# Only 3.14 has been executed. A later minor must fail here, not start Hermes with no keys.
SUPPORTED_PYTHON = (3, 14)


def notify(category, runtime):
    """Best-effort desktop notice after a failed ``read --notify``: fixed category text, bounded
    time, and never able to change the read's exit code or output."""
    executable = next((path for path in NOTIFY_SEND if os.access(path, os.X_OK)), None)
    if executable is None:
        return
    text = NOTIFY_TEXT.get(category, NOTIFY_TEXT["internal"])
    # Do not forward the caller's environment, including proxies or an alternate bus address.
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "XDG_RUNTIME_DIR": str(runtime)}
    try:
        subprocess.run([executable, "--app-name=Hermes", NOTIFY_TITLE, text], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=NOTIFY_TIMEOUT,
                       env=env, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


def _valid_time(value):
    if not isinstance(value, str) or not RECEIPT_TIME.fullmatch(value):
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def validate_notice_times(body):
    """Category to UTC-second timestamp only. Any other shape is unsafe and must not be used."""
    if not isinstance(body, dict):
        raise KeePassError("state")
    for key, value in body.items():
        if key not in RECEIPT_CATEGORIES or not _valid_time(value):
            raise KeePassError("state")
    return body


def validate_receipt(body):
    if (not isinstance(body, dict) or set(body) != {"version", "category", "exit", "time"}
            or type(body["version"]) is not int or body["version"] != 1
            or type(body["exit"]) is not int or body["exit"] not in (2, 3)
            or not isinstance(body.get("category"), str) or body["category"] not in RECEIPT_CATEGORIES
            or not _valid_time(body.get("time"))):
        raise KeePassError("state")
    return body


def validate_success(body):
    count = body.get("count") if isinstance(body, dict) else None
    if (not isinstance(body, dict) or set(body) != {"version", "count", "time"}
            or type(body["version"]) is not int or body["version"] != 1
            or isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_MAPPED
            or not _valid_time(body.get("time"))):
        raise KeePassError("state")
    return body


def validate_approved(body):
    uuids = body.get("uuids")
    if (set(body) != {"version", "uuids", "time"} or type(body["version"]) is not int or body["version"] != 1
            or not isinstance(uuids, list) or not 1 <= len(uuids) <= MAX_MAPPED
            or not all(isinstance(item, str) and UUID.fullmatch(item) for item in uuids)
            or uuids != sorted(set(uuids)) or not _valid_time(body["time"])):
        raise KeePassError("state")
    return body


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _quiet_active(recorded):
    """True only while a past allowed attempt is still inside the window. A future stamp is not."""
    if not _valid_time(recorded):
        return False
    elapsed = (datetime.fromisoformat(_now()) - datetime.fromisoformat(recorded)).total_seconds()
    return 0 <= elapsed < QUIET_SECONDS


def _read_receipt(home, name, validate, limit=MAX_RECEIPT):
    """Owner-only receipt, or None. Unsafe contents are a state error and are never returned."""
    with state.directory(home) as directory_fd:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        except FileNotFoundError:
            return None
        except OSError:
            raise KeePassError("state") from None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                    or info.st_size > limit):
                raise KeePassError("state")
            raw = os.read(fd, limit + 1)
        finally:
            os.close(fd)
    if len(raw) != info.st_size:
        raise KeePassError("state")
    try:
        return validate(parse_object(raw.decode("utf-8")))
    except (KeePassError, UnicodeDecodeError):
        raise KeePassError("state") from None


def _write_receipt(home, name, body, validate):
    _write_private(home, name, json.dumps(validate(body), separators=(",", ":")).encode())


def _write_private(home, name, raw):
    """Atomic owner-only write through a private temporary name in the state directory."""
    with state.directory(home) as directory_fd:
        temporary = "." + name.removesuffix(".json") + "-" + secrets.token_hex(8)
        created = False
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                         dir_fd=directory_fd)
            created = True
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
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


def read_approved(home):
    try:
        body = _read_receipt(home, APPROVED_NAME, validate_approved, MAX_APPROVED)
        if body is None:
            with state.directory(home) as directory_fd:
                try:
                    os.stat(APPROVAL_REQUIRED, dir_fd=directory_fd, follow_symlinks=False)
                except FileNotFoundError:
                    return None  # only legacy homes lack both files
            return frozenset()  # marker presence alone always requires consent, never grants it
    except KeePassError:
        raise KeePassError("unapproved") from None
    return frozenset(body["uuids"])


def pending_names(cfg, approved):
    if approved is None:  # pre-0.4.0 home; bootstrap only after successful delivery
        return []
    return sorted(name for name, ref in cfg["map"].items() if ref["uuid"] not in approved)


def write_approved(home, cfg):
    _save_approvals(home, {ref["uuid"] for ref in cfg["map"].values()})


def _save_approvals(home, uuids):
    if uuids:
        _write_receipt(home, APPROVED_NAME, {"version": 1, "uuids": sorted(uuids), "time": _now()}, validate_approved)
    else:
        clear_record(home, APPROVED_NAME)  # approval-required still blocks legacy migration


def clear_record(home, name):
    with state.directory(home) as directory_fd:
        try:
            os.unlink(name, dir_fd=directory_fd)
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


def load_config(home, *, optional=False):
    """Owner-only, regular, single-link, size-capped strict JSON under the private state dir."""
    with state.directory(home) as directory_fd:
        try:
            fd = os.open(CONFIG_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        except FileNotFoundError:
            if optional:
                return None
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


def _lock(fd, mode):
    try:
        fcntl.flock(fd, mode | fcntl.LOCK_NB)
    except BlockingIOError:
        raise KeePassError("busy") from None


def _claim_failure_notice(home, category):
    """Record one allowed notice attempt, or refuse while its quiet window is open.

    The directory lock covers the check and the write together. It is dropped before this
    returns, so the desktop call is not made while the profile is locked.
    """
    if category not in RECEIPT_CATEGORIES:
        category = "internal"
    with state.directory(home) as fd:
        _lock(fd, fcntl.LOCK_EX)
        existing = _read_receipt(home, NOTICE_NAME, validate_notice_times, MAX_NOTICE)
        times = {} if existing is None else dict(existing)
        if _quiet_active(times.get(category)):
            return False
        times[category] = _now()
        raw = json.dumps(times, separators=(",", ":"), sort_keys=True).encode()
        if len(raw) > MAX_NOTICE:
            raise KeePassError("state")
        _write_private(home, NOTICE_NAME, raw)
    return True


def notify_read_failure(home, category):
    """Notify a read failure unless this profile's category is quiet or the record is unsafe."""
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", ""))
    try:
        if not runtime.is_absolute() or runtime.resolve() != runtime:
            return
        validate_dir(runtime, private=True)
        allowed = _claim_failure_notice(home, category)
    except (KeePassError, OSError):
        return
    if allowed:
        notify(category, runtime)


def command_read(home):
    # Steady-state reads share a lock. Migration and pruning modify the approved set;
    # reacquire exclusively and reload both files rather than upgrading a stale snapshot.
    with state.directory(home) as fd:
        _lock(fd, fcntl.LOCK_SH)
        if _read_locked(home, exclusive=False):
            return
        _lock(fd, fcntl.LOCK_EX)
        _read_locked(home, exclusive=True)


def _read_locked(home, *, exclusive):
    cfg = load_config(home)
    refs = settings(cfg)
    approved = read_approved(home)
    if pending_names(cfg, approved):
        raise KeePassError("unapproved")  # before opening the socket, including at discovery
    migrate = approved is None
    prune = not migrate and len(approved) > len(refs)
    if (migrate or prune) and not exclusive:
        return False
    if prune:
        # A strict subset retires approvals even while the GUI is locked. Remove the
        # larger set first: an interrupted rewrite must leave consent required.
        _write_private(home, APPROVAL_REQUIRED, b"")
        clear_record(home, APPROVED_NAME)
        write_approved(home, cfg)
    output = render(cfg, fetch(home, cfg, refs))
    if migrate:
        _write_private(home, APPROVAL_REQUIRED, b"")
    clear_record(home, RECEIPT_NAME)  # before any value is printed; a failed clear prints nothing
    sys.stdout.write(output)  # single write after every value validated
    sys.stdout.flush()
    if migrate:
        try:
            write_approved(home, cfg)
        except KeePassError:
            pass  # a delivered read cannot be retracted; the marker blocks a second bootstrap
    try:  # only after delivery, and never able to change a delivered read's result
        write_success_receipt(home, len(cfg["map"]))
    except KeePassError:
        pass
    return True


def command_status(home):
    receipt = read_failure_receipt(home)
    success = read_success_receipt(home)
    cfg = load_config(home)
    settings(cfg)
    try:
        pending = pending_names(cfg, read_approved(home))
    except KeePassError:
        pending = None  # still report pairing and group health, never print the record
    with authenticated(home, timeout(cfg)) as (client, association):
        groups = client.request("get-database-groups")
        identity(groups, association)
        validate_groups(groups, cfg)
        refuse_urlless_crash(client, cfg)  # "ready" must not be printed when read would refuse
        urlless_crash = crashes_without_url(client)
    status = "ready" if pending == [] else "approval required"
    print(f"KeePassXC env helper: {status} ({len(cfg['map'])} configured, group verified; entries not read).")
    if pending is None:
        print("warning: the approval record is unsafe or malformed; reads are blocked. Run consent to replace it.")
    else:
        for name in pending:
            print(f"warning: {name} is mapped but not approved yet; no keys will load until you run consent.")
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
    # Invalidate old approvals before a fresh pairing can become visible. An existing
    # association, including a failed plain associate, must be left untouched.
    with state.directory(home) as fd:
        try:
            os.stat("association.json", dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            _write_private(home, APPROVAL_REQUIRED, b"")
            clear_record(home, APPROVED_NAME)
        else:
            raise KeePassError("state")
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


def _confirm_entries(home, cfg, refs):
    print("Approve access to each entry (tick Remember) in the unlocked KeePassXC window.", file=sys.stderr)
    render(cfg, fetch(home, cfg, refs, budget=CONSENT_BUDGET))  # validate all, discard the output


def command_consent(home):
    """One interactive fresh read so the operator can Allow + Remember each entry; prints no values."""
    cfg = load_config(home)
    refs = settings(cfg)
    _write_private(home, APPROVAL_REQUIRED, b"")
    before = _map_snapshot(home)
    _confirm_entries(home, cfg, refs)
    if _map_snapshot(home) != before:
        raise MapError("Profile changed during consent. Check map-list and retry.")
    write_approved(home, cfg)
    print(f"KeePassXC env helper: access approved for {len(refs)} configured entries; values not printed.")


def command_remove(home):
    state.remove(home)
    print("KeePassXC env helper: association removed (also remove it in KeePassXC settings).")


class MapError(Exception):
    """Fixed, operator-facing diagnostic for a refused edit."""


def _first_map(home, group):
    if group is None:
        raise MapError("The first entry needs --group with the dedicated group name.")
    group_name(group)
    with authenticated(home, timeout({})) as (client, association):
        groups = client.request("get-database-groups")
        identity(groups, association)
        matches = group_uuids(groups, group)
    if len(matches) != 1:
        raise MapError("KeePassXC must have exactly one group with that name.")
    return {"enabled": True, "group": group, "group_uuid": matches[0], "map": {}}


def _encode_config(cfg):
    raw = (json.dumps(cfg, indent=2) + "\n").encode()
    if len(raw) > MAX_CONFIG:
        raise KeePassError("config")
    return raw


def _map_snapshot(home):
    """Detect edits outside the helper lock, without reading pairing material."""
    with state.directory(home) as fd:
        directory = os.fstat(fd)
        snapshot = {"directory": (directory.st_dev, directory.st_ino)}
        for name in (CONFIG_NAME, "association.json", APPROVED_NAME, APPROVAL_REQUIRED):
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                snapshot[name] = None
            else:
                snapshot[name] = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        return snapshot


def _same_map(before, after):
    return all(before[key] == after[key] for key in ("directory", CONFIG_NAME, "association.json"))


def _begin_edit(home):
    before = _map_snapshot(home)
    try:
        previous = _read_receipt(home, APPROVED_NAME, validate_approved, MAX_APPROVED)
    except KeePassError:
        raise MapError("Unsafe approval record. Check the existing mapping and run consent before editing.") from None
    return before, previous


def _publish_map(home, original, raw, uuids, *, confirm=False):
    """With the exclusive lock held, change approvals first and switch the map last."""
    before, previous = original
    approved = set(previous["uuids"]) if previous else set()
    desired = uuids if confirm else approved.intersection(uuids)
    if _map_snapshot(home) != before:
        raise MapError("Profile changed during the edit. Check map-list and retry.")
    try:
        _write_private(home, APPROVAL_REQUIRED, b"")
        if desired != approved or confirm:
            _save_approvals(home, desired)
        if not _same_map(before, _map_snapshot(home)):
            raise MapError("Profile changed during publication. Check map-list before retrying.")
        _write_private(home, CONFIG_NAME, raw)
    except KeePassError:
        # A rename may have succeeded before its directory fsync failed. Never
        # restore old approvals onto a different map or a different pairing.
        current = _map_snapshot(home)
        if not _same_map(before, current):
            raise MapError("Map may have changed. Check map-list before retrying.") from None
        if current[APPROVED_NAME] != before[APPROVED_NAME]:
            if previous is None:
                clear_record(home, APPROVED_NAME)
            else:
                _write_receipt(home, APPROVED_NAME, previous, validate_approved)
        if before[APPROVAL_REQUIRED] is None and current[APPROVAL_REQUIRED] is not None:
            clear_record(home, APPROVAL_REQUIRED)
        raise MapError("Could not save the mapping. Check storage and retry.") from None


def command_map_add(home, args):
    if not ENV_NAME.fullmatch(args.name or ""):
        raise MapError("--name must be an environment variable name.")
    entry = (args.uuid or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", entry):
        entry = entry.replace("-", "")
    if not UUID.fullmatch(entry):
        raise MapError("--uuid must be a 32-digit hexadecimal entry UUID, optionally dashed.")
    original = _begin_edit(home)
    cfg = load_config(home, optional=True)
    if cfg is None:
        cfg = _first_map(home, args.group)
    else:
        refs = settings(cfg)
        if args.group is not None and args.group != cfg["group"]:
            raise MapError("The existing map uses a different group.")
        if args.name in cfg["map"] or any(ref["uuid"] == entry for ref in refs):
            raise MapError("That name or entry is already mapped.")
        if len(refs) >= MAX_MAPPED:
            raise MapError(f"At most {MAX_MAPPED} entries can be mapped.")
    cfg["map"][args.name] = {"uuid": entry, "field": "password"}
    # An assertion about the previous map cannot cover the new UUID.
    cfg.pop("entries_have_urls", None)
    if args.entries_have_urls:
        cfg["entries_have_urls"] = True
    refs = settings(cfg)
    raw = _encode_config(cfg)
    uuids = {ref["uuid"] for ref in refs}
    if args.no_consent:
        _publish_map(home, original, raw, uuids - {entry})
        print(f"Mapped {args.name}; no keys will load until you run consent.")
        if not args.entries_have_urls:
            print('On KeePassXC 2.8.0, give every mapped entry a URL, then set "entries_have_urls": true '
                  'in env.json before consent.')
        return
    try:
        _confirm_entries(home, cfg, refs)
    except KeePassError as exc:
        if exc.category == "keepassxc_bug":
            raise MapError("KeePassXC 2.8.0: give every mapped entry a URL, including the new one, "
                           "then retry with --entries-have-urls. No entry was read.") from None
        raise
    _publish_map(home, original, raw, uuids, confirm=True)
    print(f"Mapped {args.name}. All mapped entries approved; values not printed.")


def command_map_remove(home, args):
    original = _begin_edit(home)
    cfg = load_config(home)
    settings(cfg)
    if args.name not in cfg["map"]:
        raise MapError("That name is not mapped.")
    if len(cfg["map"]) == 1:
        raise MapError("Cannot remove the last name. Disable the secret source instead.")
    del cfg["map"][args.name]
    refs = settings(cfg)
    raw = _encode_config(cfg)
    _publish_map(home, original, raw, {ref["uuid"] for ref in refs})
    print(f"Removed {args.name}. This does not revoke values already loaded.")


def command_map_list(home):
    with state.directory(home) as fd:
        _lock(fd, fcntl.LOCK_SH)
        cfg = load_config(home)
        settings(cfg)
        approved = read_approved(home)
    label = cfg["group"] if cfg["group"].isprintable() else repr(cfg["group"])
    print(f"group: {label} ({cfg['group_uuid']})")
    for name, ref in cfg["map"].items():
        if approved is None:
            label = "approval not recorded"
        else:
            label = "approved" if ref["uuid"] in approved else "not approved yet"
        print(f"{name}  {ref['uuid']}  {label}")


COMMANDS = {"read": command_read, "status": command_status, "associate": command_associate,
            "consent": command_consent, "remove": command_remove, "map-list": command_map_list}
PROG = "kpxc-courier helper"
MAP_EDITS = {"map-add": command_map_add, "map-remove": command_map_remove}
USAGE = "<venv>/bin/python -I -B <plugin dir>/helper {" + ",".join(COMMANDS | MAP_EDITS) + "} --home HOME"


def main(argv=None):
    parser = argparse.ArgumentParser(prog=PROG, usage=USAGE + " [--notify] [--replace] [map options]",
                                     allow_abbrev=False, description="KeePassXC helper of the kpxc-courier plugin")
    parser.add_argument("action", choices=sorted(COMMANDS | MAP_EDITS))
    parser.add_argument("--home", required=True, help="absolute Hermes profile home")
    parser.add_argument("--notify", action="store_true",
                        help="read only: show a desktop notification (fixed text) if the read fails")
    parser.add_argument("--replace", action="store_true",
                        help="associate only: pair again with the same database and replace the current "
                             "association after the new one is verified")
    parser.add_argument("--name", help="mapping's environment variable name")
    parser.add_argument("--uuid", help="map-add: entry UUID from KeePassXC")
    parser.add_argument("--group", help="map-add: unique group name (required on first add)")
    parser.add_argument("--entries-have-urls", action="store_true", help="map-add: confirm URLs on all mapped entries")
    parser.add_argument("--no-consent", action="store_true", help="map-add: defer consent; blocks all automatic reads")
    args = parser.parse_args(argv)
    if args.notify and (args.action in MAP_EDITS or args.action == "map-list"):
        parser.error("--notify is not valid for mapping commands")
    if args.name is not None and args.action not in MAP_EDITS:
        parser.error("--name requires a map edit")
    if args.action != "map-add" and (args.uuid is not None or args.group is not None
                                     or args.entries_have_urls or args.no_consent):
        parser.error("--uuid, --group, --entries-have-urls and --no-consent require map-add")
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
        if args.action in ("associate", "consent", "remove") or args.action in MAP_EDITS:
            with state.directory(home, create=args.action == "associate" and not args.replace) as fd:
                _lock(fd, fcntl.LOCK_EX)
                if args.replace:
                    command_reassociate(home)
                elif args.action in MAP_EDITS:
                    MAP_EDITS[args.action](home, args)
                else:
                    COMMANDS[args.action](home)
        else:
            COMMANDS[args.action](home)
    except MapError as exc:
        print(f"{PROG}: {exc}", file=sys.stderr)
        return 2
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
    if args.notify and args.action == "read" and home is not None:
        notify_read_failure(home, category)
    return code


if __name__ == "__main__":
    sys.exit(main())
