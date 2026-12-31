"""kpxc-courier: unofficial, stdlib-only KeePassXC secret source for Hermes.

Every read is delegated to the helper in ``helper/`` beside this file, started on the interpreter of
the user's own venv (the only place PyNaCl is installed). The association key and the encrypted
Browser Integration protocol stay in that short-lived child process; Hermes only runs it and parses
its output. On a failed read the helper records a fixed category in
``<home>/keepassxc/read-failure.json``; only a receipt written by THIS run is trusted, and helper
stdout/stderr never reach an error message.
"""
from datetime import datetime
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from agent.secret_sources.base import ErrorKind, FetchResult, SecretSource, run_secret_cli

HELPER_DIR = Path(__file__).resolve().parent / "helper"
LINE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="([\x20-\x7e]*)"\Z')
RECEIPT = "read-failure.json"
SUCCESS_RECEIPT = "read-success.json"
RECEIPT_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
MAX_RECEIPT = 512
DEFAULT_TIMEOUT = 5.0
MAX_TIMEOUT = 30.0
# The helper's own deadline in env.json is capped at 10s (helper config.timeout).
# The outer deadline must never cut the helper short, so plugin values below 10
# behave as 10; a larger plugin value still governs.
HELPER_TIMEOUT_MAX = 10.0
# The helper's notify-send deadline is 1s and runs only after a failed read. This grace is not part of
# the read deadline: without it, a failure at the end of timeout_seconds becomes a courier timeout.
NOTIFY_GRACE = 1.25
KINDS = {"locked": ErrorKind.AUTH_FAILED, "association": ErrorKind.AUTH_FAILED, "state": ErrorKind.AUTH_FAILED,
         "unapproved": ErrorKind.AUTH_FAILED,
         "unavailable": ErrorKind.NETWORK, "timeout": ErrorKind.TIMEOUT,
         "config": ErrorKind.REF_INVALID, "scope": ErrorKind.REF_INVALID, "conflict": ErrorKind.REF_INVALID,
         "keepassxc_bug": ErrorKind.REF_INVALID,
         "dependency": ErrorKind.BINARY_MISSING, "platform": ErrorKind.BINARY_MISSING,
         "protocol": ErrorKind.INTERNAL, "busy": ErrorKind.INTERNAL, "internal": ErrorKind.INTERNAL}
# remediation() only receives the kind, so each hint covers every category mapped to it.
PROFILE_NOTE = " For a named profile use `hermes -p <profile> kpxc …`."
HINTS = {
    ErrorKind.AUTH_FAILED: "Unlock KeePassXC and check `hermes kpxc status`. If unpaired, run "
                           "`hermes kpxc associate`. For unapproved entries, review the map before running "
                           "`hermes kpxc consent`.",
    ErrorKind.NETWORK: "Start KeePassXC with Browser Integration enabled and unlock it; then restart Hermes.",
    ErrorKind.TIMEOUT: "KeePassXC answered too slowly: raise timeout_seconds in <profile home>/keepassxc/env.json "
                       "(at most 10) and secrets.kpxc_courier.timeout_seconds.",
    ErrorKind.REF_INVALID: "Check the group and UUIDs with `hermes kpxc map list` and `hermes kpxc status`.",
    ErrorKind.BINARY_MISSING: "Set secrets.kpxc_courier.python to the absolute path of bin/python in the helper "
                              "venv (Linux, Python 3.14, PyNaCl); if it is set, reinstall the plugin.",
    ErrorKind.INTERNAL: "If busy, wait for the other operation to finish and retry. Otherwise run "
                        "`hermes kpxc status` for the last failure category.",
}


def python_path(cfg):
    """The configured venv interpreter when it is an absolute path to an executable regular file, else None.

    The path is used as given: a venv's ``bin/python`` is a symlink, and resolving it would start the
    base interpreter without the venv's packages."""
    value = cfg.get("python")
    if not isinstance(value, str) or not os.path.isabs(value):
        return None
    try:
        info = os.stat(value)
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(info.st_mode) or not os.access(value, os.X_OK):
        return None
    return Path(value)


def timeout_seconds(cfg):
    value = cfg.get("timeout_seconds", DEFAULT_TIMEOUT)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= MAX_TIMEOUT:
        return DEFAULT_TIMEOUT
    return float(value)


def deadline(cfg, grace):
    """Outer deadline: never below the helper's own maximum, plus the caller's grace."""
    return max(timeout_seconds(cfg), HELPER_TIMEOUT_MAX) + grace


def _receipt(home, name, *, identity_only=False):
    """Read only private helper receipts. A FIFO must not block an in-session command."""
    try:
        root = Path(home)
        owner = root.lstat()
        if (not root.is_absolute() or root.resolve() != root or not stat.S_ISDIR(owner.st_mode)
                or owner.st_uid != os.getuid() or owner.st_mode & 0o022):
            return None, None
        directory = os.open(root / "keepassxc", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                return None, None
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        finally:
            os.close(directory)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1 or info.st_size > MAX_RECEIPT):
                return None, None
            identity = (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)
            if identity_only:
                return identity, None
            raw = os.read(fd, MAX_RECEIPT + 1)
        finally:
            os.close(fd)
        if len(raw) != info.st_size:
            return None, None
        body = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        if (not isinstance(body, dict) or type(body.get("version")) is not int or body["version"] != 1
                or not isinstance(body.get("time"), str) or not RECEIPT_TIME.fullmatch(body["time"])):
            return None, None
        datetime.fromisoformat(body["time"].removesuffix("Z"))
        if name == RECEIPT:
            if (set(body) != {"version", "time", "category", "exit"} or type(body["exit"]) is not int
                    or body["exit"] not in (2, 3) or not isinstance(body["category"], str)
                    or body["category"] not in KINDS):
                return None, None
        elif (set(body) != {"version", "time", "count"} or type(body["count"]) is not int
              or not 1 <= body["count"] <= 32):
            return None, None
        return identity, body
    except (OSError, ValueError, RuntimeError):
        return None, None


def _unique_object(pairs):
    body = dict(pairs)
    if len(body) != len(pairs):
        raise ValueError("duplicate key")
    return body


def receipt_identity(home):
    return _receipt(home, RECEIPT, identity_only=True)[0]


def fresh_category(home, before):
    """The category of a receipt this run wrote (the helper replaces it atomically), else None."""
    identity, body = _receipt(home, RECEIPT)
    return body["category"] if body and identity != before else None


def load_status(home):
    """Last recorded helper result, not a live check or evidence Hermes applied any value."""
    _, failure = _receipt(home, RECEIPT)
    _, success = _receipt(home, SUCCESS_RECEIPT)
    delivery = f"{success['count']} value(s) at {success['time']}." if success else None
    if failure:  # the helper clears the failure before a successful delivery
        category = failure["category"]
        text = f"KeePassXC: last read failed: {category} at {failure['time']}."
        if delivery:
            text += f" Previous delivery: {delivery}"
        if category == "unapproved":
            text += " Review the mapping before running `hermes kpxc consent`."
        return text
    if delivery:
        return f"KeePassXC: last delivery: {delivery}"
    return "KeePassXC: no load recorded for this profile."


def parse(stdout):
    """``NAME="value"`` lines exactly as the helper renders them; anything else (including nothing) is None."""
    values = {}
    for line in stdout.splitlines():
        match = LINE.fullmatch(line)
        if match is None or match.group(1) in values:
            return None
        values[match.group(1)] = match.group(2)
    return values or None


class CourierSource(SecretSource):
    name = "kpxc_courier"
    label = "KeePassXC (kpxc-courier)"
    scheme = None
    shape = "mapped"

    def is_enabled(self, cfg):
        return isinstance(cfg, dict) and cfg.get("enabled") is True

    def fetch_timeout_seconds(self, cfg):
        return deadline(cfg if isinstance(cfg, dict) else {}, grace=2)

    def config_schema(self):
        return {
            "enabled": {"description": "Master switch", "default": False},
            "python": {"description": "Absolute path to bin/python of the helper venv (Python 3.14 with PyNaCl)",
                       "default": ""},
            "timeout_seconds": {"description": f"Outer deadline, above 0 and at most {MAX_TIMEOUT:g}; the "
                                               "helper's env.json timeout (max 10) is always honoured",
                                "default": DEFAULT_TIMEOUT},
            "override_existing": {"description": "Resolved values overwrite .env/shell values", "default": False},
            "notify": {"description": "Desktop notice when a read fails", "default": False},
        }

    def fetch(self, cfg, home_path):
        if not self.is_enabled(cfg):
            return FetchResult()
        python = python_path(cfg)
        if python is None:
            return FetchResult().fail("KeePassXC helper interpreter is not configured.", ErrorKind.BINARY_MISSING)
        if not (HELPER_DIR / "__main__.py").is_file():
            return FetchResult().fail("KeePassXC helper is missing from the plugin directory.",
                                      ErrorKind.BINARY_MISSING)
        before = receipt_identity(home_path)
        try:
            # -I ignores PYTHONPATH and user site, -B keeps bytecode out of the plugin directory.
            # XDG_RUNTIME_DIR locates the KeePassXC socket; older Hermes cores drop it from the child env.
            command = ["read"]
            if cfg.get("notify") is True:
                command.append("--notify")
            command += ["--home", str(home_path)]
            deadline_value = deadline(cfg, grace=NOTIFY_GRACE if cfg.get("notify") is True else 0)
            proc = run_secret_cli([str(python), "-I", "-B", str(HELPER_DIR), *command],
                                  allow_env=("XDG_RUNTIME_DIR",), timeout=deadline_value)
        except RuntimeError as exc:
            if isinstance(exc.__cause__, subprocess.TimeoutExpired):
                return FetchResult().fail("KeePassXC helper timed out.", ErrorKind.TIMEOUT)
            if isinstance(exc.__cause__, OSError):
                return FetchResult().fail("KeePassXC helper could not be started.", ErrorKind.BINARY_MISSING)
            return FetchResult().fail("KeePassXC helper failed.", ErrorKind.INTERNAL)
        if proc.returncode != 0:
            category = fresh_category(home_path, before) or "internal"
            return FetchResult().fail(f"KeePassXC read failed: {category}.", KINDS[category])
        values = parse(proc.stdout)
        if values is None:
            return FetchResult().fail("KeePassXC helper output was malformed.", ErrorKind.INTERNAL)
        return FetchResult(secrets=values)

    def remediation(self, kind, cfg):
        if not kind:
            return ""
        hint = HINTS.get(kind, HINTS[ErrorKind.INTERNAL])
        return hint + PROFILE_NOTE if "hermes kpxc" in hint else hint


def setup_cli(parser):
    actions = parser.add_subparsers(dest="kpxc_action", required=True)
    actions.add_parser("status", help="Check the pairing and group; show helper receipts")
    pair = actions.add_parser("associate", allow_abbrev=False, help="Pair with the unlocked database")
    pair.add_argument("--replace", action="store_true", help="Rotate the current pairing for the same database")
    actions.add_parser("consent", help="Approve all mapped entries in KeePassXC")
    actions.add_parser("unpair", help="Remove this profile's local pairing, not the database key")
    mapping = actions.add_parser("map", help="Manage environment variable to entry mappings")
    edits = mapping.add_subparsers(dest="kpxc_edit", required=True)
    edits.add_parser("list", help="Show local names, UUIDs and approvals")
    drop = edits.add_parser("remove", help="Remove one mapping without deleting its KeePassXC entry")
    drop.add_argument("kpxc_name", metavar="NAME")
    add = edits.add_parser("add", allow_abbrev=False, help="Approve and save a mapping")
    add.add_argument("kpxc_name", metavar="NAME", help="Environment variable name")
    add.add_argument("kpxc_uuid", metavar="UUID", help="Entry UUID from Properties, never the password")
    add.add_argument("--group", dest="kpxc_group", metavar="GROUP", help="Unique group name (first add)")
    add.add_argument("--entries-have-urls", action="store_true", help="Confirm URLs on all entries (KeePassXC 2.8.0)")
    add.add_argument("--no-consent", action="store_true", help="Save pending; blocks all loads until consent")


def helper_args(args):
    """Only manual actions. Bind each user argument to its option, even if it starts with a dash."""
    action = args.kpxc_action
    if action in ("status", "consent"):
        return [action]
    if action == "associate":
        return ["associate", "--replace"] if args.replace else ["associate"]
    if action == "unpair":
        return ["remove"]
    if action != "map" or args.kpxc_edit not in ("add", "remove", "list"):
        raise ValueError("unsupported manual action")
    if args.kpxc_edit == "list":
        return ["map-list"]
    if args.kpxc_edit == "remove":
        return ["map-remove", f"--name={args.kpxc_name}"]
    argv = ["map-add", f"--name={args.kpxc_name}", f"--uuid={args.kpxc_uuid}"]
    if args.kpxc_group is not None:
        argv.append(f"--group={args.kpxc_group}")
    if args.entries_have_urls:
        argv.append("--entries-have-urls")
    if args.no_consent:
        argv.append("--no-consent")
    return argv


def _manual_error(proc):
    """Select fixed local guidance, never echo a failing process's stdout or stderr."""
    if proc.returncode == 2:
        last = proc.stderr.rstrip().rpartition("\n")[2]
        for prefix, guidance in (
            ("The first entry needs", "The first mapping requires --group with the dedicated group name."),
            ("KeePassXC must have exactly", "Use a unique KeePassXC group name."),
            ("The existing map", "The existing map uses a different group."),
            ("That name or entry", "That name or entry is already mapped."),
            ("That name is not", "That name is not mapped."),
            ("Cannot remove the last", "Cannot remove the last name. Disable the source instead."),
            ("--name", "Supply a valid environment variable name."),
            ("--uuid", "Supply the 32-hex entry UUID from Properties."),
            ("At most 32", "Only 32 names can be mapped."),
            ("KeePassXC 2.8.0: give", "Give every entry a URL, then retry with --entries-have-urls."),
            ("KeePassXC 2.8.0 crashes", 'Check all entry URLs before setting "entries_have_urls": true.'),
            ("KeePassXC is locked", "Unlock KeePassXC and retry."),
            ("KeePassXC GUI browser socket", "Check KeePassXC and Browser Integration."),
            ("KeePassXC association is missing", "Check the active database and this profile's pairing."),
            ("KeePassXC association state", "Check state permissions or an existing pairing before retrying."),
            ("KeePassXC configured entry/group", "Check the dedicated group, entry UUIDs and access decisions."),
            ("KeePassXC operation exceeded", "Operation timed out. Check the KeePassXC window and retry."),
            ("KeePassXC returned an invalid",
             "KeePassXC returned an invalid or unauthenticated response. Check the KeePassXC window and retry."),
            ("KeePassXC GUI integration currently supports Linux only.", "This helper supports Linux only."),
            ("Mapped entries need approval",
             "Mapped entries are not approved. Review the map, then run `hermes kpxc consent`."),
            ("Unsafe approval record.",
             "The approval record is unsafe. Check the mapping and run consent before editing."),
            ("Could not save the mapping.", "Could not save the mapping. Check storage and retry."),
            ("Python ", "Choose a helper venv running the tested Python 3.14 series."),
            ("KeePassXC helper configuration", "Missing or invalid mapping. Check env.json or add a first entry."),
            ("This profile's KeePassXC helper is busy", "Profile busy. Wait and retry."),
            ("This home's config.yaml", "Disable the conflicting KeePassXC source first."),
            ("PyNaCl is missing", "Install the pinned dependencies in the helper venv."),
            ("Profile changed", "Profile changed; check `hermes kpxc map list` before retrying."),
            ("Map may have changed", "Save uncertain; check `hermes kpxc map list` before retrying."),
        ):
            if last.startswith("kpxc-courier helper: " + prefix):
                return guidance
    return "Helper failed. Check the pairing, mapping and KeePassXC window before retrying."


_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_COUNT = r"(?:[1-9]|[12][0-9]|3[0-2])"
_STATUS_DETAILS = (
    rf"last successful read: {_COUNT} value\(s\) delivered at {RECEIPT_TIME.pattern}",
    rf"last read failed: (?:{'|'.join(KINDS)}) \(exit [23]\) at {RECEIPT_TIME.pattern}",
    rf"warning: {_NAME} is mapped but not approved yet; no keys will load until you run consent\.",
    rf"warning: {_NAME} is also set in (?:environment|\.env(?: and environment)?); that value wins unless "
    r"override_existing is true for this secret source\.",
    r"warning: the approval record is unsafe or malformed; reads are blocked\. Run consent to replace it\.",
    r"warning: KeePassXC 2\.8\.0 crashes when a looked-up entry has no URL \(KeePassXC issue 13865\); "
    r"keep a URL on every mapped entry\.",
)


def _manual_success(action, text):
    """Accept only the bundled manual action's output shape, never secret-source lines."""
    if len(text) > 160 * 1024:
        return False
    lines = text.removesuffix("\n").split("\n")
    if any(not line or not line.isprintable() or LINE.fullmatch(line) for line in lines):
        return False
    if action == "map-list":
        return (2 <= len(lines) <= 33 and re.fullmatch(r"group: .{1,1282} \([a-f0-9]{32}\)", lines[0])
                and all(re.fullmatch(_NAME + r"  [a-f0-9]{32}  "
                                     r"(approved|not approved yet|approval not recorded)", line) for line in lines[1:]))
    if action == "status":
        return (re.fullmatch(r"KeePassXC env helper: (ready|approval required) "
                             rf"\({_COUNT} configured, group verified; entries not read\)\.", lines[0])
                and all(any(re.fullmatch(pattern, line) for pattern in _STATUS_DETAILS) for line in lines[1:]))
    if action == "map-add":
        if re.fullmatch(rf"Mapped {_NAME}\. All mapped entries approved; values not printed\.", lines[0]):
            return len(lines) == 1
        return (re.fullmatch(rf"Mapped {_NAME}; no keys will load until you run consent\.", lines[0])
                and lines[1:] in ([], ['On KeePassXC 2.8.0, give every mapped entry a URL, then set '
                                       '"entries_have_urls": true in env.json before consent.']))
    if len(lines) != 1:
        return False
    if action == "associate":
        return lines[0] in (
            "KeePassXC env helper: associated.",
            "KeePassXC env helper: association replaced. KeePassXC stored it under the previous "
            "name, so the old key is already gone; nothing to remove.",
            "KeePassXC env helper: association replaced. Remove the previous Hermes key in KeePassXC "
            "(Database Settings > Browser Integration); it keeps working until you do.",
        )
    if action == "remove":
        return lines[0] == "KeePassXC env helper: association removed (also remove it in KeePassXC settings)."
    if action == "map-remove":
        return re.fullmatch(rf"Removed {_NAME}\. This does not revoke values already loaded\.", lines[0])
    return action == "consent" and re.fullmatch(
        rf"KeePassXC env helper: access approved for {_COUNT} configured entries; values not printed\.", lines[0])


def cli_main(args):
    """Use the active CLI profile, even during setup before the source is enabled."""
    from hermes_cli.config import load_config
    from hermes_constants import get_hermes_home

    argv = helper_args(args)
    action = argv[0]
    if action not in ("status", "map-list") and not (sys.stdin and sys.stdin.isatty()):
        print("kpxc: changes require an interactive terminal.", file=sys.stderr)
        return 2
    config = load_config()
    sources = config.get("secrets") if isinstance(config, dict) else None
    section = sources.get("kpxc_courier") if isinstance(sources, dict) else None
    cfg = section if isinstance(section, dict) else {}
    python = python_path(cfg)
    if python is None:
        print("kpxc: set secrets.kpxc_courier.python to the absolute path of the helper venv's bin/python.",
              file=sys.stderr)
        return 2
    if not (HELPER_DIR / "__main__.py").is_file():
        print("kpxc: the bundled helper is missing. Check the plugin installation.", file=sys.stderr)
        return 2
    dialog = action in ("associate", "consent") or (action == "map-add" and "--no-consent" not in argv)
    if dialog:
        print("kpxc: check the unlocked KeePassXC window. Allow only the expected requests within 120 seconds."
              + ("" if action == "associate" else " Tick Remember for each entry."), file=sys.stderr, flush=True)
    try:
        # A first add may also need a group lookup before the 120-second consent budget.
        proc = run_secret_cli([str(python), "-I", "-B", str(HELPER_DIR), *argv, "--home", str(get_hermes_home())],
                              allow_env=("XDG_RUNTIME_DIR",), timeout=130.0 if dialog else deadline(cfg, grace=2))
    except RuntimeError as exc:
        reason = "timed out" if isinstance(exc.__cause__, subprocess.TimeoutExpired) else "could not start"
        print(f"kpxc: helper {reason}. Check the profile before retrying.", file=sys.stderr)
        return 2
    if proc.returncode:
        print("kpxc:", _manual_error(proc), file=sys.stderr)
        return proc.returncode if proc.returncode > 0 else 2
    # Never relay stderr or a partial read. Manual success output is for this local terminal only.
    if not _manual_success(action, proc.stdout):
        print("kpxc: unexpected response from the helper. Check the profile before retrying.", file=sys.stderr)
        return 2
    sys.stdout.write(proc.stdout)
    if action == "status" and cfg.get("enabled") is not True:
        print("Note: secrets.kpxc_courier.enabled is not true. This source is not active.")
    return 0


def register(ctx):
    from hermes_constants import get_hermes_home

    # Dispatch may run later on a worker thread. Bind the registering profile, not the launch home.
    home = Path(get_hermes_home())

    def status_command(raw_args="", *, platform=None):
        if platform not in ("cli", "local"):
            return None
        if raw_args.strip():
            return "Usage: /kpxc (local delivery status only)."
        return load_status(home)

    ctx.register_secret_source(CourierSource())
    ctx.register_cli_command("kpxc", help="KeePassXC: pair, approve and map entries", setup_fn=setup_cli,
                             handler_fn=cli_main, description="Manage KeePassXC for the active Hermes profile. "
                             "An enabled source may load during command discovery.")
    ctx.register_command("kpxc", status_command, description="Last recorded KeePassXC delivery (local sessions only)")
