"""kpxc-courier: unofficial, stdlib-only KeePassXC secret source for Hermes.

Every read is delegated to the helper in ``helper/`` beside this file, started on the interpreter of
the user's own venv (the only place PyNaCl is installed). The association key and the encrypted
Browser Integration protocol stay in that short-lived child process; Hermes only runs it and parses
its output. On a failed read the helper records a fixed category in
``<home>/keepassxc/read-failure.json``; only a receipt written by THIS run is trusted, and helper
stdout/stderr never reach an error message.
"""
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from agent.secret_sources.base import ErrorKind, FetchResult, SecretSource, run_secret_cli

HELPER_DIR = Path(__file__).resolve().parent / "helper"
LINE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="([\x20-\x7e]*)"\Z')
RECEIPT = Path("keepassxc") / "read-failure.json"
MAX_RECEIPT = 512
DEFAULT_TIMEOUT = 5.0
MAX_TIMEOUT = 30.0
KINDS = {"locked": ErrorKind.AUTH_FAILED, "association": ErrorKind.AUTH_FAILED, "state": ErrorKind.AUTH_FAILED,
         "unapproved": ErrorKind.AUTH_FAILED,
         "unavailable": ErrorKind.NETWORK, "timeout": ErrorKind.TIMEOUT,
         "config": ErrorKind.REF_INVALID, "scope": ErrorKind.REF_INVALID, "conflict": ErrorKind.REF_INVALID,
         "keepassxc_bug": ErrorKind.REF_INVALID,
         "dependency": ErrorKind.BINARY_MISSING, "platform": ErrorKind.BINARY_MISSING,
         "protocol": ErrorKind.INTERNAL, "busy": ErrorKind.INTERNAL, "internal": ErrorKind.INTERNAL}
# remediation() only receives the kind, so each hint covers every category mapped to it.
# {helper} becomes the exact helper command for a valid configuration, else a placeholder.
HINTS = {
    ErrorKind.AUTH_FAILED: "Unlock KeePassXC. If unpaired, run `{helper} associate --home <profile home>`. "
                           "For unapproved entries run `{helper} consent --home <profile home>`. Then restart Hermes.",
    ErrorKind.NETWORK: "Start KeePassXC with Browser Integration enabled and unlock it; then restart Hermes.",
    ErrorKind.TIMEOUT: "KeePassXC answered too slowly: raise timeout_seconds in <profile home>/keepassxc/env.json "
                       "(at most 10) and secrets.kpxc_courier.timeout_seconds.",
    ErrorKind.REF_INVALID: "Check <profile home>/keepassxc/env.json (group, group_uuid, entry UUIDs) and run "
                           "`{helper} status --home <profile home>`.",
    ErrorKind.BINARY_MISSING: "Set secrets.kpxc_courier.python to the absolute path of bin/python in the helper "
                              "venv (Linux, Python 3.14, PyNaCl); if it is set, reinstall the plugin.",
    ErrorKind.INTERNAL: "If busy, wait for the other operation to finish and retry. Otherwise run "
                        "`{helper} status --home <profile home>` for the last failure category.",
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
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or not os.access(value, os.X_OK):
        return None
    return Path(value)


def timeout_seconds(cfg):
    value = cfg.get("timeout_seconds", DEFAULT_TIMEOUT)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= MAX_TIMEOUT:
        return DEFAULT_TIMEOUT
    return float(value)


def _open_receipt(home):
    """(identity, fd) of an owner-only 0600 single-link regular receipt, or (None, None)."""
    try:
        fd = os.open(Path(home) / RECEIPT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None, None
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1 or info.st_size > MAX_RECEIPT):
        os.close(fd)
        return None, None
    return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size), fd


def receipt_identity(home):
    identity, fd = _open_receipt(home)
    if fd is not None:
        os.close(fd)
    return identity


def fresh_category(home, before):
    """The category of a receipt this run wrote (the helper replaces it atomically), else None."""
    identity, fd = _open_receipt(home)
    if fd is None:
        return None
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(MAX_RECEIPT + 1)
    if identity == before:
        return None
    try:
        body = json.loads(raw)
    except ValueError:
        return None
    category = body.get("category") if isinstance(body, dict) else None
    return category if isinstance(category, str) and category in KINDS else None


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
        return timeout_seconds(cfg if isinstance(cfg, dict) else {}) + 2

    def config_schema(self):
        return {
            "enabled": {"description": "Master switch", "default": False},
            "python": {"description": "Absolute path to bin/python of the helper venv (Python 3.14 with PyNaCl)",
                       "default": ""},
            "timeout_seconds": {"description": f"Helper deadline, above 0 and at most {MAX_TIMEOUT:g}",
                                "default": DEFAULT_TIMEOUT},
            "override_existing": {"description": "Resolved values overwrite .env/shell values", "default": False},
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
            proc = run_secret_cli([str(python), "-I", "-B", str(HELPER_DIR), "read", "--home", str(home_path)],
                                  allow_env=("XDG_RUNTIME_DIR",), timeout=timeout_seconds(cfg))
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
        python = python_path(cfg) if isinstance(cfg, dict) else None
        helper = f"{python or '<venv>/bin/python'} -I -B {HELPER_DIR}"
        return HINTS.get(kind, HINTS[ErrorKind.INTERNAL]).replace("{helper}", helper)


def register(ctx):
    ctx.register_secret_source(CourierSource())
