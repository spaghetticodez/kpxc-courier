#!/usr/bin/env python3
"""Static drift check: does a Hermes source tree still match what this plugin relies on?

Run it after every ``hermes update``::

    python3 scripts/hermes_drift_check.py [--hermes-source ~/.hermes/hermes-agent]

Hermes is never imported, so no secret source, plugin or helper runs. Each check prints one
fixed line; file contents are never echoed. Exit 0 = all pass, 1 = drift, 2 = not a source tree.

The plugin parses its own helper output. Only ``--command`` checks the separate ``secrets.command``
path. It runs two extracted legacy parser functions on synthetic vectors after checking their shape.
Use only with the operator's own installed tree; this is not a sandbox for untrusted code.
"""
import argparse
import ast
import os
from pathlib import Path
import re
import sys

MAX_SOURCE = 2 * 1024 * 1024
BASE = "agent/secret_sources/base.py"
COMMAND = "agent/secret_sources/command.py"
REDACT = "agent/redact.py"
SECRET_REDACTION = "agent/redact_secret_sources.py"
ENV_LOADER = "hermes_cli/env_loader.py"
# The plugin maps the helper's failure categories onto these (kpxc-courier/courier.py).
REQUIRED_ERROR_KINDS = ("AUTH_FAILED", "BINARY_MISSING", "INTERNAL", "NETWORK", "REF_INVALID", "TIMEOUT")
# Byte-for-byte what the helper's ``read`` prints, and what Hermes must parse back.
PARSER_VECTORS = (
    ('FIXTURE_API_KEY="plain-value"\n', {"FIXTURE_API_KEY": "plain-value"}),
    ('FIXTURE_API_KEY=" padded value "\n', {"FIXTURE_API_KEY": " padded value "}),
    ('FIXTURE_TOKEN="a\\tb"\n', {"FIXTURE_TOKEN": r"a\tb"}),
    ('FIXTURE_TOKEN="in"ner"\nOTHER_KEY_2="it\'s"\n', {"FIXTURE_TOKEN": 'in"ner', "OTHER_KEY_2": "it's"}),
)
PARSER_FUNCTIONS = ("unquote_dotenv_value", "_parse_dotenv_map")
ALLOWED_CALLS = {"len", "isinstance", "str", "dict", "unquote_dotenv_value"}
SAFE_BUILTINS = {"len": len, "isinstance": isinstance, "str": str, "dict": dict}


class Drift(Exception):
    """A check failed; the message is fixed text, never source contents."""


def default_source():
    return Path(os.path.expanduser("~")) / ".hermes" / "hermes-agent"


def parse(root, relative):
    path = Path(root) / relative
    try:
        if not path.is_file() or path.stat().st_size > MAX_SOURCE:
            raise Drift(f"{relative} is missing or oversized")
        return ast.parse(path.read_bytes().decode("utf-8"), filename=relative)
    except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
        raise Drift(f"{relative} could not be read or parsed") from None


def top_level(tree, kind, name):
    return next((node for node in tree.body if isinstance(node, kind) and node.name == name), None)


def assigned(tree, name):
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name):
            return node.value
    return None


def check_api_version(root):
    value = assigned(parse(root, BASE), "SECRET_SOURCE_API_VERSION")
    if not (isinstance(value, ast.Constant) and value.value == 1):
        raise Drift("SECRET_SOURCE_API_VERSION is no longer 1; re-run the plugin suite on this Hermes")


def check_error_kinds(root):
    enum = top_level(parse(root, BASE), ast.ClassDef, "ErrorKind")
    members = {target.id for node in (enum.body if enum else ()) if isinstance(node, ast.Assign)
               for target in node.targets if isinstance(target, ast.Name)}
    missing = [name for name in REQUIRED_ERROR_KINDS if name not in members]
    if missing:
        raise Drift("ErrorKind lacks " + ", ".join(missing))


def check_helper_cli(root):
    """CourierSource calls run_secret_cli(argv, allow_env=..., timeout=...)."""
    helper = top_level(parse(root, BASE), ast.FunctionDef, "run_secret_cli")
    if helper is None:
        raise Drift("run_secret_cli is missing")
    args = helper.args
    positional = args.posonlyargs + args.args
    keywords = {arg.arg for arg in args.kwonlyargs}
    required = {arg.arg for arg, default in zip(args.kwonlyargs, args.kw_defaults) if default is None}
    supplied = {"allow_env", "timeout"}
    if (not positional or positional[0].arg != "argv" or len(positional) - len(args.defaults) > 1
            or not required <= supplied <= keywords):
        raise Drift("run_secret_cli no longer has the expected argv, allow_env and timeout signature")


def _refuse_unexpected(function):
    for node in ast.walk(function):
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.Lambda)):
            raise Drift("dotenv parser changed shape (unexpected statement)")
        if isinstance(node, ast.Attribute) and node.attr.startswith("__"):
            raise Drift("dotenv parser changed shape (dunder access)")
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id not in ALLOWED_CALLS):
            raise Drift("dotenv parser changed shape (unexpected call)")


def check_command_parser(root):
    tree = parse(root, COMMAND)
    reads_timeout = any(
        isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get"
        and node.args and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "helper_timeout_seconds" for node in ast.walk(tree))
    if not reads_timeout:
        raise Drift("secrets.command no longer reads helper_timeout_seconds")
    parser = top_level(tree, ast.FunctionDef, "_parse_dotenv_map")
    if parser and _calls(parser, "parse_dotenv_bindings_text"):
        raise Drift("secrets.command uses dotenv quoting; quotes or backslashes can change values. "
                    "Use the kpxc_courier plugin instead")
    pattern = assigned(tree, "_ENV_LINE")
    if not (isinstance(pattern, ast.Call) and len(pattern.args) == 1
            and isinstance(pattern.args[0], ast.Constant) and isinstance(pattern.args[0].value, str)):
        raise Drift("dotenv line pattern changed shape")
    functions = [top_level(tree, ast.FunctionDef, name) for name in PARSER_FUNCTIONS]
    if None in functions:
        raise Drift("dotenv parser functions are missing")
    for function in functions:
        _refuse_unexpected(function)
        function.decorator_list, function.returns = [], None  # fresh tree per call; nothing else runs
    namespace = {"__builtins__": SAFE_BUILTINS, "_ENV_LINE": re.compile(pattern.args[0].value)}
    module = ast.Module(body=list(functions), type_ignores=[])
    try:
        exec(compile(ast.fix_missing_locations(module), COMMAND, "exec"), namespace)  # noqa: S102
        parsed = [namespace["_parse_dotenv_map"](raw) for raw, _expected in PARSER_VECTORS]
    except Exception:
        raise Drift("dotenv parser raised on env-helper output") from None
    if parsed != [expected for _raw, expected in PARSER_VECTORS]:
        raise Drift("dotenv parser no longer returns env-helper values exactly")


def _calls(tree, name):
    return any(isinstance(node, ast.Call) and (
        (isinstance(node.func, ast.Name) and node.func.id == name)
        or (isinstance(node.func, ast.Attribute) and node.func.attr == name)) for node in ast.walk(tree))


def _scrubs_text(redact):
    """Recognize the two stock assignments, not arbitrary calls elsewhere in the tree."""
    scrub = top_level(redact, ast.FunctionDef, "redact_sensitive_text")
    if scrub is None:
        return False
    exact = "redact_secret_source_values(redact_registered_vault_values(text))"
    for stmt in scrub.body:
        if isinstance(stmt, (ast.Return, ast.Raise)):
            break
        if not isinstance(stmt, ast.Assign):
            continue
        # Compare normalized syntax so comments and line wrapping do not matter.
        assignment = ast.unparse(stmt)
        if assignment == f"text = {exact}":
            return True
        if assignment == "text = _redact_exact_values(text)":
            helper = top_level(redact, ast.FunctionDef, "_redact_exact_values")
            return (helper is not None and len(helper.body) == 1
                    and ast.unparse(helper.body[0]) == f"return {exact}")
    return False


def upstream_redaction_missing(root):
    """Check known source shapes; only a runtime test can prove masking."""
    try:
        module = parse(root, SECRET_REDACTION)
        loader = parse(root, ENV_LOADER)
        redact = parse(root, REDACT)
    except Drift as exc:
        return str(exc)
    for name in ("publish_secret_source_values", "redact_secret_source_values"):
        if top_level(module, ast.FunctionDef, name) is None:
            return f"agent.redact_secret_sources.{name} is gone"
    if not _calls(loader, "publish_secret_source_values"):
        return "the env loader no longer publishes applied secret-source values"
    if not _scrubs_text(redact):
        return "unrecognized scrub path in redact_sensitive_text"
    return None


def check_exact_redaction(root):
    missing = upstream_redaction_missing(root)
    if missing is not None:
        raise Drift(f"exact redaction unverified: {missing}. Check Hermes version (minimum 0.23.2) and wiring")


CHECKS = (("api_version", check_api_version), ("error_kinds", check_error_kinds),
          ("helper_cli", check_helper_cli), ("exact_redaction", check_exact_redaction))


def run(root, *, command=False):
    report = []
    checks = CHECKS + (("command_parser", check_command_parser),) if command else CHECKS
    for name, check in checks:
        try:
            check(root)
        except Drift as exc:
            report.append((name, False, str(exc)))
        except Exception as exc:  # a checker bug is drift to investigate, never a silent pass
            report.append((name, False, f"checker error ({type(exc).__name__})"))
        else:
            report.append((name, True, ""))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(prog="hermes_drift_check.py",
                                     description="Static drift check of a Hermes source tree")
    parser.add_argument("--hermes-source", type=Path, default=default_source(),
                        help="Hermes source checkout (default: ~/.hermes/hermes-agent)")
    parser.add_argument("--command", action="store_true", help="also check the legacy secrets.command parser")
    args = parser.parse_args(argv)
    root = args.hermes_source.expanduser()
    if not (root / "agent" / "secret_sources").is_dir():
        print("hermes-drift-check: not a Hermes source tree.", file=sys.stderr)
        return 2
    print(f"Hermes source: {root}")
    if not args.command:
        print("Scope: plugin only; for secrets.command add --command.")
    report = run(root, command=args.command)
    for name, ok, detail in report:
        print(f"PASS {name}" if ok else f"FAIL {name}: {detail}")
    return 0 if all(ok for _name, ok, _detail in report) else 1


if __name__ == "__main__":
    sys.exit(main())
