"""Finite exact mappings; derive per-entry UUID selectors before any socket I/O."""
import math
import re

from .errors import KeePassError

UUID = re.compile(r"[0-9a-f]{32}\Z")
# Stricter than Hermes' ``^...$`` (which accepts a trailing newline): names become output lines.
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


def uuid(value):
    if not isinstance(value, str) or UUID.fullmatch(value) is None:
        raise KeePassError("config")
    return value


def reference(value):
    if not isinstance(value, dict):
        raise KeePassError("config")
    identity = uuid(value.get("uuid"))
    selector = f"keepassxc://by-uuid/{identity}"
    # Accept only exact old aliases as input compatibility, never as a fallback.
    if "url" in value and value["url"] not in (selector, f"https://{identity}.hermes.invalid/"):
        raise KeePassError("config")
    return {**value, "url": selector}


def timeout(cfg):
    value = cfg.get("timeout_seconds", 3)
    if (isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value)
            or not 0 < value <= 10):
        raise KeePassError("config")
    return float(value)


def group_name(name):
    if (not isinstance(name, str) or not name or name != name.strip() or len(name) > 128
            or any(ord(c) < 32 for c in name)):
        raise KeePassError("config")
    return name


def settings(cfg):
    if not isinstance(cfg, dict) or cfg.get("enabled") is not True:
        raise KeePassError("config")
    # The operator's statement that every mapped entry has a URL (see service.refuse_urlless_crash).
    if not isinstance(cfg.get("entries_have_urls", False), bool):
        raise KeePassError("config")
    group_name(cfg.get("group"))
    uuid(cfg.get("group_uuid"))
    timeout(cfg)
    data = cfg.get("map")
    if not isinstance(data, dict) or not 1 <= len(data) <= 32:
        raise KeePassError("config")
    refs = []
    for key, value in data.items():
        if not isinstance(key, str) or ENV_NAME.fullmatch(key) is None:
            raise KeePassError("config")
        item = reference(value)
        if item.get("field") != "password":
            raise KeePassError("config")
        refs.append(item)
    if len({item["uuid"] for item in refs}) != len(refs):
        raise KeePassError("config")
    return refs


def group_uuids(payload, target):
    wrapper = payload.get("groups")
    if not isinstance(wrapper, dict) or not isinstance(wrapper.get("groups"), list):
        raise KeePassError("scope")
    pending = [(node, 0) for node in wrapper["groups"]]
    seen, matches = set(), []
    while pending:
        node, depth = pending.pop()
        if not isinstance(node, dict) or depth > 32 or len(seen) >= 4096:
            raise KeePassError("scope")
        identity, name, children = node.get("uuid"), node.get("name"), node.get("children")
        if (not isinstance(identity, str) or UUID.fullmatch(identity) is None or identity in seen
                or not isinstance(name, str) or not isinstance(children, list)):
            raise KeePassError("scope")
        seen.add(identity)
        if name == target:
            matches.append(identity)
        pending.extend((child, depth + 1) for child in children)
    return matches


def validate_groups(payload, cfg):
    if group_uuids(payload, cfg["group"]) != [cfg["group_uuid"]]:
        raise KeePassError("scope")
