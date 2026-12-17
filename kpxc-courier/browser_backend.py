"""KeePassXC-backed browser-vault login backend.

Metadata is configured explicitly under ``vault.kpxc_courier.logins``. Secret
resolution is delegated to the existing KeePassXC helper and never returned to
the model; Hermes performs the origin check and browser write.
"""
from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timezone
from typing import Optional

from agent.vault_backends.base import LoginBackend
from agent.vault_store import VaultItemMeta, normalize_origin, totp_now

from .helper.hermes_keepassxc import service
from .helper.hermes_keepassxc.config import reference


PREFIX = "kpxc:"


def _profile_config() -> tuple[dict, dict]:
    from hermes_cli.config import load_config_readonly

    cfg = load_config_readonly()
    vault = cfg.get("vault") if isinstance(cfg, dict) else None
    secrets = cfg.get("secrets") if isinstance(cfg, dict) else None
    browser = vault.get("kpxc_courier") if isinstance(vault, dict) else None
    helper = secrets.get("kpxc_courier") if isinstance(secrets, dict) else None
    if not isinstance(browser, dict) or browser.get("enabled") is not True:
        return {}, {}
    if not isinstance(helper, dict) or helper.get("enabled") is not True:
        return {}, {}
    return browser, helper


def _uuid(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError
    item = reference({"uuid": value, "field": "password"})
    return item["uuid"]


def _origin(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError
    return normalize_origin(value)


def _refs(helper: dict, uuids: list[str]) -> list[dict]:
    mapped = {}
    for name, item in (helper.get("map") or {}).items():
        if isinstance(item, dict) and isinstance(item.get("uuid"), str):
            mapped[item["uuid"]] = {**item, "url": f"keepassxc://by-uuid/{item['uuid']}"}
    result = []
    for identity in uuids:
        item = mapped.get(identity)
        if item is None:
            item = {"uuid": identity, "url": f"keepassxc://by-uuid/{identity}", "field": "password"}
        result.append(item)
    return result


class KeePassXCLoginBackend(LoginBackend):
    name = "kpxc_courier"
    display_name = "KeePassXC (kpxc-courier)"
    prefix = PREFIX
    needs_unlock = False

    def __init__(self, home):
        self.home = home

    def _entries(self) -> dict[str, dict]:
        browser, _ = _profile_config()
        raw = browser.get("logins") if isinstance(browser, dict) else None
        if not isinstance(raw, dict):
            return {}
        result = {}
        for name, item in raw.items():
            if not isinstance(name, str) or not isinstance(item, dict):
                continue
            try:
                origin = _origin(item.get("origin"))
                uuid = _uuid(item.get("uuid"))
                identifier = item.get("identifier")
                identifier_type = item.get("identifier_type", "username")
                if not isinstance(identifier, str) or not identifier or identifier_type not in ("email", "phone", "username"):
                    continue
                otp_uuid = item.get("otp_uuid")
                if otp_uuid is not None:
                    otp_uuid = _uuid(otp_uuid)
                result[name] = {"origin": origin, "uuid": uuid, "identifier": identifier,
                                "identifier_type": identifier_type, "otp_uuid": otp_uuid}
            except (TypeError, ValueError):
                continue
        return result

    def list_items(self) -> list[VaultItemMeta]:
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        return [VaultItemMeta(id=f"{PREFIX}{name}", kind="login", label=name, origin=item["origin"],
                              created_at=now, identifier_type=item["identifier_type"],
                              identifier=item["identifier"], has_otp=bool(item["otp_uuid"]),
                              allowed_origins=(item["origin"],))
                for name, item in sorted(self._entries().items())]

    def get_meta(self, handle: str) -> Optional[VaultItemMeta]:
        if not isinstance(handle, str) or not handle.startswith(PREFIX):
            return None
        name = handle[len(PREFIX):]
        item = self._entries().get(name)
        if item is None:
            return None
        return next((meta for meta in self.list_items() if meta.id == handle), None)

    def _resolve(self, handle: str, *, otp: bool = False) -> str:
        if not isinstance(handle, str) or not handle.startswith(PREFIX):
            raise RuntimeError("KeePassXC login backend failed.")
        name = handle[len(PREFIX):]
        item = self._entries().get(name)
        if item is None or (otp and not item["otp_uuid"]):
            raise RuntimeError("KeePassXC login backend failed.")
        browser, helper = _profile_config()
        identity = item["otp_uuid"] if otp else item["uuid"]
        try:
            values = service.fetch(self.home, helper, _refs(helper, [identity]))
            value = values.get(identity)
            if not isinstance(value, str) or not value:
                raise RuntimeError
            return totp_now(value) if otp else value
        except Exception as exc:
            raise RuntimeError("KeePassXC login backend failed.") from exc

    def resolve_password(self, handle: str) -> str:
        return self._resolve(handle)

    def resolve_otp(self, handle: str) -> Optional[str]:
        name = handle[len(PREFIX):] if isinstance(handle, str) and handle.startswith(PREFIX) else ""
        item = self._entries().get(name)
        return self._resolve(handle, otp=True) if item and item["otp_uuid"] else None

    def fill_context(self):
        return nullcontext()


def register(ctx, home):
    if hasattr(ctx, "register_login_backend"):
        ctx.register_login_backend(KeePassXCLoginBackend(home))
