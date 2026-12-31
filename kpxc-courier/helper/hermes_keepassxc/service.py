"""Fresh reads only. No plaintext persistence, cache or GUI unlock requests."""
from contextlib import contextmanager

from . import state
from .config import timeout, validate_groups
from .errors import KeePassError
from .protocol import Client, encode


def identity(reply, association, *, required=False):
    for field in ("hash", "id"):
        if (required or field in reply) and reply.get(field) != association[field]:
            raise KeePassError("association")


# Releases that die on a by-uuid lookup of an entry without a URL (KeePassXC issue 13865).
URLLESS_CRASH_VERSIONS = frozenset({"2.8.0"})


def crashes_without_url(client):
    return client.version in URLLESS_CRASH_VERSIONS


def version_unknown(client):
    """No usable version string: the reply may predate or change the field, so do not guess."""
    return getattr(client, "version_unknown", False)


def refuse_urlless_crash(client, cfg):
    """Fail closed before any entry lookup unless the configuration states that mapped entries have URLs."""
    if (crashes_without_url(client) or version_unknown(client)) and cfg.get("entries_have_urls") is not True:
        raise KeePassError("keepassxc_bug")


@contextmanager
def authenticated(home, budget):
    association = state.load(home)
    with Client(budget) as client:
        reply = client.request("get-databasehash")
        if reply.get("hash") != association["hash"]:
            raise KeePassError("association")
        version = reply.get("version")  # KeePassXC sends it in every encrypted reply
        client.version = version if isinstance(version, str) else None
        client.version_unknown = not isinstance(version, str)
        reply = client.request("test-associate", id=association["id"], key=association["key"])
        identity(reply, association, required=True)
        yield client, association


def fetch(home, cfg, refs, *, budget=None):
    """Fresh authenticated reads of already-validated refs.

    ``budget`` overrides the configured deadline only for an explicit interactive consent run."""
    with authenticated(home, timeout(cfg) if budget is None else budget) as (client, association):
        groups = client.request("get-database-groups")
        identity(groups, association)
        validate_groups(groups, cfg)
        refuse_urlless_crash(client, cfg)
        result = {}
        for ref in refs:
            reply = client.request("get-logins", id=association["id"], url=ref["url"],
                                   keys=[{"id": association["id"], "key": association["key"]}])
            identity(reply, association, required=True)
            entries = reply.get("entries")
            if not isinstance(entries, list) or len(entries) != 1:
                raise KeePassError("scope")
            entry = entries[0]
            if (not isinstance(entry, dict) or entry.get("uuid") != ref["uuid"]
                    or entry.get("group") != cfg["group"] or entry.get("expired") == "true"):
                raise KeePassError("scope")
            password = entry.get("password")
            if not isinstance(password, str) or not password or "\x00" in password:
                raise KeePassError("scope")
            result[ref["uuid"]] = password
        return result


def associate(home, budget=120):
    # No silent overwrite; require explicit remove first.
    from pathlib import Path
    if (Path(home) / "keepassxc" / "association.json").exists():
        raise KeePassError("state")
    with Client(budget) as client:
        database_hash = client.request("get-databasehash").get("hash")
        from nacl.public import PrivateKey
        key = encode(bytes(PrivateKey.generate().public_key))
        reply = client.request("associate", key=client.public, idKey=key)
        if reply.get("hash") != database_hash:
            raise KeePassError("association")
        state.save(home, {"id": reply.get("id"), "hash": database_hash, "key": key})


def reassociate(home, budget=120):
    """Rotate this home's association without a window with no working key.

    The current association is loaded and validated before any socket I/O. The new one must be
    for the same database (checked before the dialog and again in its reply) and pass
    ``test-associate`` before it replaces the old one atomically. Returns True when KeePassXC
    stored it under the old name, which overwrote, and so already revoked, the old key."""
    old = state.load(home)
    with Client(budget) as client:
        if client.request("get-databasehash").get("hash") != old["hash"]:
            raise KeePassError("association")  # another database is active; no dialog is shown
        from nacl.public import PrivateKey
        key = encode(bytes(PrivateKey.generate().public_key))
        reply = client.request("associate", key=client.public, idKey=key)
        new = {"id": reply.get("id"), "hash": reply.get("hash"), "key": key}
        if new["hash"] != old["hash"] or not isinstance(new["id"], str):
            raise KeePassError("association")
        identity(client.request("test-associate", id=new["id"], key=key), new, required=True)
    state.replace(home, old, new)
    return new["id"] == old["id"]


def health(home, budget=3):
    with authenticated(home, budget):
        return True
