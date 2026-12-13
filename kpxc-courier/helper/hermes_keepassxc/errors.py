"""Only fixed diagnostics cross the provider boundary."""


class KeePassError(Exception):
    def __init__(self, category="protocol"):
        self.category = category if category in MESSAGES else "protocol"
        super().__init__(MESSAGES[self.category])


MESSAGES = {
    "busy": "This profile's KeePassXC helper is busy. Wait for the other operation to finish, then retry.",
    "unapproved": "Mapped entries need approval. Run the helper's consent action for this profile home, "
                  "then restart Hermes. No entry was read.",
    "protocol": "KeePassXC returned an invalid or unauthenticated response.",
    "locked": "KeePassXC is locked or unavailable; unlock it externally and retry.",
    "association": "KeePassXC association is missing, revoked or belongs to another database/home. "
                   "Run the helper's associate action for this profile home.",
    "state": "KeePassXC association state is unsafe or malformed.",
    "scope": "KeePassXC configured entry/group scope could not be verified.",
    "config": "KeePassXC helper configuration is invalid; check <profile home>/keepassxc/env.json against the "
              "kpxc-courier README.",
    "timeout": "KeePassXC operation exceeded its deadline.",
    "unavailable": "KeePassXC GUI browser socket is unavailable or unsafe.",
    "dependency": "PyNaCl is missing; install the locked requirements into the helper venv.",
    "platform": "KeePassXC GUI integration currently supports Linux only.",
    "conflict": "This home's config.yaml also enables secrets.keepassxc or vault.keepassxc, a different KeePassXC "
                "plugin that would share this association; disable it.",
    "keepassxc_bug": "KeePassXC 2.8.0 crashes when a looked-up entry has no URL (KeePassXC issue 13865), so no "
                     "entry was read. Give every mapped entry a URL in KeePassXC, then add "
                     "\"entries_have_urls\": true to <profile home>/keepassxc/env.json.",
}
