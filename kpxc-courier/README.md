# kpxc-courier

**Unofficial** KeePassXC secret source for [Hermes Agent](https://github.com/NousResearch/hermes-agent).
It is not affiliated with or endorsed by the KeePassXC project.

It loads mapped API keys from your unlocked KeePassXC when Hermes loads a profile's secret sources.
You don't need a plaintext copy in `.env`. A separate helper talks to KeePassXC.

It never asks for your master password, never unlocks or exports the database, and has no plaintext
fallback.

> **0.4.0 preview.** Already paired? [Upgrade from 0.3.x](#upgrading-from-03x) instead of pairing again.
> If your installed version is 0.3.0, use the
> [pinned setup guide](https://github.com/spaghetticodez/kpxc-courier/blob/7665eff992a18b38c21db8c59905bd9e9e1d532f/kpxc-courier/README.md#setup).
> That version has no `hermes kpxc` command.

## How it works

1. Hermes discovers plugins or refreshes a profile's secret sources and runs the enabled helper for that home.
2. The helper talks to KeePassXC over its encrypted local Browser Integration socket.
3. It requests the mapped entry UUIDs and checks that the replies match the dedicated group.
4. The helper delivers all mapped values or none. Hermes can keep running after a failure.
   A successful delivery does not mean every key was applied: existing values normally win.

The helper's source is in this plugin's `helper/` directory, so it arrives at the same reviewed commit
as the plugin. It runs in a separate Python environment with PyNaCl and its dependencies.

## Requirements

- Linux
- KeePassXC with Browser Integration enabled. **On 2.8.0 a lookup without a URL can crash the GUI.**
  Give every mapped entry a URL before you start.
- Hermes `>=0.23.2`
- Python 3.14 for the helper's venv

## Setup

Use a private interactive terminal. Try a disposable profile and database first. The examples
assume the default home `~/.hermes` in that environment. For a named profile use `hermes -p <profile>`
instead of `hermes` throughout and change both the plugin path and any `--home` to match. Profiles have
separate pairings, mappings and approvals. Never put a password or API key on the command line.

1. **Install the plugin.** If the Hermes catalog lists 0.4.0, run `hermes plugins install kpxc-courier --enable`.
   If it still lists 0.3.0, wait for the catalog update or install directly from GitHub instead.
   For a direct install, review the commit, check that `kpxc-courier/plugin.yaml` says `0.4.0`,
   and replace the placeholder with that commit's full 40-character SHA. Use only one method.

   ```sh
   hermes plugins install 'spaghetticodez/kpxc-courier#kpxc-courier' --ref '<full-commit-id>' --enable
   ```

   Check the source and revision before accepting any prompts. A Git pin is not a catalog review.
   Hermes may need network access for Python, `uv` and its own dependencies. A fresh package-manager
   install of 0.4.0 is [not verified](https://github.com/spaghetticodez/kpxc-courier/blob/main/docs/VERIFICATION.md).
   Enabling the **plugin** makes the commands available; leave the **secret source** off until step 6.

2. **Create a fresh Python 3.14 environment for the helper.** pip checks PyNaCl, cffi and pycparser
   against the bundled hashes. Point Hermes at the venv's absolute interpreter path.

   ```sh
   python3.14 -m venv ~/.local/share/kpxc-courier-venv
   ~/.local/share/kpxc-courier-venv/bin/python -m pip install --require-hashes \
       -r ~/.hermes/plugins/kpxc-courier/helper/requirements.txt
   hermes config set secrets.kpxc_courier.python "$HOME/.local/share/kpxc-courier-venv/bin/python"
   hermes config set secrets.kpxc_courier.enabled false
   hermes kpxc --help
   ```

3. **Prepare the entries.** Enable Browser Integration. Create one uniquely named group (here
   `Dedicated`). Put each key in the **password** field of a separate entry. Give each a URL such
   as `https://kpxc-courier.invalid/` and save the database. Note each entry's UUID from Properties.
   Use dummy values for the first test. The helper accepts nonempty printable ASCII values only.

4. **Pair with the intended unlocked database.** Approve only the expected request in KeePassXC
   within 120 seconds. Use a distinct connection name for this profile.

   ```sh
   hermes kpxc associate
   ```

5. **Map and approve one entry at a time.** Replace the example names and UUIDs. The first add
   looks up the group UUID for you. Use `--entries-have-urls` only after checking **every** mapped
   entry, including the new one. On 2.8.0 you must confirm this on each normal add.

   ```sh
   hermes kpxc map add EXAMPLE_API_KEY '<first-entry-uuid>' --group Dedicated --entries-have-urls
   hermes kpxc map add EXAMPLE_TOKEN '<second-entry-uuid>' --entries-have-urls
   hermes kpxc map list
   hermes kpxc status
   ```

   Skip the second add if you only need one key. Each normal add checks **all** proposed entries
   before saving. When prompted, verify the entries, tick **Remember** and click **Allow**. No
   extra `consent` is needed after a successful add. Check that the list shows `approved` and that
   status verifies the group. The message that the source is not active is expected here.

6. **Enable automatic reads and verify a fresh load.**

   ```sh
   hermes config set secrets.kpxc_courier.enabled true
   hermes kpxc status
   ```

   Check the `KeePassXC (kpxc-courier): applied …` count for that process. `ready` alone confirms
   neither entry access nor delivery. Restart existing Hermes processes when safe and check their own
   load reports. To pause, run `hermes config set secrets.kpxc_courier.enabled false`.

## Autonomous browser logins

The optional browser-login backend lets Hermes fill an explicitly mapped KeePassXC login through
`browser_vault`, including a TOTP code from a second mapped entry. It is disabled unless both the
existing secret source and this browser section are explicitly enabled. The browser-vault handle shows
metadata only; Hermes resolves the password and code inside the protected fill path.

Add a profile configuration like this after pairing and approving the entries (replace the UUIDs):

```yaml
secrets:
  kpxc_courier:
    enabled: true
    # existing python, group, group_uuid, map and timeout_seconds settings remain here

vault:
  kpxc_courier:
    enabled: true
    logins:
      keycloak:
        origin: https://auth.example.org
        identifier: walle
        identifier_type: username
        uuid: 0123456789abcdef0123456789abcdef
        otp_uuid: fedcba9876543210fedcba9876543210
```

The `uuid` entry supplies the password. `otp_uuid`, when present, supplies a base32 TOTP seed
(or an `otpauth://totp/...` value) from another approved password-field mapping. Do not put either
secret in YAML. The origin is exact: no subdomains, paths or wildcard matching are inferred.

Use the normal `browser_vault` list/fill/code flow after enabling the section. Hermes still owns the
origin check, in-page re-check, redaction boundary and browser write. This integration requires the
plugin to be installed from a Hermes `verified` or `official` catalog source; a community plugin is
not permitted to register a browser login backend.

## Upgrading from 0.3.x

**Pause before switching revisions:** `hermes config set secrets.kpxc_courier.enabled false`.
Stop processes using this profile before the switch. Pausing does not revoke keys already loaded.
Keep the known-good commit, helper venv and a private backup of `keepassxc/env.json` (mode `0600`).
Do not copy the pairing to another home. Check every mapped entry's URL on KeePassXC 2.8.0.

- **Catalog install:** publishing to `main` does not change the catalog pin. Check your Hermes
  update settings first: some versions can apply a new catalog pin automatically. If you still
  have 0.3.0, wait for the 0.4.0 catalog entry before running `hermes plugins update kpxc-courier`.
- **Direct Git pin:** use `hermes plugins install <same-source> --force --ref <full-commit-id>`
  with the original source and the reviewed 0.4.0 commit. A direct pin does not track `main`.

Verify the installed `plugin.yaml` version before continuing. The helper requirements are unchanged
from 0.3.0.

Keep the existing pairing. While paused, run `hermes kpxc map list` and check every name and UUID.
**Stop if you do not recognize the entire map.** Otherwise, with the intended database unlocked, run:

```sh
hermes kpxc consent
hermes kpxc status
```

Approve only expected prompts, select **Remember** and **Allow**, then follow setup step 6.
With neither approval file present, a legacy home can still prompt on the first automatic read.
Its first successful delivery records the current UUIDs, so do not edit the map before establishing
that baseline. Never delete approval files to clear a warning.

**Rolling back:** pause first. Verify the map against your backup before re-enabling 0.3.x.
If the map changed, stop and review it: 0.3.x does not enforce the new approval gate.

## Checking and changing a profile

**Discovery can read entries before any `hermes kpxc` command**, even help, if the source is enabled.
Pause before troubleshooting a bad map. Names and UUIDs can appear in terminal output and history.

| Goal | Use |
|---|---|
| Last recorded delivery or failure, no new lookup | `/kpxc` in an existing local session. No names, UUIDs, paths or values; no status on messaging platforms. |
| Inspect local mappings without Hermes discovery | `~/.local/share/kpxc-courier-venv/bin/python -I -B ~/.hermes/plugins/kpxc-courier/helper map-list --home ~/.hermes` |
| Check the pairing, group and warnings | `hermes kpxc status` with the database unlocked. The status action itself reads no entries. |
| Remove one mapping, not the database entry | `hermes kpxc map remove NAME`. To stop using the last one, disable the source. |
| Rotate a working pairing | `hermes kpxc associate --replace` with a new connection name. Verify before revoking the old key in KeePassXC. |
| Remove the local pairing only | Pause first, then `hermes kpxc unpair`. This does not revoke the key in KeePassXC. |

`map add … --no-consent` defers approval. A pending UUID blocks **all** automatic reads for this
profile before the helper opens the socket. Review the map and run `hermes kpxc consent` to approve
the full set. Local approval tracks UUIDs, not names, and cannot prove that KeePassXC remembered access.

## Desktop failure notices

Notices are **off by default**. Use `hermes config set secrets.kpxc_courier.notify true` to opt in
for this profile. Use `false` to turn them off. This does not enable the source itself.

On a failed automatic read, the helper can show a short, fixed message on the local desktop.
It attempts at most one notice per failure category per profile in 15 minutes. A different failure
can appear sooner. Consider who can see your screen: the notice can reveal that you use KeePassXC
and why a load failed, but not names, paths, UUIDs or values. It cannot unlock the database or
restart Hermes. Delivery needs a running desktop session and may not work during early startup.
Use `/kpxc` for the last recorded result; silence does not mean success.

## Security and disclosure

- **Network:** no runtime network requests or telemetry by this plugin. The helper uses the local
  KeePassXC socket. Setup can download Hermes tooling and three hash-pinned helper wheels from PyPI.
- **In Hermes:** standard library and public plugin APIs only. The plugin registers one secret source,
  `hermes kpxc` for management and `/kpxc` for local receipt checks. Neither command exposes `read`.
  `python_runtime: external` means you install the helper dependencies, not Hermes. The plugin does
  not import PyNaCl or load the pairing key.
- **Child process:** one helper run per load: the interpreter you configured, `-I -B`, the plugin's
  own `helper/` directory, argv only (no shell), stdin closed, an allowlisted environment plus
  `XDG_RUNTIME_DIR` to find the socket. The plugin allows `timeout_seconds` plus 1.25 s only when
  notices are enabled, to cover the notifier's 1 s deadline. Its output is parsed strictly;
  its stderr is never printed. A native CLI action launches a separate manual helper with the same
  environment restrictions. The CLI checks its output format and uses fixed failure messages.
- **Stored credential:** the helper, not the plugin, keeps the pairing key in
  `<profile home>/keepassxc/association.json` (mode `0600`). Treat it as a credential. It also writes
  `read-failure.json` (category, exit code and time), `read-success.json` (count and time), `approved.json` (format
  version, entry UUIDs and timestamp), and an empty `approval-required` marker. These files are
  private (`0600`) and contain no entry values. Do not delete the marker or copy it between homes.
  Mapping edits also write `env.json` (`0600`), with mapping metadata, not passwords.
  Optional notices store only failure categories and attempt times in `notice-times.json` (`0600`).
  The plugin itself writes no state. Failed fetches check for a fresh failure receipt. Local `/kpxc`
  reads both receipt types. Helper `status` also checks names in the profile's `.env` for conflicts.
- **Redaction:** Hermes can redact qualifying applied values, not every possible key. Never post raw
  output. A process or child that inherits a value can still use it. Map only what Hermes needs.
- **No self-update, runtime downloads or background process.** The only other program the
  helper can start is `/usr/bin/notify-send` with fixed text, and only with `read --notify`.
- **Limits:**
  - Locking KeePassXC blocks the next load, not keys already in a running Hermes.
  - Reads can happen at startup, at plugin discovery, on cron jobs and on a multiplexed desktop
    `/reload`. Built-in commands such as `hermes config set` skip plugin discovery; a successful
    config change is not a load test.
  - The group and UUID checks are not a vault ACL: any process that holds the pairing key can ask
    KeePassXC directly. See
    [behaviour and limits](https://github.com/spaghetticodez/kpxc-courier/blob/main/docs/HELPER.md#behaviour-and-limits).

## Troubleshooting

Start with `/kpxc` in a local session or the category from `KeePassXC read failed: <category>`.
Receipts can be stale. For unexpected failures, pause the source before running management commands.
After fixing the problem, repeat setup step 6. Do not run the helper's `read` to debug: it prints keys.

| Category or symptom | Fix |
|---|---|
| `locked` | Unlock KeePassXC, then restart Hermes |
| `unavailable` | Start KeePassXC with Browser Integration enabled |
| `unapproved`, or all keys missing after an add | Check `hermes kpxc map list`. Remove an unwanted pending name or run `hermes kpxc consent` for the verified set. |
| `busy` | Wait for the other helper operation to finish and retry; no need to pair again |
| `association` | Check the profile and active database first. For a missing pairing, use `hermes kpxc associate`, review the map, then `hermes kpxc consent`. Do not unpair a working database to diagnose another. |
| `state`, `protocol` | Stop and check private file ownership, permissions and the local KeePassXC instance. Do not delete the pairing or relax checks. |
| `timeout` | Check for a pending dialog. If necessary adjust `timeout_seconds` in `env.json` (at most 10) and `secrets.kpxc_courier.timeout_seconds` (default 5, at most 30). |
| `config`, `scope` | Check `env.json`: `group`, `group_uuid`, entry UUIDs, modes `0700`/`0600` |
| `keepassxc_bug`, or KeePassXC 2.8.0 closes when Hermes starts | KeePassXC 2.8.0 crashes on an entry without a URL. Give every mapped entry a URL, then add `"entries_have_urls": true` to `env.json` ([details](https://github.com/spaghetticodez/kpxc-courier/blob/main/docs/HELPER.md#keepassxc-280-mapped-entries-need-a-url)) |
| `dependency` | PyNaCl is missing from the venv: repeat setup step 2 |
| `platform` | The helper supports Linux only |
| helper interpreter is not configured | Set `secrets.kpxc_courier.python` to the venv's absolute `bin/python` |
| `conflict` | `config.yaml` also enables `secrets.keepassxc` or `vault.keepassxc`, which belong to a different KeePassXC plugin; disable it |
| `internal`, or helper could not start | Check the venv's `bin/python --version` for 3.14 and the installed helper path. A crash or missing receipt may leave no specific category. Try `hermes kpxc status` with the source paused. |
| `ready`, but fewer keys applied | Check that the source is enabled and look for existing names in the environment or `.env`. Never paste their values. |
| Unknown `kpxc` command | Check the active profile and installed revision. The 0.3.0 catalog plugin uses the direct helper. |

## More

The links below follow `main`. For version-specific details, use `docs/` at the same commit as the plugin.

- [Helper guide](https://github.com/spaghetticodez/kpxc-courier/blob/main/docs/HELPER.md): every
  action, key rotation, behaviour and limits, use without the plugin, removal
- [UUID selection](https://github.com/spaghetticodez/kpxc-courier/blob/main/docs/UUID_SELECTION.md)
- [What was tested](https://github.com/spaghetticodez/kpxc-courier/blob/main/docs/VERIFICATION.md)

## License

[MIT](LICENSE)
