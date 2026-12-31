# Helper guide

The helper is the part of `kpxc-courier` that talks to KeePassXC. It lives in the plugin's `helper/`
directory, runs as a separate short-lived process on a Python environment of your own, and never
imports Hermes. The pairing key and the encrypted Browser Integration protocol stay in that process;
Hermes receives only the final values.

Setup is in the [plugin README](../kpxc-courier/README.md#setup). This page covers the rest.

## Native commands and direct helper calls (0.4.0)

`hermes kpxc` uses the active profile's configured interpreter and home. The direct helper takes
`--home` instead. Do not mix up the two forms:

| After `hermes kpxc` | Direct helper action (also pass `--home`) |
|---|---|
| `associate [--replace]`, `consent`, `status` | Same action and options |
| `map add NAME UUID` | `map-add --name NAME --uuid UUID` |
| `map list` | `map-list` |
| `map remove NAME` | `map-remove --name NAME` |
| `unpair` | `remove` |
| No equivalent | `read` writes credentials to stdout. Never use it to check status. |

Both add forms accept `--group GROUP`, `--entries-have-urls` and `--no-consent`.
Changes via Hermes require a terminal on stdin **in the parent**; this discourages accidental commands,
not a guarantee of human consent. Direct helper calls do not have this check. The CLI allows 130 s
for pairing, consent and normal adds; otherwise it allows the larger of the source timeout and
10 s, plus 2 s.

An enabled source can fetch at plugin discovery **before** the CLI parses arguments or checks for a
terminal. Even `--help` and `map list` can trigger that fetch. To inspect mappings offline, use the
direct `map-list` action below. To check the last delivery in an existing local session, use `/kpxc`
without arguments. The handler uses only the registering profile's private success and failure
receipts; it does not run the helper or check the current GUI. It returns nothing on remote or
unidentified platforms. Missing or invalid receipts are ignored; the record may be out of date.

## Running it

```text
<venv>/bin/python -I -B <plugin dir>/helper <action> --home <profile home>
```

- `<venv>` is the environment you created from `helper/requirements.txt`.
- `<plugin dir>` is `<profile home>/plugins/kpxc-courier`.
- `-I` makes Python ignore an inherited `PYTHONPATH` and the user site directory. `-B` keeps bytecode
  out of the plugin directory.
- `--home` is always explicit. Each profile has its own `env.json` and pairing in its own home; a
  pairing copied from another home is refused.

For the default home and the venv in the [setup guide](../kpxc-courier/README.md#setup), define this
shell function in a private terminal. For a named profile adjust the plugin path and every `--home`
argument to match that profile. This is a shortcut for the direct helper, not `hermes kpxc`.

```sh
kpxc() { ~/.local/share/kpxc-courier-venv/bin/python -I -B ~/.hermes/plugins/kpxc-courier/helper "$@"; }
```

| Action | What it does | KeePassXC dialog |
|---|---|---|
| `associate` | Pairs this profile home with the active database | Yes (120 s) |
| `associate --replace` | Rotates the pairing key ([below](#rotate-the-pairing-key)) | Yes (120 s) |
| `consent` | Reads every mapped entry once so you can tick **Remember** and **Allow**; prints no values | As needed (120 s for the set) |
| `map-add` | Validates and approves the proposed map before saving it | As needed (120 s for the set) |
| `map-list` | Shows the local group, names, UUIDs and approval state | No socket |
| `map-remove` | Removes one mapping and retires its local approval | No socket |
| `status` | Verifies pairing and group; shows the last success and failure; never reads an entry | No |
| `read` | Prints `NAME="value"` lines, all or none. This is what the plugin runs | No, if access was remembered |
| `remove` | Deletes the local pairing file | No |

The helper uses fixed diagnostics rather than forwarding KeePassXC's own error text. Keep terminal
output private: status warnings and mapping commands can include names and UUIDs.

## The mapping file

`<profile home>/keepassxc/env.json`. The directory must be mode `0700` and the file `0600`, owned by
you, a regular file and not a symlink.

```json
{
  "enabled": true,
  "group": "Hermes",
  "group_uuid": "<32-hex group uuid>",
  "timeout_seconds": 3,
  "entries_have_urls": true,
  "map": {
    "OPENROUTER_API_KEY": {"uuid": "<32-hex entry uuid>", "field": "password"}
  }
}
```

| Key | Meaning |
|---|---|
| `enabled` | Must be `true` |
| `group`, `group_uuid` | Exact name and UUID of the one dedicated group. Exactly one group of that name may exist |
| `map` | 1 to 32 environment variable names, each with an entry UUID (32 lowercase hex) and `"field": "password"` |
| `timeout_seconds` | Deadline for one `read` or `status`, above 0 and at most 10. Default 3 |
| `entries_have_urls` | Your statement that every mapped entry has a URL. Needed on KeePassXC 2.8.0 only ([below](#keepassxc-280-mapped-entries-need-a-url)) |

Entries are selected by UUID, never by URL or title; see [UUID selection](UUID_SELECTION.md).

## Guided mapping

These examples call the helper directly. Pair the profile first.
You can then create the map without manually looking up the group UUID. Use the entry UUID from
KeePassXC's Properties, never its password. Use a private terminal: names, the group and UUIDs
can appear in arguments, shell history and `map-list` output.

**KeePassXC 2.8.0:** give every mapped entry a URL first, then include `--entries-have-urls`
on **each** `map-add`. The previous declaration cannot cover a new entry. The helper does not
check the URL by reading the entry: that lookup itself could crash this version.

```sh
kpxc map-add --home ~/.hermes --group Dedicated --name EXAMPLE_API_KEY \
  --uuid '<entry UUID>' --entries-have-urls
kpxc map-list --home ~/.hermes
```

- The first add resolves exactly one group by name. Later additions reuse it. Entry UUIDs may
  be 32 hex digits or in standard dashed form. Names and UUIDs must each be unique.
- By default the helper verifies all proposed entries together, using the same rules as `read`.
  Select **Remember** and **Allow** when asked. Denial, timeout or failed validation leaves the
  local map and approvals unchanged. A choice already made inside KeePassXC is not undone.
- `--no-consent` saves a pending mapping instead. It skips entry lookups, but a first add still
  needs the unlocked GUI for group lookup. **No automatic reads for this profile will succeed**
  until you run `consent` or remove the pending mapping from an otherwise approved map. If you
  omitted the URL flag on 2.8.0, verify all URLs and set `"entries_have_urls": true` in `env.json`
  before running `consent`, even if you have since removed the pending name.
- `kpxc map-remove --home ~/.hermes --name EXAMPLE_API_KEY` removes one name, not the pairing
  or the KeePassXC entry. The last name cannot be removed; disable the source instead. Removing
  an entry does not revoke a remembered GUI decision or erase values already in running processes.

The helper takes a nonblocking writer lock and checks for external edits after the dialog.
It writes the marker and approvals first, then replaces `env.json` last. Each file replacement is
atomic, not the whole operation. On a write error before the switch it attempts to restore the
prior approval state if the map and pairing are unchanged. After an interruption or sync error,
check `map-list` before retrying. An interrupted addition may leave extra approvals that `read`
prunes against the old map. An interrupted removal may block reads; retry the removal or verify
the remaining map before running `consent`. Do not edit the files concurrently.

## Entry approvals

New pairings require approval before the first automatic read. A normal `map-add` includes that
approval. For a pre-existing, manually edited or deferred map, review `map-list`, then run
`kpxc consent --home ~/.hermes` or `hermes kpxc consent`. Run the helper's `status` action
to see which mapped names still need consent. It checks the pairing and group, not entry values.
`read` checks the local approval record before opening the socket. An unapproved UUID or an unsafe
record blocks **all** entries. An explicit `consent` replaces the record only after every mapped
entry passes the same checks as a read. Selecting **Remember** is still up to you.

The helper stores `approved.json` (version, sorted entry UUIDs and UTC time) and an empty
`approval-required` marker in the profile's private `keepassxc/` directory, both mode `0600`.
The marker grants nothing. It prevents a missing record from being treated as an older installation.
If an update to the record is interrupted, check the map and rerun `consent`.

- **Upgrade:** an existing 0.3.x home with neither file keeps the old first-read behavior, which
  can include an Allow dialog. Its first successful delivery establishes the baseline. Do not edit
  the map before that first read unless you run `consent` yourself. Deleting both files makes the
  home indistinguishable from an old installation. This is a prompt guard, not a vault ACL.
- **Changes:** the record tracks entry UUIDs, not variable names. When `read` sees a strict subset,
  it drops the removed UUIDs before fetching, even if the GUI is locked. Edits undone between reads
  cannot be detected. Rotating the pairing key for the same database retains the set; a new pairing
  after `remove` does not. Local approval cannot guarantee KeePassXC still remembers a decision.
- **Concurrent use:** helper changes take an exclusive, nonblocking directory lock. Ordinary reads
  can run together. On `busy`, wait and retry. A text editor does not participate in this lock;
  avoid editing the map during a helper operation.

## Rotate the pairing key

Keep the same database active and unlocked in KeePassXC and run:

```sh
kpxc associate --replace --home ~/.hermes
```

- The current pairing is checked first. If another database is active, the command stops before
  KeePassXC shows a dialog.
- Approve the new request and give it a **new name** to preserve the old key until you verify the
  replacement. The helper replaces its local file atomically only after verifying the new pairing
  against the same database. A local failure cannot undo changes already made in KeePassXC.
- With a **new name**, the old key still works in KeePassXC until you remove it under Database
  Settings > Browser Integration. With the **same name**, KeePassXC overwrote the old key and there
  is nothing to remove.
- If the database changes while the dialog is open, the command refuses locally. The new key then
  sits in that other database; remove it there.
- A crash between KeePassXC saving the key and the local file swap leaves the old file. With a new
  name it still works; with the same name KeePassXC already overwrote it and you must pair again.
- KeePassXC stores remembered access separately from the pairing key. If prompted again, verify
  the entries before granting access.

## Behaviour and limits

- **When reads happen.** Hermes can run the helper at plugin discovery and again when it refreshes
  a profile's secret sources, for example on a cron job or a multiplexed desktop `/reload`. Locking
  KeePassXC blocks fresh reads, not values already loaded into a running process.
- **All or nothing at the helper.** If any mapped entry fails a check, the helper delivers no
  values. Hermes can continue running. Previously loaded values and other sources are separate.
  A successful delivery does not mean Hermes applied every name; check that process's load report.
- **Receipts.** A failed `read` writes `<profile home>/keepassxc/read-failure.json` (mode `0600`) with
  only a category, an exit code and a time. The next successful `read` removes it before printing
  any value, then attempts to write `read-success.json` with a count and a time. The receipts are
  best effort. A successful `status` shows available records; unsafe contents are never echoed.
  [Local approvals](#entry-approvals) are separate: `approved.json` and `approval-required` control
  whether a new UUID blocks the automatic read. Success receipts grant no permissions.
- **Python 3.14 only.** On any other minor version the helper exits before a read, so a venv pointed
  at a newer interpreter fails with a clear message instead of doing something untested. A venv whose
  interpreter was **removed** cannot start at all, for example after your distribution moves past
  3.14. The plugin then reports that the helper interpreter is not configured, and Hermes loads no
  keys. After a system upgrade run
  `<venv>/bin/python --version`; if it fails, create the venv again from any Python 3.14 and
  `requirements.txt`. `env.json`, the pairing and the remembered entry access are kept.
- **Printable ASCII values only.** The line format cannot carry CR, LF or NUL, and Hermes strips
  non-ASCII characters from `*_API_KEY`, `*_TOKEN`, `*_SECRET` and `*_KEY` variables. The helper
  refuses such values instead of letting them be silently changed.
- **Time.** A warm read takes about 50 ms; allow up to about a second for a cold start.
- **Existing values win.** A name that is already set in the profile's `.env` or in the environment
  normally keeps that value. `override_existing: true` does not bypass Hermes' protected-name rules.
  `status` checks the profile's `.env` and the helper's own environment, which is restricted when
  launched by Hermes. It cannot detect every conflict in the parent or a different process.
- **Not a vault ACL.** The group and UUID checks narrow what the helper accepts. They do not bind
  anyone else who holds this profile's pairing key. KeePassXC remembers entry access per entry and
  website host, not per pairing, so a process with the key can ask KeePassXC for any host and receive
  entries already allowed for that host, in every group that is not restricted, including entries
  you allowed for your browser. KeePassXC's own limit is the per-group setting that restricts a group
  to one browser key: set on your personal groups, it keeps them out of reach of a copied Hermes
  key. This was read from the KeePassXC source and has not been checked in the GUI.
- **The pairing file is readable by Hermes' own tools.** Hermes' read-deny list does not cover
  `<profile home>/keepassxc/association.json`, and a plugin cannot add paths to it. The terminal
  tool can read any of these files anyway. Keep approvals on and treat the file as a credential.
- **One KeePassXC plugin per home.** Every action refuses before any socket I/O if `config.yaml`
  enables `secrets.keepassxc` or `vault.keepassxc` (sections of a different KeePassXC plugin that
  would use the same pairing), or if `config.yaml` is a symlink or too ambiguous to check.

### KeePassXC 2.8.0: mapped entries need a URL

KeePassXC 2.8.0 crashes when a lookup by UUID matches an entry that has no URL and no additional
URLs ([KeePassXC issue 13865](https://github.com/keepassxreboot/keepassxc/issues/13865)). Every
lookup of such an entry can close the unlocked window. This can happen during discovery, before
a management command runs. Disable the source before investigating; save your database changes.

The helper reads the KeePassXC version from the authenticated reply. On 2.8.0, `read`, `consent`
and `status` refuse with the category `keepassxc_bug` before any entry lookup, until you state
that the entries are safe:

1. In KeePassXC, give every mapped entry a URL. Any value works; `https://kpxc-courier.invalid/`
   can never match a real page.
2. On each guided add, pass `--entries-have-urls`. For an existing manual or deferred map without
   the declaration, set `"entries_have_urls": true` in `env.json` only after verifying all URLs.
   Preserve the file's ownership and mode `0600`.

The key is your statement, not a check: the protocol cannot tell the helper whether an entry has a
URL without the lookup that crashes. An entry mapped later without a URL brings the crash back.
`status` repeats that warning on 2.8.0. Other KeePassXC versions ignore the key.

### Hermes started before KeePassXC was unlocked

A Hermes process that starts at login can read before KeePassXC is running or unlocked. The read
fails with `unavailable` or `locked`, Hermes keeps running and that process has **no keys** until
it loads again. Nothing retries on its own.

1. Start and unlock KeePassXC.
2. Restart the Hermes process that started early, for example the gateway. A multiplexed desktop
   `/reload` also refreshes the profile's sources.
3. Check that process's log for `KeePassXC (kpxc-courier): applied N secrets`.

To see the failure when it happens, opt in with `hermes config set secrets.kpxc_courier.notify true`.
Delivery this early in a session is not verified; see [Notification limits](#notification-limits).

## Without the plugin: `secrets.command`

> **Prefer `secrets.kpxc_courier`.** Starting with Hermes 1.0.1, the built-in command source uses
> dotenv quoting. An embedded double quote can drop a line while other lines still load, and a
> literal backslash sequence such as `\t` can become a tab. The plugin uses its own parser and
> preserves both. Do not change your credentials to work around the command parser.

For older Hermes builds, first run the [drift check](#after-a-hermes-update) with `--command`.
Only if it passes, install the plugin for its files but leave `secrets.kpxc_courier` disabled,
and use absolute paths:

```yaml
secrets:
  command:
    enabled: true
    command: "/home/me/.local/share/kpxc-courier-venv/bin/python -I -B /home/me/.hermes/plugins/kpxc-courier/helper read --notify --home /home/me/.hermes"
    helper_timeout_seconds: 5
```

Hermes logs only an exit code in this mode. `--notify` requests the same desktop notices as the
0.4.0 plugin's `secrets.kpxc_courier.notify: true`. Use one mode per profile, not both.

### Notification limits

Only failed helper reads with `--notify` can send a notice. A profile refresh or plugin discovery
can trigger such a read. No notice is possible if the helper cannot start or is killed first.
The plugin passes no additional session variables to enable this feature. The helper requires a
private, canonical `XDG_RUNTIME_DIR` owned by the user. It passes only that variable and fixed
`PATH` and `LANG` settings to the notifier, not the helper's environment. The notifier has a 1 s
deadline; leave enough time for it when setting a separate command transport timeout.

The helper records the attempt **before** calling `notify-send`, independently of the read receipts.
An unsuccessful notification still counts toward the 15-minute quiet period. Repeated reads do not
extend it; another category or a successful read does not reset it. The private file
`<profile home>/keepassxc/notice-times.json` contains only category names and UTC timestamps.
If the helper cannot safely update it or acquire the lock immediately, it skips the notice. This
is best-effort feedback, not a delivery guarantee or a retry service.

## After a Hermes update

Run the static drift check from a checkout of this repository:

```sh
python3 -I scripts/hermes_drift_check.py --hermes-source ~/.hermes/hermes-agent
```

It reads the Hermes source tree without importing Hermes and prints one `PASS` or `FAIL` line per
check. Exit 0 means no drift, 1 means drift, 2 means the path is not a Hermes source tree.

| Check | Fails when |
|---|---|
| `api_version` | Hermes' secret-source API version is no longer 1 |
| `error_kinds` | An error kind the plugin maps to is gone |
| `helper_cli` | `run_secret_cli` no longer has the expected argument list for the plugin's helper call |
| `exact_redaction` | The wiring for exact redaction of applied secret-source values is missing |

The default checks the plugin only. **If using `secrets.command`, add `--command`** to the command
above. This adds `command_parser`: it checks `helper_timeout_seconds` and rejects incompatible
or unknown parsers. For the legacy parser it runs two extracted functions on synthetic values.
This is a shape guard for your own installed tree, not a sandbox. A failure of `command_parser`
does not mean a failure of the plugin.

## Pause or remove

**To pause**, run `hermes config set secrets.kpxc_courier.enabled false` for the intended profile.
If you use the separate command transport instead, disable only that KeePassXC command source.
Restart the affected processes when safe. Pausing preserves the map and pairing; it does not
erase values already delivered. To resume, check the map, approvals and database first.

**To remove permanently**, pause first. Verify the profile and pairing name before each step:

1. While the plugin and venv are available, run `hermes kpxc unpair` (direct helper:
   `kpxc remove --home ~/.hermes` for the default home). This deletes the local pairing only.
2. In KeePassXC, revoke the corresponding key under **Database Settings → Browser Integration**.
   Leave unrelated browser keys alone. Removing a pairing does not rotate the API keys themselves.
3. Use `hermes plugins remove kpxc-courier`. On Hermes versions that support `config unset`,
   `hermes config unset secrets.kpxc_courier` removes the disabled source's configuration.
4. Review the remaining private mapping and receipt files. Retire the helper venv only if no
   other profile depends on it. Do not copy a pairing file to another home.
