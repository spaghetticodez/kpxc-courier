# kpxc-courier

**Unofficial** KeePassXC secret source for [Hermes Agent](https://github.com/NousResearch/hermes-agent).
It is not affiliated with or endorsed by the KeePassXC project.

It loads the API keys you approved from your unlocked KeePassXC when Hermes starts, so they don't sit in
plaintext in `~/.hermes/.env`. A separate helper process talks to KeePassXC; Hermes receives only the values.

It never asks for your master password, never unlocks or exports the database, and has no plaintext
fallback.

## How it works

1. Hermes discovers plugins or refreshes a profile's secret sources and runs the enabled helper for that home.
2. The helper talks to KeePassXC over its encrypted local Browser Integration socket.
3. It reads only the entries you mapped by UUID, and only from one dedicated group.
4. If every check passes, Hermes gets all values, labelled `(from KeePassXC (kpxc-courier))`. Otherwise
   it gets none, logs the failure category with a fix hint, and starts without them.

The helper's source is in this plugin's `helper/` directory, so it arrives at the same reviewed commit
as the plugin. It runs on a Python environment of your own that holds one library, PyNaCl.

## Requirements

- Linux
- KeePassXC with Browser Integration enabled. Tested with 2.7.12 and 2.8.0; on 2.8.0 every mapped
  entry needs a URL (see [Troubleshooting](#troubleshooting))
- Hermes `>=0.23.2`
- Python 3.14 for the helper's venv

## Setup

In the commands below, `~/.hermes` is the profile home. Another profile has its own home, its own
copy of the plugin and its own pairing.

1. **Install the plugin.**

   ```sh
   hermes plugins install spaghetticodez/kpxc-courier#kpxc-courier --enable
   ```

2. **Create the helper's venv** and install the hash-locked requirements that ship with the plugin.
   pip downloads three wheels from PyPI (PyNaCl, cffi, pycparser) and refuses any file whose
   checksum is not in the list.

   ```sh
   python3.14 -m venv ~/.local/share/kpxc-courier-venv
   ~/.local/share/kpxc-courier-venv/bin/python -m pip install --require-hashes \
       -r ~/.hermes/plugins/kpxc-courier/helper/requirements.txt
   ```

   The helper is started as `<venv>/bin/python -I -B <plugin dir>/helper <action> --home <profile home>`.
   A shell function keeps the next steps short:

   ```sh
   kpxc() { ~/.local/share/kpxc-courier-venv/bin/python -I -B ~/.hermes/plugins/kpxc-courier/helper "$@"; }
   ```

3. **Prepare KeePassXC.** Enable Browser Integration. Create a dedicated group (for example `Hermes`)
   and put each API key in the **password** field of its own entry. Note the group's UUID and each
   entry's UUID (32 hex characters, shown in the entry's and group's properties). On KeePassXC 2.8.0,
   give every entry a URL; `https://kpxc-courier.invalid/` works.

4. **Write the mapping** to `~/.hermes/keepassxc/env.json`. The directory must be mode `0700` and the
   file `0600`.

   ```json
   {
     "enabled": true,
     "group": "Hermes",
     "group_uuid": "<32-hex group uuid>",
     "map": {
       "OPENROUTER_API_KEY": {"uuid": "<32-hex entry uuid>", "field": "password"}
     }
   }
   ```

   On KeePassXC 2.8.0 also add `"entries_have_urls": true`.

5. **Pair and grant access**, once, with KeePassXC unlocked. Each command opens a KeePassXC dialog:
   approve the pairing, then tick **Remember** and click **Allow** for each entry.

   ```sh
   kpxc associate --home ~/.hermes
   kpxc consent   --home ~/.hermes
   ```

6. **Enable the source** in that profile's `config.yaml`, then check and restart Hermes.

   ```yaml
   secrets:
     kpxc_courier:
       enabled: true
       python: /home/me/.local/share/kpxc-courier-venv/bin/python
       timeout_seconds: 5   # optional; above 0, at most 30
   ```

   ```sh
   kpxc status --home ~/.hermes
   ```

   `python` must be an absolute path. `status` verifies the pairing and the group without reading
   any entry.

After manually adding an entry to `map`, run `kpxc consent --home ~/.hermes` again. Once the profile has
an approval record, a new UUID blocks the whole read **before** the helper contacts KeePassXC.
For an existing 0.3.x pairing, the first successful read records the current mapping; run consent
before changing it. The helper cannot tell whether you clicked **Remember**.

## Native commands (development build only)

These commands aren't in the 0.3.0 catalog release. With the development plugin enabled and
`secrets.kpxc_courier.python` configured, you can leave the **source** disabled during setup.
Use the active profile or specify `hermes -p <profile> kpxc …`. For a new pairing and map:

```sh
hermes kpxc associate
hermes kpxc map add EXAMPLE_API_KEY '<entry-uuid>' --group Hermes --entries-have-urls
hermes kpxc map list
hermes kpxc status
```

Supply the entry UUID, **never the key**. Confirm `--entries-have-urls` only after checking every
mapped entry, including the new one. KeePassXC 2.8.0 needs this on each add. The first add resolves
the group and every normal add asks for access before saving. Enable the source after setup.
`map add … --no-consent` leaves the map pending and blocks all automatic reads until approved.
Use `hermes kpxc consent` after reviewing the map. `hermes kpxc map remove NAME` removes a mapping,
not the entry. `hermes kpxc associate --replace` rotates a pairing; `hermes kpxc unpair` removes it
locally, not from KeePassXC. Changes require interactive terminal input. Keep terminal history private.

**Discovery can read entries before any `hermes kpxc` command**, even help, if the source is enabled.
For inspection without a new lookup use `/kpxc` in a local session. It reads only the profile's
last helper receipts, not live vault state. It reports no names, UUIDs or paths and returns no status
on messaging platforms. A delivery receipt does not prove Hermes applied the values.

## Desktop failure notices (development build only)

Notices are **off by default**. To opt in for a profile, set `notify: true` inside its existing
`secrets.kpxc_courier` section in `config.yaml`. Use a YAML boolean, not a quoted string. Set it
to `false` or remove the setting to turn notices off. This does not enable the source itself.

On a failed automatic read, the helper can show a short, fixed message on the local desktop.
It attempts at most one notice per failure category per profile in 15 minutes. A different failure
can appear sooner. Consider who can see your screen: the notice can reveal that you use KeePassXC
and why a load failed, but not names, paths, UUIDs or values. It cannot unlock the database or
restart Hermes. Delivery needs a running desktop session and may not work during early startup.
Use `/kpxc` for the last recorded result; silence does not mean success.

## Security and disclosure

- **Network:** none at run time. The helper uses only the local KeePassXC socket. No telemetry.
  Setup downloads three hash-pinned wheels from PyPI into your venv.
- **In Hermes:** standard library and Hermes' public plugin APIs only. PyNaCl and the pairing
  key never enter the Hermes process. `python_runtime: external`: Hermes installs no packages.
- **Child process:** one helper run per load: the interpreter you configured, `-I -B`, the plugin's
  own `helper/` directory, argv only (no shell), stdin closed, an allowlisted environment plus
  `XDG_RUNTIME_DIR` to find the socket. The plugin allows `timeout_seconds` plus 1.25 s only when
  notices are enabled, to cover the notifier's 1 s deadline. Its output is parsed strictly;
  its stderr is never printed. A native CLI action launches a separate manual helper with the same
  environment restrictions. The CLI checks its output format and uses fixed failure messages.
- **Stored credential:** the helper, not the plugin, keeps the pairing key in
  `<profile home>/keepassxc/association.json` (mode `0600`). Treat it as a credential. It also writes
  two small receipts there (a failure category or a count, and a time), `approved.json` (format
  version, entry UUIDs and timestamp), and an empty `approval-required` marker. These files are
  private (`0600`) and contain no entry values. Do not delete the marker or copy it between homes.
  Mapping edits also write `env.json` (`0600`), with mapping metadata, not passwords.
  Optional notices store only failure categories and attempt times in `notice-times.json` (`0600`).
  The plugin itself writes no state. Failed fetches check for a fresh failure receipt. Local `/kpxc`
  reads both receipt types. Helper `status` also checks names in the profile's `.env` for conflicts.
- **Redaction:** Hermes exact-redacts applied secret-source values that are secret-named or
  credential-shaped and at least 8 characters long.
- **No self-update, no downloaded binaries, no background process.** The only other program the
  helper can start is `/usr/bin/notify-send` with fixed text, and only with `read --notify`.
- **Limits:**
  - Locking KeePassXC blocks the next load, not keys already in a running Hermes.
  - Hermes loads a plugin's keys when it loads plugins. The gateway and agent sessions do that at
    startup. Built-in commands that skip plugin loading, such as `hermes config set`, run without
    these keys and print no line for this source.
  - The group and UUID checks are not a vault ACL: any process that holds the pairing key can ask
    KeePassXC directly. See
    [behaviour and limits](https://github.com/spaghetticodez/kpxc-courier/blob/main/docs/HELPER.md#behaviour-and-limits).

## Troubleshooting

Hermes logs `KeePassXC read failed: <category>` with a recovery hint.
`kpxc status --home <profile home>` shows the last failure.

| Category or symptom | Fix |
|---|---|
| `locked` | Unlock KeePassXC, then restart Hermes |
| `unavailable` | Start KeePassXC with Browser Integration enabled |
| `unapproved` | Check the mapping with `kpxc status --home ~/.hermes`, then run `kpxc consent --home ~/.hermes` |
| `busy` | Wait for the other helper operation to finish and retry; no need to pair again |
| `association`, `state` | Pair again: `kpxc associate`, then `kpxc consent` |
| `timeout` | Raise `timeout_seconds` in `env.json` (at most 10) and in `secrets.kpxc_courier` |
| `config`, `scope` | Check `env.json`: `group`, `group_uuid`, entry UUIDs, modes `0700`/`0600` |
| `keepassxc_bug`, or KeePassXC 2.8.0 closes when Hermes starts | KeePassXC 2.8.0 crashes on an entry without a URL. Give every mapped entry a URL, then add `"entries_have_urls": true` to `env.json` ([details](https://github.com/spaghetticodez/kpxc-courier/blob/main/docs/HELPER.md#keepassxc-280-mapped-entries-need-a-url)) |
| `dependency` | PyNaCl is missing from the venv: repeat setup step 2 |
| `platform` | The helper supports Linux only |
| helper interpreter is not configured | Set `secrets.kpxc_courier.python` to the venv's absolute `bin/python` |
| `conflict` | `config.yaml` also enables `secrets.keepassxc` or `vault.keepassxc`, which belong to a different KeePassXC plugin; disable it |
| `internal` | Run `kpxc status`. The helper ended without recording a category: it crashed, was killed, or the venv's Python is gone or is not 3.14 |
| All keys gone after adding an entry | Run `kpxc consent`, then restart Hermes |

## More

- [Helper guide](https://github.com/spaghetticodez/kpxc-courier/blob/main/docs/HELPER.md): every
  action, key rotation, behaviour and limits, use without the plugin, removal
- [UUID selection](https://github.com/spaghetticodez/kpxc-courier/blob/main/docs/UUID_SELECTION.md)
- [What was tested](https://github.com/spaghetticodez/kpxc-courier/blob/main/docs/VERIFICATION.md)

## License

[MIT](LICENSE)
