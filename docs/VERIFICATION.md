# What was tested

This page says what was run, on which versions, and what was not. A passing test against a synthetic
socket is not the same thing as a run against a real KeePassXC window, so the two are listed separately.

## 0.4.2: what changed and what was rerun

0.4.2 changes plugin and helper code: six fixes from a review of this repository (issues 2 to 7).
`helper/requirements.txt` is unchanged. The plugin README lists the four behaviour changes under
"From 0.4.1 to 0.4.2". All runs below were made on 2026-12-31 on Linux x86_64 at `21ac38c`, the
release commit, without networking and with disposable homes.

| Run | Result | Receipt |
|---|---|---|
| Helper tests with no Hermes, on a venv built only from the two hash-locked requirements files | 350 passed, 15 Hermes-dependent skips; `ruff` clean | none (console) |
| Full suite on Hermes 0.23.2 (`ae2a81ccc00e`), `scripts/ci-hermes.sh` in the pinned container | 602 passed, no skips; drift check 4 of 4 | none (console) |
| Full suite on Hermes 1.1.2 (`d8778557d325`), same script | 599 passed, 3 expected failures, no skips; drift check 4 of 4 | none (console) |
| Helper venv built offline from the committed requirements (Python 3.14.10) | PyNaCl 1.6.2, cffi 2.1.1, pycparser 3.12 | `BUILD-HELPER-VENV-KPXC-COURIER-VENV-21AC38C-21ac38c.json` |
| Harness smoke and pretest (synthetic socket, no window) | passed | `GUI-042-smoke-h8dxn7lw.json`, `GUI-042-pretest-qdtaegir.json` |

The expected failures are the same `secrets.command` parser cases as before. Upstream Hermes
`main` moved during the day; the newest revision tested was `355036fdea3`, in the harness runs.

### Real KeePassXC window

An operator tested `21ac38c` in an isolated KeePassXC 2.8.0 session on Wayland
(`GUI-042-gui-jesz61_n.json`). It used a fresh disposable database with two synthetic entries,
both with URLs. The operator unlocked the database manually and approved the pairing and both
entry requests in KeePassXC.

- Pairing, the 2.8.0 URL guard and the first mapping passed. One value was delivered.
- Adding the second entry with deferred consent blocked both values with `unapproved`. The
  operator confirmed that no access dialog appeared. After approval, both values were delivered.
- On Hermes 0.23.2, 1.1.2 and `355036fdea3`, fresh processes applied and redacted both values
  while unlocked and applied neither while locked. `hermes kpxc status` returned 0 and 2
  respectively, with the expected lock diagnostic. Both values were delivered after manual unlock.
- The operator saved the database. After the harness restarted KeePassXC and the operator
  unlocked it again, both values were delivered and the operator confirmed no new dialog.

The run exited successfully and removed its temporary files. An earlier attempt the same evening
ended before the first check because the window was closed by hand (`GUI-042-gui-vt59ybru.json`).

**Not repeated for 0.4.2:** the desktop notification checks, the upgrade and rollback rehearsal and
a fresh catalog installation. Early-boot notifications remain unverified. A reply without a version
string (issue 5) and the other five fixes are covered by tests against the synthetic socket only;
a real KeePassXC always sent its version in these runs.

## 0.4.1: what changed and what was rerun

0.4.1 has the same plugin and helper code as 0.4.0. It changes the version in `plugin.yaml`, the
pycparser pin in `helper/requirements.txt` (3.0 to 3.12, one pure-Python wheel) and the plugin README.
The sections below still describe runs made on 0.4.0; they were not repeated unless listed here.

On 2026-12-24, on Linux x86_64 with Python 3.14.10, in the same isolated sandboxes without networking:

| Run | Result | Receipt |
|---|---|---|
| Helper tests with no Hermes, on a venv built from the new requirements file | 340 passed, 15 Hermes-dependent skips | `CORE-V041-NONE-PYCPARSER312.json` |
| Full suite on Hermes 0.23.2 (`ae2a81ccc00e`) | 578 passed, 10 warnings | `CORE-V041-STOCK-CORE-0232.json` |
| Full suite on Hermes `main` at `4f19896848c` | 575 passed, 3 expected failures | `CORE-V041-STOCK-CORE-MAIN-4F19896.json` |
| Offline `hermes plugins validate` on both | 15 of 15 checks, no warnings, scan `safe` | `VALIDATE-V041-VAL-*.json` |

The two full-suite runs used the earlier test environment, which holds pycparser 3.0; they cover
the version change, not the new pin. With network, `pip install --require-hashes` installed PyNaCl
1.6.2, cffi 2.1.1 and pycparser 3.12 from PyPI into a fresh venv, and refused the same file with one
altered hash digit. The repository's CI repeats the install and the helper tests on each push.

The expected failures are the same `secrets.command` parser cases as in 0.4.0. The real KeePassXC
window tests and notification checks were not repeated for 0.4.1. The catalog install and upgrade
checks below are separate from those tests.

### 2026-12-28: full suite with pycparser 3.12

The full suite ran offline against Hermes `6f45ed3342d` with Python 3.14.10 and all three
hash-locked helper dependencies (PyNaCl 1.6.2, cffi 2.1.1 and pycparser 3.12). The shipped
`kpxc-courier/` directory was unchanged from `v0.4.1` (`cad2823`). With 12 new drift-check
cases, **587 tests passed**. The only other results were the same three expected failures in
the legacy `secrets.command` parser.

Hermes moved exact redaction into `_redact_exact_values`. The old drift checker missed that
call and reported a failure. The updated checker recognizes both the direct and delegated
forms. All 34 drift-check tests passed on each of Hermes 0.23.2 and `6f45ed3342d`.

To check behaviour separately from source structure, we ran Hermes' secret-source redaction
and lifecycle tests on `6f45ed3342d` (19 passed). In a separate control, the same synthetic
value was visible before registration and masked afterwards, with the surrounding text intact.
These checks used disposable homes, not a personal vault or a live installation.

### 2026-12-28: fresh catalog installation and one live upgrade

On Linux x86_64, `hermes plugins install kpxc-courier --enable` installed the community catalog
entry in an empty profile on Hermes `6f45ed3342d`. Both install records pinned `cad2823`. All 14
files matched the release byte for byte; the only additional file was Hermes' catalog marker.
The CLI listed the enabled plugin as 0.4.1. A separate Python 3.14 venv installed the three
hash-locked wheels from the installed requirements file. Before pairing, both the helper and
`hermes kpxc status` returned exit 2 with a pairing diagnostic.

Only acquisition had network access. With a synthetic socket and fresh Hermes processes, the
installed source delivered the exact mapped value and Hermes masked it. With the fixture locked,
Hermes received nothing, the helper recorded `locked` and it never requested a login. This did
not exercise real GUI consent.

For the live upgrade, we rehearsed a 0.4.0 → 0.4.1 → 0.4.0 rollback on copies, then swapped in
that verified catalog directory and updated its install record under the update locks. This was
not a test of the in-place `hermes plugins update` command. The existing pairing, map, approvals
and helper environment (pycparser 3.0) stayed in place. After a restart on Hermes `2cb319ffe56`,
the gateway reported two secrets applied, matching the helper's success receipt. This was one
observed startup, not a test of how downstream services use the credentials.

We then rebuilt the helper dependencies offline with the 0.4.1 hashes and switched to pycparser
3.12. Before and after the switch, the replacement passed a read-only mapping and approval check
and the isolated delivery, masking and locked-socket tests. The startup observation above predates
this change; these tests did not request another read from the live database.

### 2026-12-28: local runs of the integration job

The same `scripts/ci-hermes.sh` runner used by the integration workflow ran locally on Linux
x86_64 with Python 3.14.10, the helper lock and `.github/hermes-test-requirements.txt`. Each
run used a separate offline, non-root Docker container and a stock source tree. These are local results,
not GitHub-hosted runner results or full installations of Hermes.

| Hermes | Revision | Result |
|---|---|---|
| Minimum 0.23.2 | `ae2a81ccc00e` | 590 passed, 10 upstream deprecation warnings |
| Stable 1.1.2 | `d8778557d325` | 587 passed, 3 expected failures |
| `main` snapshot | `f32e96a26d99` | 587 passed, 3 expected failures |

All four drift checks passed on each revision. No tests skipped. Both sets of expected failures
were the legacy command parser cases described above.

## 0.4.0 preview: automated qualification

On 2026-12-15, the candidate at `1bb8bd5` ran from a Git archive in isolated Linux sandboxes
on Python 3.14.10. Each row used a fresh home and a single pytest process, without networking,
the desktop bus or the user's KeePassXC socket. Receipt IDs identify local records, not downloads.

| Hermes | Core commit | Full suite | Receipt |
|---|---|---|---|
| 0.23.2 | `ae2a81ccc00e` | 578 passed, 10 warnings | `REL-040-0232-vxwfgo5s.json` |
| 0.23.6 | `a6d60eda2aa6` | 578 passed, 10 warnings | `REL-040-0236-0k6tkkzh.json` |
| 1.0.0 | `2e0157dd9307` | 578 passed | `REL-040-100-p6gzs6a0.json` |
| 1.0.4 | `3158e0779add` | 575 passed, 3 expected failures | `REL-040-104-96nkz3t3.json` |
| Local `main` snapshot | `a685d45d48bd` | 575 passed, 3 expected failures | `REL-040-main-2qmbwstb.json` |
| Helper without Hermes | — | 340 passed, 15 Hermes-dependent skips | `REL-040-none-r6tim0dv.json` |

Each of the five Hermes runs also passed all 15 offline plugin validation checks, with no validator
warnings and a `safe` scan. The expected failures are confined to the separate `secrets.command`
parser's handling of quotes and backslashes. The plugin's own exact-value tests passed.

The helper environment was built offline from the committed hashes (`BUILD-HELPER-VENV-KPXC-COURIER-VENV-1BB8BD5-1bb8bd5.json`).
The smoke check (`GUI-040-smoke-ffi2hv5a.json`) verified all 14 staged plugin files against Git
and created a disposable database with two URL-bearing entries using KeePassXC CLI 2.8.0.
It did not open a window. The separate pretest (`GUI-040-pretest-tqddmqzj.json`) used an encrypted
synthetic socket, not that database. It covered the URL guard, first mapping, deferred second
mapping, `unapproved` before any socket action, approval, two-value delivery and lock recovery.
On 0.23.2, 1.0.0, 1.0.4 and the `main` snapshot, `hermes kpxc status` returned 0 while unlocked
and 2 with the expected diagnostic while locked. Fresh-process probes checked application, exact
redaction and that no values were applied when locked.

## 0.4.0 preview: real KeePassXC window

On 2026-12-15 an operator tested `1bb8bd5` in two isolated KeePassXC 2.8.0 sessions on Wayland.
Each used a fresh disposable database with two synthetic entries, both with URLs. The operator
unlocked the database manually and approved the pairing and entry requests in KeePassXC.

**First run — incomplete at the restart step** (`GUI-040-gui-_coze9bm.json`). Group discovery,
the 2.8.0 URL guard and first mapping passed. The operator reported no second prompt on repeated
consent. Adding the second entry with deferred consent blocked both values with `unapproved`;
the operator confirmed no access dialog appeared. After approval, both values were delivered.

On Hermes 0.23.2, 1.0.0, 1.0.4 and `a685d45d48bd`, fresh processes applied and redacted both
values while unlocked and applied neither while locked. `hermes kpxc status` returned 0 and 2
respectively, with the expected lock diagnostic. Both values were delivered after manual unlock.
The harness then timed out waiting for the restart step and removed its temporary files.

**Focused restart run — passed** (`RESTART-040-gui-cgfs4_nb.json`). After a new pairing and
approval of both entries, the operator saved the database. The helper delivered both expected
values before restart and again after the operator unlocked the database in a new KeePassXC
process. The operator confirmed no new entry-access dialog appeared. This run tested the helper,
not the Hermes matrix again. It exited successfully and removed its temporary files. Its separate
preflight records are `RESTART-040-smoke-p8bq8fj7.json` and `RESTART-040-pretest-8xltyu_e.json`.

## 0.4.0 preview: desktop notification

On 2026-12-16 the operator confirmed seeing **Hermes: KeePassXC keys not loaded** on an active
Linux desktop. The staged `1bb8bd5` plugin ran in fresh Hermes `a685d45d48bd` processes with a
disposable profile and a synthetic locked KeePassXC socket. No personal database was involved.

The default setting was silent. After opt-in, the desktop service accepted one notification;
an immediate repeat produced no second request. The filtered D-Bus proxy also recorded one
unclassified error reply, separate from the successful `Notify` return. The operator's visual
confirmation followed the automated checks (`NOTICE040-smoke-lnp8q95o.json` and
`NOTICE040-desktop-oo04dtg9.json`).

## 0.4.0 preview: upgrade and rollback rehearsal

On 2026-12-15, fresh Hermes processes at `a685d45d48bd` loaded staged copies of 0.3.0 (`7665eff`),
then 0.4.0 (`1bb8bd5`), then the restored 0.3.0. The test used one disposable profile, two synthetic
mappings and an encrypted socket fixture. The source was paused before each switch. A locked read
created no approvals. After explicit consent against the fixture, the upgraded plugin passed native
status, delivery and redaction checks. Both values loaded and were redacted again after rollback,
without a new pairing (`DRILL-030-040-6lqx83v3.json`). The rehearsal checked for an unchanged map
before reverting; 0.3.0 itself does not enforce the approval gate.

**Still unverified for 0.4.0:** early-boot notifications. No deliberate GUI crash test was repeated.
The offline rehearsal above is not a live upgrade; one live upgrade was observed afterwards and is
described next, followed by a fresh installation from the catalog.

## 0.4.0 preview: one live upgrade (observed, not a controlled test)

One existing installation moved from the 0.3.0 catalog pin to the 0.4.0 pin `beca397` on 2026-12-23,
on Linux with KeePassXC 2.8.0 and Python 3.14.10. This is a record of what its files and logs showed
afterwards, with no harness and no receipt. The upgrade command and whether the source was paused
first were not recorded.

| Observation | Source |
|---|---|
| The catalog install record names `beca397`, tier `community`; all installed files match that commit | Install record and a file comparison with the Git tree |
| The approval files were created in the same minute as the install; the pairing and the map were not rewritten | File times in the profile's `keepassxc/` directory |
| The first Hermes start after the upgrade applied both mapped values without a new pairing | Hermes log line `applied 2 secrets` |
| Delivery continued after a later Hermes update, and the static drift check passed 4 of 4 on that source | Hermes log and `scripts/hermes_drift_check.py` |
| Starts that ran before KeePassXC was up failed with `unavailable` and applied nothing until Hermes started again | Hermes log; see [HELPER.md](HELPER.md#hermes-started-before-keepassxc-was-unlocked) |

It does not show a dialog, human consent, redaction or rollback on that installation.

## 0.4.0 preview: fresh installation from the catalog

On 2026-12-24, README setup steps 1 and 2 ran once in a fresh disposable Hermes home, on a Git
archive of Hermes `main` at `4f19896848c` whose catalog entry pins `beca397`. The sandbox shared the
host network, had no Git credentials or tokens, and could not reach the desktop bus or a KeePassXC
socket (`CATALOG-INSTALL-CATALOG-BECA397-4F19896.json`).

| Step | Result |
|---|---|
| `hermes plugins install kpxc-courier --enable` | Exit 0; listed as enabled, 0.4.0, `catalog:community`; the install record pins `beca397` |
| Installed files | All 14 files identical to the commit; the only extra file is Hermes' own catalog record |
| `hermes kpxc --help` | Exit 0, lists the actions |
| `python3.14 -m venv`, then `pip install --require-hashes` from PyPI | The three pinned wheels installed (PyNaCl 1.6.2, cffi 2.1.1, pycparser 3.0) |
| Helper `--help` and `status` from the installed directory | `status` exits 2 with the missing-pairing message, no traceback, no bytecode written |

This covers one Hermes commit on x86_64 Linux. It did not pair, map, read or enable the secret
source, and it does not cover the Hermes release floor or an installation by the desktop app.

## 0.4.0 setup walkthrough (earlier checkpoint)

On 2026-12-15 the runtime from `6faa603` was tested offline on Hermes 0.23.2, 1.0.4 and
`ecfc138218e`. The plugin was **already staged and selected** in each disposable profile. The
walkthrough built a fresh Python 3.14 helper venv from local hash-checked wheels, ran the stock
Hermes CLI and used a synthetic encrypted socket reporting KeePassXC 2.8.0.

| Operation | Observed on all three cores |
|---|---|
| Configure the interpreter, keep the source off, show help and pair | No entry lookups |
| Add the first entry with its group name, then add a second | One entry lookup, then two; both adds approved |
| List and check status with the source off | No entry lookups |
| Enable the source, then run `hermes kpxc status` | Two entry lookups during discovery; Hermes reported two secrets applied |
| Direct `map-list`, toggle notices on and off, pause and remove one mapping | No entry lookups |
| Run `consent` again, then check status while paused | One lookup for consent, none for status |

**Fresh installation was unverified at this checkpoint** (see
[the later catalog installation](#040-preview-fresh-installation-from-the-catalog)). On 0.23.2 and `ecfc138218e`, a separate installation from a
local Git repository stopped before plugin publication. Even with managed Python and `uv` supplied,
the Hermes package manager needed its own uncached dependencies and the sandbox had no network.
This is not a test of installation from the public repository or catalog. The walkthrough does not
verify a real KeePassXC dialog, remembered permissions, notification delivery or a live upgrade.
For separate real-window results, see [0.4.0](#040-preview-real-keepassxc-window) above.

## Optional desktop notices (earlier checkpoint)

On 2026-12-15 the full isolated Python 3.14 suite on Hermes `ecfc138218e` passed 575 tests, with
three known expected failures in the separate stock `secrets.command` parser. Offline validation
passed all 15 checks without warnings. The source, package and integration tests passed on Hermes
1.0.4 and 0.23.2 (91 each; 10 upstream deprecation warnings on 0.23.2). The standalone notification
selection passed 36 tests. Static plugin drift checks passed on `ecfc138218e` and 1.0.4.

Tests used fake notifiers and disposable profiles. They covered strict opt-in, the notifier's
restricted environment, repeated and alternating failures across helper processes, the 15-minute
boundary, private state, lock contention, unsafe runtime directories, and a missing, failing or
hung notifier. A separate minimal-environment `notify-send` probe was seen on an active desktop
on 2026-12-13. That probe did not exercise the plugin, real database access or early boot.

## Native commands (earlier checkpoint)

Isolated Python 3.14 runs on 2026-12-13, using disposable profiles and synthetic entries:

| Environment | Full suite |
|---|---|
| Hermes `05862f9e402` | 528 passed, 3 expected failures |
| Hermes 1.0.3 | 528 passed, 3 expected failures |
| Hermes 0.23.2 | 531 passed, 10 upstream deprecation warnings |
| Helper without Hermes | 311 passed, 15 Hermes-dependent skips |

The three expected failures remain specific to stock `secrets.command`. After the full runs,
the validator flagged a status-message regex as an environment dump. The regex now groups the
optional second location. Four new tests cover the accepted locations and rejection of others;
the package test now requires a `safe` scan. The final CLI, package and integration rerun passed
79 tests on each Hermes version. Offline validation on `05862f9e402` passed all 15 checks without
warnings and detected the secret source, CLI and slash command registrations.

Separate stock-core probes exercised 42 CLI starts across those versions with the packaged helper
and a synthetic socket. They checked enabled and disabled sources, inspection, help, rejected
commands and edits with and without a terminal. Discovery could read entries even when the command
was subsequently rejected. Threaded dispatch under multiplexed profile scopes used the candidate
plugin and a counting helper: 384 calls across both discovery orders, before and after rediscovery,
with the correct local receipt or no response for remote or missing platform context. There were
no additional helper calls during slash dispatch. This is not a real desktop, chat transport or
KeePassXC consent test.

## Guided mapping (earlier checkpoint)

Full offline runs on 2026-12-13 with Python 3.14 and disposable profiles:

| Environment | Result |
|---|---|
| Hermes `05862f9e402` | 411 passed, 3 expected failures |
| Hermes 1.0.3 | 411 passed, 3 expected failures |
| Hermes 0.23.2 | 414 passed, 10 upstream deprecation warnings |
| Helper without Hermes | 307 passed, 13 Hermes-dependent skips |

The expected failures are the stock `secrets.command` cases described below. Offline validation
on `05862f9e402` passed all 15 checks without warnings. The mapping tests cover the helper
launcher, consent failures, the 2.8.0 URL check, concurrent edits, nonblocking locks, failed
renames, interruption between writes and a directory sync failure after the map switch.
They use synthetic entries and injected failures, not a power-loss test or real-window approval.

## Local entry approvals (earlier checkpoint)

On 2026-12-13 the isolated suite on Hermes `05862f9e402` passed 347 tests with three expected
failures in **stock `secrets.command`**, not the plugin. That parser drops or changes some helper
output containing quotes or backslashes. The plugin's own exact-value tests passed. Offline plugin
validation passed all 15 checks without warnings. The focused approval, plugin and integration
tests passed on both 0.23.2 and 1.0.3 (107 each); the 40 approval tests also passed without Hermes.

These tests used disposable profiles and synthetic data. They check the pre-socket refusal,
legacy migration, pairing changes, interrupted writes and contention. They do **not** establish
human consent or remembered permissions. See the [0.4.0 GUI tests](#040-preview-real-keepassxc-window).

## Automated tests (version 0.3.0)

The tests talk to a synthetic KeePassXC Browser Integration server on a real encrypted AF_UNIX socket.
No real vault is involved. They ran offline, in a sandbox with disposable home directories.

| Run | Result |
|---|---|
| All tests on Hermes 0.23.2 (the declared floor) | 297 passed |
| All tests on Hermes 0.23.6 | 297 passed |
| All tests on Hermes `main` at `a58c96e` (2026-12-06) | 297 passed |
| Helper tests with no Hermes installed | 203 passed, 12 skipped (the skipped ones need Hermes) |
| `hermes plugins validate` on the plugin directory, same three Hermes versions, offline | 15 of 15 checks passed, no warnings, security scan "safe" |
| `hermes plugins validate --install-deps`, Hermes `main` at `a58c96e`, with network | 15 of 15 checks passed, no warnings |
| `hermes plugins install` from a local clone at the pinned commit into a fresh Hermes home, with network | installed and enabled; installed files identical to the commit |
| README setup steps 1 and 2 from the public repository into a fresh Hermes home: `hermes plugins install spaghetticodez/kpxc-courier#kpxc-courier --enable`, then the venv with `pip install --require-hashes` from PyPI | installed and enabled; installed files identical to the commit; pip installed the three pinned wheels; the helper started and reported the missing pairing |

What they cover:

- **Helper:** the encrypted protocol (key exchange, nonce and MAC checks, framing, size limits, one
  deadline), 21 kinds of malformed or hostile reply, pairing and key rotation, the private state files
  (modes, ownership, symlinks, FIFOs, concurrent replacement), UUID-only selection, all-or-nothing
  delivery, the receipts, the KeePassXC 2.8.0 guard, and that the helper starts from the plugin
  directory under `python -I -B` without importing Hermes or writing bytecode.
- **Plugin:** Hermes' own secret-source conformance kit, strict parsing of the helper's output, the
  child process's closed stdin and filtered environment, timeouts, the mapping of every failure
  category to a Hermes error kind and hint, and that a copy of the plugin directory alone is enough
  to read.
- **Setup file:** `helper/requirements.txt` resolves offline with `pip --require-hashes` against the
  three tested wheels (a dry run), and pip refuses it when one hash is altered.

## Real KeePassXC window (version 0.3.0)

Run on 2026-12-06 by a person clicking the real dialogs, in a disposable KeePassXC profile with a
synthetic database, on KeePassXC 2.8.0 (Arch package 2.8.0-4, Qt 6, Wayland). The plugin directory was
taken from the commit and placed at `<profile home>/plugins/kpxc-courier`; the helper ran from there on
a venv built from `helper/requirements.txt`:

- pairing through the real association dialog;
- refusal on 2.8.0 until `entries_have_urls` is set, with the window staying alive;
- entry access through `consent` (Remember + Allow), then a read in about 0.06 s;
- refusal while the database is locked, and a working read after unlocking;
- remembered access surviving a KeePassXC restart, with no new dialog;
- a control: with the statement set wrongly and an entry without a URL, KeePassXC 2.8.0 crashed as
  described in its issue 13865, and the helper reported a failure.

In the same session the plugin ran under an unmodified Hermes (`main` at `a58c96e`) in a disposable
profile home, with the helper talking to that real window:

- Hermes found the plugin, loaded the value at startup and printed
  `KeePassXC (kpxc-courier): applied 1 secret`;
- the value was redacted from text passed through Hermes' redaction, and appeared in no output;
- PyNaCl and the helper's code were not loaded into the Hermes process, and no bytecode was written
  into `helper/`;
- with the database locked, nothing was applied and Hermes printed the `locked` failure with the exact
  helper command as the hint.

The author's Hermes gateway also ran 0.3.0 against a real vault. The plugin was installed
there with `hermes plugins install` from a local clone at the pinned commit; the installed files matched
the commit byte for byte.

Earlier versions passed the same kind of window run on KeePassXC 2.7.12, including key rotation. Key
rotation was not repeated on 0.3.0.

## Not tested

- The aarch64 and musl wheels listed in `requirements.txt` (only the x86_64 glibc wheels were installed).
- Python versions other than 3.14. The helper refuses them.
- KeePassXC versions other than 2.7.12 and 2.8.0, and Flatpak or Snap builds, whose socket location
  may differ.
- macOS and Windows. The helper refuses them.
- Several Hermes profiles reading at once from one real KeePassXC window.

## Review

The code was reviewed by its author only. No independent security review has taken place.
