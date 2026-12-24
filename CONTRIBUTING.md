# Contributing

This is an unofficial project maintained by one person, on a best-effort basis. Bug reports and
small fixes are welcome. Please open an issue before writing a larger change, so nobody spends time
on work that cannot be merged.

Report security problems privately; see [SECURITY.md](SECURITY.md).

## Scope

The plugin does one thing: it loads the KeePassXC entries you map into environment variables when
Hermes loads a profile's secret sources. These are out of scope and will be closed:

- Browser login or form filling. Hermes accepts login backends only from `verified` or `official`
  catalog plugins, so a community plugin cannot register one.
- Reading entries that are not in the profile's approved map, or whole groups.
- Unlocking, exporting or writing to a database, or asking for its master password.
- A plaintext fallback, a value cache on disk, or a background process.
- Platforms other than Linux, until someone can test them on real hardware.

## Rules a change must keep

- **The helper stays a separate process.** Hermes never imports `kpxc-courier/helper/`; it runs it on
  the user's own interpreter. The helper never imports Hermes.
- **Every entry is approved by UUID.** No code path may look up an entry that is absent from the
  approved map, and one unapproved entry blocks the whole automatic read.
- **Values never appear** in logs, errors, receipts, notices, test output or command arguments.
  Failures use the fixed categories in the helper's `errors.py`.
- **Dependencies stay hash-locked** in `kpxc-courier/helper/requirements.txt`. No new runtime
  dependency without discussion.
- **`kpxc-courier/` is what the Hermes catalog installs** at a pinned commit. Changes there reach
  users only after a catalog update, so keep them deliberate and batched.

## Running the checks

Python 3.14 on Linux. **Run the tests in a sandbox or a disposable session, never next to a running
personal KeePassXC:** some tests bind sockets in `XDG_RUNTIME_DIR` or `/run/user/<uid>`. Point `HOME`,
`HERMES_HOME`, the XDG directories and `TMPDIR` at empty temporary directories first, as the
[README](README.md#running-the-tests) and `.github/workflows/test.yml` do.

```bash
python3.14 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r kpxc-courier/helper/requirements.txt
.venv/bin/python -m pip install pytest ruff
.venv/bin/ruff check .
.venv/bin/python -m pytest -q tests
```

The tests use a synthetic encrypted socket. They need no KeePassXC and must never be pointed at a
real database. Tests that need Hermes skip unless a Hermes source checkout is on `PYTHONPATH`.
Pull requests run the lint and the helper tests automatically, without Hermes and without secrets.

Write a failing test first for any behaviour change, and say in the pull request which commands you
ran and what they printed. "Not run" is an acceptable answer; an invented result is not.

## Pull requests written by AI tools

Using an AI assistant is fine. A person must have read the change, run the tests and be available to
answer review questions. Pull requests opened by unattended agents, or left without a reply to review
questions for a week, are closed without further review.
