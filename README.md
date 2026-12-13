# kpxc-courier

**Unofficial** KeePassXC secret source for [Hermes Agent](https://github.com/NousResearch/hermes-agent):
it loads the API keys you approved from your unlocked KeePassXC when Hermes starts, so they don't sit
in plaintext in `~/.hermes/.env`. Not affiliated with or endorsed by the KeePassXC project.

It never asks for your master password, never unlocks or exports the database, and has no plaintext
fallback. Your desktop keyring stays as it is.

**Start with the [plugin README](kpxc-courier/README.md)**: setup, security and disclosure, troubleshooting.

> **Preview.** Linux only. The helper needs Python 3.14. Tested with KeePassXC 2.7.12 and 2.8.0
> and with Hermes 0.23.2, 0.23.6 and a December 2026 `main`. See [what was tested](docs/VERIFICATION.md).

## What is in this repository

| Path | What it is |
|---|---|
| `kpxc-courier/` | The standard-library plugin: one secret source, plus `hermes kpxc` and local `/kpxc` in development |
| `kpxc-courier/helper/` | The helper that talks to KeePassXC. It runs in its own Python, never inside Hermes |
| `kpxc-courier/helper/requirements.txt` | Hash-locked PyNaCl, cffi and pycparser for the helper's venv |
| `docs/` | [Helper guide](docs/HELPER.md), [UUID selection](docs/UUID_SELECTION.md), [what was tested](docs/VERIFICATION.md) |
| `scripts/hermes_drift_check.py` | Static check of a Hermes source tree after an update |
| `tests/` | Tests against a synthetic KeePassXC socket server; no real vault is involved |

Install only the `kpxc-courier/` directory:

```sh
hermes plugins install spaghetticodez/kpxc-courier#kpxc-courier --enable
```

## Running the tests

The helper tests need Python 3.14 with `pytest` and the packages in `kpxc-courier/helper/requirements.txt`.
The plugin tests also need a Hermes source checkout on `PYTHONPATH`.

```sh
python -m pytest tests                                  # helper tests; plugin tests need Hermes
PYTHONPATH=/path/to/hermes-agent python -m pytest tests # everything
```

Some tests bind a socket in `XDG_RUNTIME_DIR` or `/run/user/<uid>`; run them in a sandbox or a
disposable session, never against a running KeePassXC.

## Reporting a security problem

Open a GitHub security advisory on this repository (Security → Report a vulnerability). Please do not
put vault contents, pairing keys or API keys in an issue.

## License

[MIT](LICENSE)
