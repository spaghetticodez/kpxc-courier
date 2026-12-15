# kpxc-courier

**Unofficial** KeePassXC secret source for [Hermes Agent](https://github.com/NousResearch/hermes-agent):
it loads the API keys you map from an unlocked KeePassXC when Hermes loads a profile's secret sources.
You don't need a plaintext copy in `.env`. Not affiliated with or endorsed by the KeePassXC project.

It never asks for your master password, never unlocks or exports the database, and has no plaintext
fallback. Your desktop keyring stays as it is.

## Choose your version

| Version | Where to start |
|---|---|
| 0.3.0 — released preview | [Setup for the catalog pin](https://github.com/spaghetticodez/kpxc-courier/blob/7665eff992a18b38c21db8c59905bd9e9e1d532f/kpxc-courier/README.md#setup). Uses the direct helper and a manual mapping. |
| 0.4.0 — unreleased | [Development setup](kpxc-courier/README.md#setup) and [upgrade precautions](kpxc-courier/README.md#upgrading-from-03x). Adds guided mapping, local approvals, local `/kpxc` and optional desktop notices. |

Linux only. Requires Hermes 0.23.2 or newer and a Python 3.14 helper environment. **KeePassXC
2.8.0 needs a URL on every mapped entry** [to avoid a crash](docs/HELPER.md#keepassxc-280-mapped-entries-need-a-url).
The 0.4.0 candidate was tested with KeePassXC 2.8.0 in disposable databases. See
[the GUI results and remaining checks](docs/VERIFICATION.md#040-local-candidate-real-keepassxc-window).

## What is in this repository

| Path | What it is |
|---|---|
| `kpxc-courier/` | The standard-library plugin: one secret source, plus `hermes kpxc` and local `/kpxc` in development |
| `kpxc-courier/helper/` | The helper that talks to KeePassXC. It runs in its own Python, never inside Hermes |
| `kpxc-courier/helper/requirements.txt` | Hash-locked PyNaCl, cffi and pycparser for the helper's venv |
| `docs/` | [Helper guide](docs/HELPER.md), [UUID selection](docs/UUID_SELECTION.md), [what was tested](docs/VERIFICATION.md) |
| `scripts/hermes_drift_check.py` | Static check of a Hermes source tree after an update |
| `tests/` | Tests against a synthetic KeePassXC socket server; no real vault is involved |

## Running the tests

**Use a sandbox or disposable session, never a running personal KeePassXC session.** Some tests
bind sockets in `XDG_RUNTIME_DIR` or `/run/user/<uid>`. Isolate those paths, the home, Hermes home
and runtime, XDG directories and temporary directory before importing Hermes or running pytest.

The helper tests need Python 3.14 with `pytest` and the packages in `kpxc-courier/helper/requirements.txt`.
The plugin tests also need a Hermes source checkout on `PYTHONPATH`.

```sh
python -m pytest tests                                  # helper tests; plugin tests need Hermes
PYTHONPATH=/path/to/hermes-agent python -m pytest tests # everything
```

## Reporting a security problem

Follow the [security policy](SECURITY.md). Never post credentials or raw helper output in an issue.

## License

[MIT](LICENSE)
