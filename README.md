# kpxc-courier

**Unofficial** KeePassXC secret source for [Hermes Agent](https://github.com/NousResearch/hermes-agent):
it loads the API keys you map from an unlocked KeePassXC when Hermes loads a profile's secret sources.
You don't need a plaintext copy in `.env`. Not affiliated with or endorsed by the KeePassXC project.

It never asks for your master password, never unlocks or exports the database, and has no plaintext
fallback. Your desktop keyring stays as it is.

## Version 0.4

**[Set up](kpxc-courier/README.md#setup)** · **[Upgrade from 0.3.x or 0.4.0](kpxc-courier/README.md#upgrading-from-03x)** · [What was tested](docs/VERIFICATION.md)

- `hermes kpxc` pairs a profile, manages mappings and checks the connection. A normal `map add`
  verifies all proposed entries before saving. One pending entry blocks all automatic KeePassXC
  reads for that profile until you approve it or remove it from an otherwise approved map.
- `/kpxc` shows the last recorded result in a local session without contacting the vault.
- Optional desktop notices report failed reads. They are off by default.

**Check your installed version.** The Hermes catalog pins a specific commit, which can differ from
`main`. If you have 0.3.0, use the [0.3.0 setup guide](https://github.com/spaghetticodez/kpxc-courier/blob/7665eff992a18b38c21db8c59905bd9e9e1d532f/kpxc-courier/README.md#setup).
That version uses the direct helper, not `hermes kpxc`.

Linux only. Requires Hermes 0.23.2 or newer and Python 3.14 for the helper. **On KeePassXC 2.8.0,
give every mapped entry a URL** [to avoid a crash](docs/HELPER.md#keepassxc-280-mapped-entries-need-a-url).
Tests used disposable profiles and databases. The [0.4.1 verification notes](docs/VERIFICATION.md#2026-12-28-fresh-catalog-installation-and-one-live-upgrade)
cover a fresh catalog install and one observed live upgrade. Early-boot notices remain unverified.

## What is in this repository

| Path | What it is |
|---|---|
| `kpxc-courier/` | The standard-library plugin: one secret source, `hermes kpxc` and local `/kpxc` |
| `kpxc-courier/helper/` | The helper that talks to KeePassXC. It runs in its own Python, never inside Hermes |
| `kpxc-courier/helper/requirements.txt` | Hash-locked PyNaCl, cffi and pycparser for the helper's venv |
| `docs/` | [Helper guide](docs/HELPER.md), [UUID selection](docs/UUID_SELECTION.md), [what was tested](docs/VERIFICATION.md) |
| `scripts/hermes_drift_check.py` | Static check of a Hermes source tree after an update |
| `tests/` | Tests against a synthetic KeePassXC socket server; no real vault is involved |
| `CONTRIBUTING.md` | [Scope and rules for changes](CONTRIBUTING.md) |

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
