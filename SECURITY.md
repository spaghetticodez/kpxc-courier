# Security policy

## Reporting a problem

Report vulnerabilities privately: open a security advisory on this repository
(**Security → Report a vulnerability**, or
<https://github.com/spaghetticodez/kpxc-courier/security/advisories/new>).
Please do not open a public issue for them.

Never include vault contents, API keys or anything from
`<profile home>/keepassxc/association.json` in a report. Share the failure category, not raw logs,
configuration files or screenshots. Replace group and variable names, UUIDs, personal paths and
other identifying details with examples. The helper's `status` can include mapping names; its
`read` output contains credentials and must never be shared.

Useful in a report: the plugin version or commit, the Hermes, KeePassXC and Python versions, and the
steps that show the problem.

This is an unofficial project maintained by one person. Reports are handled on a best-effort basis,
with no guaranteed response time.

## Supported versions

Only the latest version on `main` receives fixes.

## What the plugin does and does not protect

The limits are described in the plugin README under
[Security and disclosure](kpxc-courier/README.md#security-and-disclosure) and in
[docs/HELPER.md](docs/HELPER.md#behaviour-and-limits). In short: the group and UUID checks are not a
vault access control, the pairing key is a credential stored in a file, and locking KeePassXC does
not remove keys from a Hermes that is already running. Reports about those documented limits are
welcome as improvement ideas, not as vulnerabilities.

The code was reviewed by its author only. No independent security review has taken place.
