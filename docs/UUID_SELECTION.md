# UUID selection

## How an entry is selected

For automatic reads, the helper derives `keepassxc://by-uuid/<uuid>` from every configured entry UUID
before opening the socket and sends that as the lookup URL. Stored UUIDs must be exactly 32 lowercase
hex characters. The development `hermes kpxc map add` command also accepts uppercase hex and standard
dashed UUIDs, converting them to the stored form. The first add looks up the group by name.
The entry's own URL field is not used for matching, so there is no need to add a synthetic alias URL
to the database. (KeePassXC 2.8.0 still needs *some* URL on the entry because of a crash bug; see the
[helper guide](HELPER.md#keepassxc-280-mapped-entries-need-a-url).)

KeePassXC supports this selector. In the 2.7.12 source at commit
`860e51d8e9a5a67e73de79b173ae9bd5bdb5ebda`:

- [BrowserService::shouldIncludeEntry](https://github.com/keepassxreboot/keepassxc/blob/860e51d8e9a5a67e73de79b173ae9bd5bdb5ebda/src/browser/BrowserService.cpp#L1444-L1458)
  handles the UUID URL before ordinary stored-URL matching.
- The [upstream UUID tests](https://github.com/keepassxreboot/keepassxc/blob/860e51d8e9a5a67e73de79b173ae9bd5bdb5ebda/tests/TestBrowser.cpp#L272-L318)
  specify singleton selection independently of stored URL fields, and no result for nonexistent or
  invalid UUIDs. These upstream tests were read, not executed here.
- The [access path](https://github.com/keepassxreboot/keepassxc/blob/860e51d8e9a5a67e73de79b173ae9bd5bdb5ebda/src/browser/BrowserService.cpp#L374-L458)
  still applies entry-access consent and a final database-unlocked check.

The same matcher is present in the 2.8.0 source. This does not establish compatibility with every
KeePassXC version or build.

## What the configuration accepts

In `env.json`, give each mapped name a `uuid` and omit `url`. An explicit
`keepassxc://by-uuid/<same-uuid>` is accepted but redundant.

An older alias form, `https://<same-uuid>.hermes.invalid/`, still validates and is normalized to the
UUID selector. The alias is **never sent as a fallback**, even when the UUID read fails.

Rejected before the socket is opened: a selector for a different UUID, by-path selectors, shared
URLs, null or empty URLs, a trailing slash, a query string or a fragment. Reading an existing map
does not repair its UUIDs or rewrite `env.json`. The helper never edits database entries.

## Checks on every read

- The helper validates the whole mapping before contacting KeePassXC. In the development build
  it also checks [local entry approvals](HELPER.md#entry-approvals) before an automatic read.
- The stored database hash and the pairing identity must match on every authenticated reply.
- The group tree is bounded, and exactly one group may carry the configured name and UUID.
- Exactly one entry must come back, with the configured UUID and group. A missing, extra,
  wrong-group, wrong-UUID or expired entry, or an empty or malformed password, fails the read.
- All mapped values are delivered, or none.
- Framing, nonce and MAC checks are strict, with one absolute deadline. A reply for a different
  action aborts the read; nothing is skipped or resent, and the helper never asks KeePassXC to unlock.

UUID selection and the group checks are application controls, not a vault ACL and not a defence
against a malicious process running as the same user. Locking KeePassXC blocks fresh reads, not
values already loaded into a running Hermes.
