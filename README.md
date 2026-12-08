# wp-audit-trail

Tamper-evident audit logging for WordPress. Security-relevant events on the site are recorded
into a custom table where each entry is linked into a hash chain:
`entry_hash = sha256(prev_hash + "|" + canonical_json(entry))`.
Editing or deleting any past row breaks verification, and a sealed chain head signed with a key
kept outside the database makes silent truncation detectable too. The result is an audit log you
can actually trust after an incident, not just a list of rows anyone with database access could
have rewritten. Version 0.1.0 records logins, failed logins, and logouts; users and roles,
content, plugins/themes/core, whitelisted options, and file changes under wp-content are designed
and listed below.

## The problem

When a WordPress site is compromised, the first question is "who did what, when". Most activity
log plugins answer it with plain database rows, and the attacker who owns the database owns the
log: rows get edited or deleted and the record looks clean. wp-audit-trail is built around the
assumption that the log itself is a target. Verification either passes, or it tells you exactly
where history was altered.

## Features

Working today:

- Hash-chained, append-only event log with a sealed head (HMAC keyed via `WPAT_CHAIN_KEY`).
- Authentication events: logins, failed logins, and logouts, with actor, IP, and user agent.
- A single writer behind a database named lock, so concurrent requests cannot fork the chain.
- Non-blocking writes: buffered flush on shutdown, synchronous for warning/critical events, and a
  spill to the error log (with a dropped-events counter) when an event cannot be chained.
- `wp audit verify` (`--format=table|json`, exit codes 0/1/2): a chunked walk that names the first
  broken row or the seal/count failure.
- A one-time admin notice with a generated `WPAT_CHAIN_KEY` value after activation.
- An admin notice whenever events were spilled, with an acknowledge button that keeps any spills
  that landed after the notice was shown and is itself recorded as `audit.dropped_acknowledged`.
- Payload redaction before chaining: any value under a secret-looking key (`password`,
  `user_pass`, `token`, `secret`, `api_key`, `auth`, `cookie`, `nonce`, `salt`, ...) is stored as
  `"[redacted]"`, at any depth, with the key kept. Extendable via the `wpat_redact_patterns`
  filter; an invalid pattern counts as a match.
- `wp audit export` (`--format=csv|json`, `--after`, `--before`, `--type`, `--severity`,
  `--output`): streams a fixed slice of the log in chain order with both hash columns, so it can be
  re-verified offline. CSV cells that a spreadsheet would run as a formula are prefixed with `'`.
  Every export is itself recorded as an `audit.exported` event.
- The visitor's real IP behind a reverse proxy or CDN: list the proxies in `WPAT_TRUSTED_PROXIES`
  (addresses or CIDR ranges) in `wp-config.php`, and set `WPAT_CLIENT_IP_HEADER` for a proxy that
  sends a single-value header such as `CF-Connecting-IP`. Without it `REMOTE_ADDR` is recorded and
  forwarding headers are ignored, so a forged `X-Forwarded-For` cannot change the logged IP.
- A write lock named after the database as well as the table prefix, so sites sharing one MySQL
  server and prefix need not wait on each other. This version still takes the old prefix-only
  lock too, so old and new code never write at once during an update; define
  `WPAT_LEGACY_CHAIN_LOCK` as false once every server is updated to stop taking it.
- WordPress privacy tools: Tools > Export Personal Data includes a person's audit rows, and an
  erasure request reports them as retained, since chained rows cannot be edited.

Designed but not built yet (see `docs/architecture.md`):

- Coverage of users and roles, posts/pages, plugins/themes/core, whitelisted options, and a
  resumable checksum scan of wp-content for file changes.
- Option-value redaction by option name (masking the value of a tracked option whose name looks
  secret), which lands with the option listener.
- Admin screens: filterable log browser with payload diffs, chunked verification with a
  plain-language report, settings, streaming CSV export.
- Chain-preserving retention: pruning writes anchor records so old rows can be deleted while
  the remaining chain still verifies end to end.
- `wp audit prune`.
- Optional daily digest email of high-severity events that also publishes the current chain
  head hash as an off-site anchor.

## Stack

PHP 8.1+, WordPress 6.5+, custom tables via dbDelta migrations, MySQL/MariaDB named locks for
single-writer chain inserts, PHPUnit with the WordPress test suite, WP-CLI. No Node toolchain,
no runtime dependencies, no external requests. License: GPL-2.0-or-later (declared in the plugin
header and `readme.txt`).

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Stack rationale, data model, hash chain and seal, key flows, failure modes, layout |
| [docs/decisions.md](docs/decisions.md) | Design decisions behind the chain, seal, writer, and verifier, and the bugs found along the way |
| [docs/design.md](docs/design.md) | Admin screen and WP-CLI UX design |
| [docs/testing.md](docs/testing.md) | Test strategy, coverage map, commands, CI |
| [docs/api-contracts.md](docs/api-contracts.md) | Event catalog, ajax/export contracts, WP-CLI commands, error format |

## Status

Version 0.1.0. The chain core, payload redaction, auth events, `wp audit verify`, and
`wp audit export` are implemented and tested; the remaining features listed above are designed in
`docs/architecture.md` but not built yet.
