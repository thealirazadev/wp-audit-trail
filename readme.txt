=== WP Audit Trail ===
Contributors: thealirazadev
Tags: audit log, activity log, security, tamper evident, wp-cli
Requires at least: 6.5
Tested up to: 6.8
Requires PHP: 8.1
Stable tag: 0.1.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Tamper-evident audit logging. Events are hash-chained and the chain head is sealed, so silent log tampering is detectable.

== Description ==

Most activity log plugins store plain database rows, so an attacker who owns the database owns the
log: rows get edited or deleted and the record looks clean. WP Audit Trail assumes the log itself
is a target.

Every recorded event is linked into a hash chain, where each row carries the hash of the row before
it. Editing or deleting any past row breaks verification. The current chain head is additionally
sealed with an HMAC keyed by a value kept in `wp-config.php` rather than the database, so an
attacker with database access alone cannot rewrite history and re-sign the result.

Verification either passes, or it names the first row where history stopped adding up.

= What is recorded =

* Authentication: successful logins, failed logins, logouts.

More event sources (users and roles, content, plugins, themes, core, tracked options, and a
resumable file integrity scan of wp-content) ship in later releases.

= Configuration =

Define a chain key in `wp-config.php` so the seal does not depend on WordPress salts:

`define( 'WPAT_CHAIN_KEY', 'a long random string' );`

Without it the plugin falls back to `wp_salt( 'auth' )`, which works but means rotating salts
invalidates the seal. The plugin shows a generated value to paste in when the constant is missing.

Behind a reverse proxy or CDN, list the proxies whose forwarding header may be believed, so events
record the visitor's IP instead of the proxy's:

`define( 'WPAT_TRUSTED_PROXIES', '10.0.0.0/8, 2001:db8::/32' );`

`X-Forwarded-For` is read by default; for a proxy that sends a single-value header instead, add
for example `define( 'WPAT_CLIENT_IP_HEADER', 'CF-Connecting-IP' );`.

The audit write lock is named after the database as well as the table prefix. For this version
the old prefix-only lock is still taken too, so servers on the old and new versions cannot write
at once during an update; that also means sites sharing one MySQL server and prefix still wait on
each other. Once every server runs this version, stop taking the old lock with
`define( 'WPAT_LEGACY_CHAIN_LOCK', false );`.

= WP-CLI =

* `wp audit verify` walks the chain, checks the seal, and exits 0 on pass, 1 on failure, 2 on a usage error.
* `wp audit export` streams events as CSV or JSON, in chain order with their hashes, filtered by date, type, or severity.

= Privacy =

Passwords are never stored in any form. The actor IP is `REMOTE_ADDR`; a forwarding header is
read only when `REMOTE_ADDR` is one of the configured trusted proxies, and then only the entries
those proxies added are believed, so a forged `X-Forwarded-For` cannot change the recorded IP. The
plugin makes no external HTTP requests.

== Installation ==

1. Upload the plugin folder to `/wp-content/plugins/`, or install the zip through Plugins > Add New.
2. Activate it. Multisite is not supported in this version and activation is blocked with a notice.
3. Optionally define `WPAT_CHAIN_KEY` in `wp-config.php` as shown above.

== Frequently Asked Questions ==

= What does the seal protect against? =

Database-level tampering. An attacker who can write to the database can edit a row and recompute
every later hash, but cannot produce a valid seal without the key, which lives in the filesystem.

= What does it not protect against? =

Full filesystem compromise, since the key is readable there. It also cannot detect a rollback where
both the events table and the sealed head are restored from a consistent older backup; off-site
exports are the mitigation for that.

= Does it slow the site down? =

Informational events buffer in memory and are written once on `shutdown`, so a page view that
generates no events performs no extra queries. Warning and critical events are written immediately
so they survive a request that dies.

= Does it work with the personal data export and erasure tools? =

Yes. Tools > Export Personal Data includes the audit entries that name the person: events they
performed, events about their account, and failed logins typed with their username or email
address, with time, event, IP address, and user agent. Tools > Erase Personal Data leaves those
entries in place and reports them as retained with the reason: each entry is linked into the hash
chain, so removing or editing one would make the whole log fail verification. The plugin also
suggests a paragraph for your privacy policy describing this.

= What is removed when I delete the plugin? =

Nothing yet. This version has no uninstall routine, so the `wpat_events` table and the `wpat_*`
options (schema version, sealed chain head, spilled-event counter, key notice state) stay in the
database after the plugin is deleted. That keeps the evidence if the plugin is removed by someone
covering their tracks; drop the table and delete the options yourself once the log is no longer
needed.

== Changelog ==

= Unreleased =
* `wp audit export` streams a fixed slice of the log as CSV (formula-safe cells) or JSON (re-hashable rows), filtered by date, type, or severity. Every export is itself recorded as an `audit.exported` event.
* Behind a reverse proxy or CDN, the visitor's IP is recorded when the proxy is listed in `WPAT_TRUSTED_PROXIES`; forwarding headers from anyone else are ignored.
* Tools > Export Personal Data includes a person's audit entries, and an erasure request reports them as retained.
* The suggested `WPAT_CHAIN_KEY` is generated when the notice is shown and is never stored in the database.
* Spilled events are counted atomically and shown to administrators in a notice; acknowledging them is recorded as `audit.dropped_acknowledged`.
* Values MySQL would rewrite on insert (an out-of-range severity, a non-UTC or impossible date) are normalized before hashing, so they no longer cause false link failures.
* `wp audit verify` no longer reports a seal failure when events are written while it runs.
* On a `utf8`/`utf8mb3` log table, an event with an emoji (in a user agent or a typed login name) is chained with the emoji stored as a numeric entity instead of being spilled.
* On a log table in `latin1` or another non-Unicode character set, characters the table cannot hold (Cyrillic, Arabic, CJK, emoji) are now stored as numeric entities such as `&#x41c;`, so those events are chained and verify instead of being stored as `?` or dropped.
* The audit write lock name now includes the database name, so sites sharing a MySQL server and table prefix need not wait on each other. The old lock name is still taken for this release so old and new code never write at once; define `WPAT_LEGACY_CHAIN_LOCK` as false once every server is updated to stop sharing it.

= 0.1.0 =
* Initial release: hash-chained event table with a sealed head, authentication event listeners, and `wp audit verify`.
