# Design decisions

## 1. Each row is hash-linked to the previous one through a frozen canonical form

Every event row stores `prev_hash` and `entry_hash = sha256( prev_hash . '|' . canonical_json( event ) )`, and the first row links to a genesis value of 64 zeros. `WPAT_Chain::canonical_json()` serializes twelve fields in a fixed order (`WPAT_Chain::FIELDS`) with fixed JSON flags, so editing any column of any past row changes its hash and breaks every link after it. The canonical form is a compatibility contract with all existing history: changing the order, the casts or the flags would make every untouched chain fail verification. A golden-vector test pins the exact JSON and hash for a known event.

## 2. Values are cast explicitly before hashing

The same event is serialized twice in its life: once from PHP values when it is inserted, and once from a `$wpdb` row, where every column comes back as a string, when it is verified. `actor_id` and `severity` are therefore always cast to integers, the other fields to strings, and an empty payload to `null`. Without those casts an untouched chain would fail verification. Floats are rejected outright because their JSON encoding is not byte-stable across PHP versions, and arrays or objects are rejected because a field must be a scalar; the payload is embedded as its already-encoded JSON string so the canonical form never depends on re-encoding it.

## 3. A sealed head, keyed outside the database, makes truncation detectable

A hash chain alone does not stop someone with database access: they can edit a row and recompute every later hash, or delete rows from the end. After every write the plugin stores a head record in `wpat_chain_head` with the last row id, its hash and the lifetime entry count, signed with HMAC-SHA256. The key comes from `WPAT_CHAIN_KEY` in `wp-config.php`, falling back to `wp_salt( 'auth' )`, so it lives on the filesystem and cannot be re-signed by a database-only attacker. Rotating the salts with no dedicated key invalidates the seal, which verification reports as a seal failure rather than accepting. On activation without a key, the plugin stores only a non-secret `pending` flag; the first administrator page view generates a key, shows it once in an admin notice so it can be pasted into `wp-config.php`, and keeps no copy of it. Keeping the suggestion in the database, even for an hour, would hand the future seal key to anyone who can read the options table or a backup taken in that window. The seal does not protect against an attacker who can also read the filesystem, or against restoring the table and head together from an older consistent backup.

## 4. One writer, one lock, one transaction

`WPAT_Recorder` is the only code path that inserts chain rows. A flush takes the MySQL named lock `wpat_chain_<md5 of database name and prefix>` with `GET_LOCK` (5 seconds, retried once; see "Lock names cover the database" below), starts a transaction, reads the current tail, hashes and inserts the buffered events in capture order, writes the new sealed head, and commits. Because the head option is updated inside the same transaction, the rows and the seal either both land or neither does; on rollback the cached head is deleted so a stale copy is not reused. A named lock gives a single-writer section across connections without a lock table, so concurrent requests cannot fork the chain. The class is longer than the rest of the plugin on purpose: splitting the lock, transaction, seal and spill paths apart would create ways to write a row outside the lock.

## 5. The head is read past the options cache

`WPAT_Chain::read_head()` selects `wpat_chain_head` straight from the options table instead of calling `get_option()`. Options are cached per PHP process, so two concurrent writers each kept sealing an entry count derived from the snapshot they loaded first. The links stayed sound, but a test with two processes writing 60 events each sealed a count of 118 for 120 rows and verification failed with `kind: count`. The head is read once per flush and once per verification, so one uncached query is cheap. A regression test poisons the object cache and checks that the database value wins.

## 6. Severity decides when an event is written

Events at severity 3 or higher (warning and critical) flush the whole buffer at capture time, so a failed login survives a request that ends in an error page or a fatal right afterwards. Lower severities wait for a single flush on `shutdown` at priority 100, so an ordinary page view costs no audit queries until the end. `record()` and `flush()` catch every `Throwable`: auditing matters, but the site staying up matters more. The threshold is a constant, not a setting.

## 7. An event that cannot be chained is spilled, never dropped silently

If the lock times out, the table is missing or an insert fails, the recorder writes each event as a `wpat.flush.spilled` line to the PHP error log, payload included, and increments the `wpat_dropped_events` option. The full event goes to the log on purpose because that line is the only remaining copy of the record. Visitors see the normal page; no database error reaches them.

## 8. Verification walks the chain in chunks and names the failure

`WPAT_Verifier` reads 1,000 rows at a time by id, compares each `prev_hash` with the running hash and recomputes each `entry_hash`, using `hash_equals()` throughout. A mismatch is reported as `kind: link` with the first bad row id. After the walk it checks the seal: a missing head while rows exist, a bad signature, or a head that does not point at the last row is `kind: seal` (rows removed from the end, or a changed key); a lifetime count that differs from the rows walked is `kind: count` (rows deleted). Each failure carries a plain-language message, expected and actual values, and the number of rows verified. Running in steps keeps a large log from hitting a time limit and lets the CLI show progress. The head is read after the walk, so on a live site a flush can commit between the last chunk and the head read; rows and head land in one transaction, so a head ahead of the cursor with rows still past it means traffic, and the walk continues to the new tail instead of reporting truncation. Only a head ahead of the cursor with nothing left to read, or rows past a head that was never resealed, is a seal failure.

## 9. The CLI returns exit codes instead of halting

`wp audit verify` supports `--format=table|json` and exits 0 when the chain is intact, 1 when verification fails and 2 for a usage error. `WPAT_Cli` takes injectable output and error writers and returns the exit code; only the thin closure registered with WP-CLI calls `WP_CLI::halt()`. That makes the handler and its exit codes testable without a WP-CLI harness. Running it on an empty log used to print a blank head line (`Head: 000...0 (sealed  UTC)`); the head line is now omitted when there is nothing to report.

## 10. Listeners are thin, and attacker input is treated as such

`WPAT_Listeners` maps `wp_login`, `wp_login_failed` and `wp_logout` to `auth.login`, `auth.login_failed` and `auth.logout` and hands each event to the recorder with no queries of its own. On `wp_login` the actor is passed explicitly because the current user is not yet set when that hook fires. The username on a failed login is attacker-controlled, so it is sanitized and cut to 60 characters before it is stored. The client IP is taken from `REMOTE_ADDR`, validated with `FILTER_VALIDATE_IP`. `X-Forwarded-For` can be forged, so it is read only when `REMOTE_ADDR` is a proxy listed in `WPAT_TRUSTED_PROXIES`, and only the entries trusted proxies appended are believed: the header is walked from the right and the first untrusted address is the client. Leaving this to each site's `wpat_client_ip` filter meant every site behind a load balancer either recorded the balancer's address on every event or wrote its own header parsing, usually by taking the leftmost entry, which is the one the client controls. Every text field is truncated to its column width before hashing, so the database never silently shortens a value and invalidates its hash.

## 11. The log is an append-only custom table with versioned migrations

Events live in `{prefix}wpat_events`, created by `dbDelta` in migration step 1 and tracked by `wpat_db_version`; later schema changes are new steps, never edits to old ones. Indexes cover `occurred_at`, `event_type`, `actor_id`, `severity` and an `(object_type, object_id)` prefix. Post meta and options are wrong for a log that must be append-only, indexed and prunable in bulk. `dbDelta` is whitespace-sensitive (two spaces after `PRIMARY KEY`, one `KEY` per line, no backticks), otherwise it recreates indexes on every run.

## 12. Multisite activation is refused

A network-wide chain and per-site chains give different verification guarantees, and neither has been designed, so activating on multisite deactivates the plugin and explains why instead of silently producing a log whose meaning is undefined.

## 13. Tests clean up after the recorder's own commit

The recorder issues `COMMIT`, which ends the WordPress test suite's outer transaction, so recorder, verifier, listener and CLI tests truncate the events table in `set_up()` instead of relying on rollback. Chain assertions recompute hashes independently in the test rather than trusting plugin code to check itself.

## 14. Payloads are redacted inside the recorder, by key, failing closed

A chained row cannot be edited without breaking verification, so a secret that reaches the log stays for as long as the row does. `WPAT_Redactor` therefore runs in `WPAT_Recorder::normalize()` on every payload, including one a caller passed as a pre-encoded JSON string, rather than in each listener where one could forget it. It masks the value under any key matching `password`, `secret`, `token`, `cookie`, `nonce`, `salt` and similar words anywhere in the key, or `pass`, `key` and `auth` as a whole key segment, so `user_pass` and `api_key` are masked while `author` is not. The key is kept, so the log still shows that a secret field changed. Patterns can be added through `wpat_redact_patterns`; an invalid pattern counts as a match. An earlier recorder comment claimed payloads were already redacted when no redactor existed; that claim is now true for every event that reaches the chain or the spill log.

## 15. Column caps count characters

`WPAT_Recorder::cap()` truncates with `mb_substr()`, because the event columns are VARCHAR and MySQL counts VARCHAR width in characters. Its docblock used to say it counted bytes; a byte cut would also split a multibyte character and store a different string than the one that was hashed.

## 16. Values are fitted to the table's character set before hashing

`$wpdb->insert()` refuses a whole row when a value holds characters its column cannot store, and the batch is then spilled instead of chained. On a `utf8`/`utf8mb3` table that happens for any character outside the Basic Multilingual Plane, such as an emoji in a user agent or a typed login name, which let anyone keep their failed logins out of the chain on those installs. Inside the write lock, `WPAT_Recorder::fit_value()` therefore replaces bytes that are not valid UTF-8 with `?` on every table, writes four-byte characters as numeric entities (`&#x1f600;`, the form WordPress core uses on such tables) when the table holds at most three bytes per character, and caps the result to the column width. It runs before hashing, so the stored value is the hashed one. The privacy exporter matches failed logins through the same function. Tables in other character sets are covered too; see "Non-Unicode tables" below.

## Lock names cover the database

MySQL named locks are server-wide. The chain lock used to be `wpat_chain_<prefix>`, so two sites in different databases on one server that both used the `wp_` prefix queued behind each other's writes and could time out into spills under load. The name is now `wpat_chain_` plus the md5 of the database name and the prefix, which also keeps it under MySQL's 64-character limit for lock names. Changing a lock name on its own would let a server still running the old code and a server running the new code write the same chain at once during a rolling deploy, so for this release a write takes both names, new first, and releases them in reverse; if either times out, neither is kept. Sites that do not need that overlap, or have finished updating every server, can define `WPAT_LEGACY_CHAIN_LOCK` as false to take only the new name. A later release drops the old name.

## Non-Unicode tables

A log table in `latin1`, the old MySQL default, or another non-Unicode character set cannot hold most non-Latin text. `$wpdb` treats `latin1` as able to store any bytes and lets the row through, so with the usual UTF-8 connection MySQL quietly stored `?` for every Cyrillic, Arabic, CJK or emoji character; the stored row then no longer matched its hash and verification reported a broken link on an untouched log. Other non-Unicode character sets make `$wpdb` refuse the row, which spilled it. `WPAT_Recorder::fit_value()` now writes every character the column cannot hold as a numeric entity (`&#x41c;`), the same form used for emoji on `utf8mb3` tables, before hashing, so the stored row is the hashed one. Which characters a column holds is checked by round-tripping each non-ASCII character through the matching mbstring encoding (`latin1` is Windows-1252); a character set with no mapping is treated as ASCII only, which is safe but turns all non-ASCII text into entities. `utf8mb4`, `utf16`, `utf32`, `gb18030` and `binary` columns hold everything and are left alone, and `ucs2` is treated like `utf8mb3`. When the connection itself uses the table's character set (an old site with `DB_CHARSET` set to `latin1`), bytes reach the column unconverted and the value is left alone. Rows written before this change are not rewritten.
