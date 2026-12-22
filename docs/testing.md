# Testing - wp-audit-trail

## Strategy

- **PHPUnit against the WordPress test suite** (wordpress-develop test lib + MySQL or MariaDB).
  Tests run in the suite's isolated database, never against a development site. There is no JS test rig: the only JavaScript is the verify
  polling file, covered by manual QA.
- **Real hooks, real tables.** Listener tests fire the actual WordPress actions
  (`wp_insert_user`, `wp_update_user`, `wp_trash_post`, `do_action('activated_plugin', ...)`)
  and assert on the resulting `wpat_events` rows, so the hook wiring itself is under test, not
  just the normalizers. Chain assertions always recompute hashes independently in the test
  rather than trusting plugin code twice.
- **No network, no mail, no real cron.** `wp_mail` is intercepted via the `pre_wp_mail` filter;
  cron callbacks are invoked directly; the scanner runs against a fixture directory created in
  the test's temp space. Time-dependent logic takes a clock through an overridable `now()` so
  retention boundaries are tested exactly.
- **Failure paths are first-class.** The spill path (lock timeout, missing table), redactor
  fail-closed behavior, interrupted prune, and interrupted scan each have dedicated tests; the
  happy path alone proves nothing for an audit tool.

The current suite covers what is implemented: `tests/test-chain.php`, `tests/test-recorder.php`,
`tests/test-redactor.php`, `tests/test-verifier.php`, `tests/test-listeners.php`,
`tests/test-cli.php`, `tests/test-exporter.php`, `tests/test-privacy.php`,
`tests/test-client-ip.php`, `tests/test-admin.php` (the spilled events notice),
`tests/test-migrations.php` (schema version bookkeeping), and `tests/test-plugin.php`
(activation and the chain key notice). The coverage map below also lists the tests each
designed-but-unbuilt component (retention, scanner, admin screens) gets when it lands.

### Unit-level (isolated classes)

- `WPAT_Chain`: canonical field order and flags frozen by a golden-vector test (fixed input,
  expected exact sha256); genesis; seal build/verify; key fallback order; float rejection.
- `WPAT_Redactor`: key pattern matches and non-matches, `user_pass` masking at any depth,
  fail-closed handling of an invalid pattern, filter extension; the recorder tests also check that
  array and pre-encoded string payloads are redacted before chaining.
- `WPAT_Verifier`: pass, link failure at first/middle/last row, seal failure, count failure,
  chunk boundary exactness (tamper at row 1000 vs 1001), anchor-start behavior.
- `WPAT_Exporter`: CSV shape, hash columns, formula-injection prefixing, batch streaming.

### Integration-level (through WordPress)

- Recorder: buffered events flush once on shutdown in capture order; warning+ events flush
  immediately; duplicate consecutive events collapse; lock contention (second connection holds
  the lock) triggers retry then spill with counter increment; chain verifies after concurrent
  inserts from two connections.
- Listeners: one test per event source area asserting event_type, severity, actor snapshot,
  object fields, and payload shape against the catalog in `docs/api-contracts.md`.
- Retention: anchor payload correctness, cumulative counts, verify-after-prune, idempotent
  re-run, crash between anchor and delete (simulated by stopping after the anchor commit).
- Scanner: fixture tree add/modify/delete detection, resume from cursor, sweep gated on
  completed walks, oversize file handling, orphaned-run restart.
- Admin: settings sanitization matrix, log query filter whitelisting, ajax verify permission
  denial for non-admins, export honors filters.
- CLI: command classes invoked directly with a `WP_CLI` output shim; exit codes and `--dry-run`
  behavior asserted.
- Uninstall: tables and options removed, or kept when the setting says so.

### Manual QA

Real WordPress walkthroughs (wp-env or a hand-provisioned install): hand-performed actions
producing rows, SQL tampering making verify fail with the right report, and, as those features
land, the verify screen's progress UX, scan behavior under a small time budget, digest arrival via
a mail-catcher, and keyboard/screen-reader passes.

Checklist for the current build:

- Activation on a single site: no notices, the events table exists, `wpat_db_version` is set,
  the one-time chain key notice renders once, and no option or transient holds the key it shows.
- Log in, log out, and fail a login: three rows with the right event_type, actor fields, and
  severity; the failed login is present even though the request ends on the login error page.
- `wp audit verify` passes; editing any column of any row by SQL makes it fail naming that id;
  restoring the row passes again; deleting the newest row fails with a seal or count report.
- Two parallel processes writing events produce a chain that verifies with the right entry count.
- With the events table renamed away, a failed login lands in the error log as a
  `wpat.flush.spilled` JSON line, `wpat_dropped_events` increments, and no error reaches the visitor.
- Activation on a multisite install is blocked with an explanatory message.

## Commands

```
composer install
composer run lint        # PHPCS (WordPress-Extra + WordPress-Docs)
composer run lint:fix    # PHPCBF
composer run test        # PHPUnit against the WP test suite

npx wp-env start         # local WordPress at http://localhost:8888
npx wp-env logs          # PHP error log (watch for wpat.* lines)

# Test suite setup: installs WordPress core and the wordpress-develop test library into
# /tmp, writes wp-tests-config.php, and creates the test database
# (args: db name, user, password, host, WP version).
bash bin/install-wp-tests.sh wordpress_test root '' localhost latest
```

## CI

`.github/workflows/ci.yml` runs on every push and pull request to `main`: one job on Ubuntu with
PHP 8.2 and a MySQL 8.0 service. Steps: checkout, `composer install`, `composer lint` (PHPCS),
install Subversion and run `bin/install-wp-tests.sh wordpress_test root root 127.0.0.1 latest true`,
then `composer test` (PHPUnit). There is no deploy step.

## Definition of done for a feature

1. `composer run lint` clean.
2. `composer run test` green, new tests included in the same commit series.
3. The relevant manual checklist items above pass on a real WordPress install.

After creating or editing any file, run lint and tests and fix all errors before reporting done.
