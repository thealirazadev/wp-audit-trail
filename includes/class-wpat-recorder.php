<?php
/**
 * Event buffer and single-writer chain flush.
 *
 * @package WP_Audit_Trail
 */

defined( 'ABSPATH' ) || exit;

/**
 * The only code path that writes chain rows.
 *
 * Everything about this class exists to keep two invariants true: the chain never forks (all
 * inserts happen inside one named lock, in one transaction, by one writer), and an event that
 * cannot be chained is never lost quietly (it is spilled to the error log and counted).
 */
class WPAT_Recorder {

	/**
	 * Severity at and above which the buffer is flushed at capture time.
	 */
	const SYNC_SEVERITY = 3;

	/**
	 * Seconds to wait for the chain lock on each attempt.
	 */
	const LOCK_TIMEOUT = 5;

	/**
	 * Most batches one flush writes before spilling the rest of the buffer.
	 *
	 * Each batch rewrites the head option, so a hook that records an event on every option
	 * update would otherwise keep a flush writing forever.
	 */
	const MAX_FLUSH_PASSES = 8;

	/**
	 * Option holding the number of spilled events not yet acknowledged by an administrator.
	 */
	const DROPPED_OPTION = 'wpat_dropped_events';

	/**
	 * Width, in characters, of every capped text column. Mirrors the schema in WPAT_Migrations.
	 *
	 * @var int[]
	 */
	const WIDTHS = array(
		'actor_login'  => 60,
		'actor_ip'     => 45,
		'actor_ua'     => 255,
		'event_type'   => 64,
		'object_type'  => 32,
		'object_id'    => 64,
		'object_label' => 255,
		'summary'      => 255,
	);

	/**
	 * Column character sets that store every Unicode character, so values need no escaping.
	 *
	 * @var string[]
	 */
	const FULL_UNICODE_CHARSETS = array( 'utf8mb4', 'utf16', 'utf16le', 'utf32', 'gb18030', 'binary' );

	/**
	 * Column character sets limited to the Basic Multilingual Plane.
	 *
	 * @var string[]
	 */
	const BMP_CHARSETS = array( 'utf8', 'utf8mb3', 'ucs2' );

	/**
	 * Other MySQL column character sets, mapped to the mbstring encoding with the same repertoire.
	 *
	 * Used only to tell which characters a column can hold. MySQL's `latin1` is Windows-1252.
	 * Any other character set is treated as holding ASCII only.
	 *
	 * @var string[]
	 */
	const CHARSET_ENCODINGS = array(
		'latin1'  => 'Windows-1252',
		'latin2'  => 'ISO-8859-2',
		'latin5'  => 'ISO-8859-9',
		'latin7'  => 'ISO-8859-13',
		'greek'   => 'ISO-8859-7',
		'hebrew'  => 'ISO-8859-8',
		'ascii'   => 'ASCII',
		'cp1251'  => 'Windows-1251',
		'cp850'   => 'CP850',
		'cp866'   => 'CP866',
		'koi8r'   => 'KOI8-R',
		'koi8u'   => 'KOI8-U',
		'sjis'    => 'SJIS',
		'cp932'   => 'SJIS-win',
		'ujis'    => 'EUC-JP',
		'eucjpms' => 'eucJP-win',
		'euckr'   => 'EUC-KR',
		'gb2312'  => 'EUC-CN',
		'gbk'     => 'CP936',
		'big5'    => 'BIG-5',
	);

	/**
	 * Singleton instance.
	 *
	 * @var WPAT_Recorder|null
	 */
	private static $instance = null;

	/**
	 * Events captured in this request and not yet written.
	 *
	 * @var array[]
	 */
	private $buffer = array();

	/**
	 * Guards against re-entering flush() from inside a flush.
	 *
	 * @var bool
	 */
	private $flushing = false;

	/**
	 * Whether the shutdown flush has run, after which nothing would flush a buffered event.
	 *
	 * @var bool
	 */
	private $shut_down = false;

	/**
	 * Returns the shared instance.
	 *
	 * @return WPAT_Recorder
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	/**
	 * Registers the deferred flush.
	 *
	 * @return void
	 */
	public function boot() {
		add_action( 'shutdown', array( $this, 'shutdown' ), 100 );
	}

	/**
	 * Flushes the buffer at the end of the request and writes anything recorded later at once.
	 *
	 * Shutdown callbacks with a later priority than this one, and other code running after it,
	 * can still record events. Nothing would flush those, so from here on every event is
	 * written as soon as it is captured instead of being buffered and lost with the process.
	 *
	 * @return void
	 */
	public function shutdown() {
		$this->shut_down = true;
		$this->flush();
	}

	/**
	 * Captures one event.
	 *
	 * Warning and critical events flush the whole buffer immediately so they survive a request
	 * that dies straight afterwards, which is exactly what a failed login does. Lower severities
	 * wait for shutdown, so a quiet page view costs no audit queries at all.
	 *
	 * @param array $event Event fields; see WPAT_Chain::FIELDS plus an optional array payload.
	 * @return void
	 */
	public function record( array $event ) {
		try {
			$normalized = $this->normalize( $event );

			if ( null === $normalized ) {
				return;
			}

			$this->buffer[] = $normalized;

			if ( $this->shut_down || $normalized['severity'] >= self::SYNC_SEVERITY ) {
				$this->flush();
			}
		} catch ( Throwable $e ) {
			// Auditing matters; the site staying up matters more.
			wpat_log( 'record.failed', array( 'error' => $e->getMessage() ) );
		}
	}

	/**
	 * Writes every buffered event, in capture order, and empties the buffer.
	 *
	 * Writing the head option runs WordPress option hooks, and code on those hooks may record
	 * events while a batch is being written. Those land in the buffer behind the batch, so the
	 * buffer is drained until it stays empty; otherwise they would wait for a flush that, at
	 * shutdown, never comes. A buffer still refilling after MAX_FLUSH_PASSES batches is spilled.
	 *
	 * @return void
	 */
	public function flush() {
		if ( $this->flushing ) {
			return;
		}

		$this->flushing = true;

		try {
			for ( $pass = 0; ! empty( $this->buffer ); $pass++ ) {
				$events       = $this->buffer;
				$this->buffer = array();

				if ( $pass >= self::MAX_FLUSH_PASSES ) {
					$this->spill( $events, 'wpat_flush_reentry', 'Events kept being recorded while the audit chain was being written.' );

					continue;
				}

				try {
					$result = $this->write( $events );

					if ( is_wp_error( $result ) ) {
						$this->spill( $events, $result->get_error_code(), $result->get_error_message() );
					} else {
						wpat_log( 'flush.committed', array( 'events' => count( $events ) ) );
					}
				} catch ( Throwable $e ) {
					$this->spill( $events, 'wpat_server_error', $e->getMessage() );
				}
			}
		} finally {
			$this->flushing = false;
		}
	}

	/**
	 * Fills in actor, timing, and length limits, and encodes the payload.
	 *
	 * @param array $event Raw event from a listener.
	 * @return array|null Normalized event, or null when it is unusable.
	 */
	private function normalize( array $event ) {
		$severity = isset( $event['severity'] ) ? $this->severity( $event['severity'] ) : null;

		if ( empty( $event['event_type'] ) || null === $severity ) {
			wpat_log( 'record.invalid', array( 'event_type' => isset( $event['event_type'] ) ? (string) $event['event_type'] : '' ) );

			return null;
		}

		if ( array_key_exists( 'actor_id', $event ) ) {
			$actor_id    = max( 0, (int) $event['actor_id'] );
			$actor_login = isset( $event['actor_login'] ) ? (string) $event['actor_login'] : '';
		} else {
			$user        = wp_get_current_user();
			$actor_id    = $user instanceof WP_User ? (int) $user->ID : 0;
			$actor_login = $user instanceof WP_User ? (string) $user->user_login : '';
		}

		$payload = null;

		if ( isset( $event['payload'] ) && null !== $event['payload'] ) {
			$payload = $this->encode_payload( $event['payload'] );
		}

		return array(
			'occurred_at'  => $this->occurred_at( isset( $event['occurred_at'] ) ? $event['occurred_at'] : null ),
			'actor_id'     => $actor_id,
			'actor_login'  => $this->cap( $actor_login, self::WIDTHS['actor_login'] ),
			'actor_ip'     => $this->cap( isset( $event['actor_ip'] ) ? (string) $event['actor_ip'] : wpat_client_ip(), self::WIDTHS['actor_ip'] ),
			'actor_ua'     => $this->cap( $this->user_agent(), self::WIDTHS['actor_ua'] ),
			'event_type'   => $this->cap( (string) $event['event_type'], self::WIDTHS['event_type'] ),
			'severity'     => $severity,
			'object_type'  => $this->cap( isset( $event['object_type'] ) ? (string) $event['object_type'] : '', self::WIDTHS['object_type'] ),
			'object_id'    => $this->cap( isset( $event['object_id'] ) ? (string) $event['object_id'] : '', self::WIDTHS['object_id'] ),
			'object_label' => $this->cap( isset( $event['object_label'] ) ? (string) $event['object_label'] : '', self::WIDTHS['object_label'] ),
			'summary'      => $this->cap( isset( $event['summary'] ) ? (string) $event['summary'] : '', self::WIDTHS['summary'] ),
			'payload'      => $payload,
		);
	}

	/**
	 * Resolves a severity to the 1-4 scale the column and the catalog use.
	 *
	 * WordPress runs MySQL in non-strict mode, so an out-of-range value would be clamped by the
	 * unsigned TINYINT column on insert, and the stored row would no longer hash to the value
	 * that was chained: a permanent, false link failure. Clamping here keeps the event and makes
	 * the stored value the hashed one.
	 *
	 * @param mixed $raw Severity from the listener.
	 * @return int|null Severity from 1 to 4, or null when the value is missing or not numeric.
	 */
	private function severity( $raw ) {
		if ( ( ! is_int( $raw ) && ! is_string( $raw ) ) || ! is_numeric( $raw ) || 0 === (int) $raw ) {
			return null;
		}

		$severity = min( 4, max( 1, (int) $raw ) );

		if ( (string) $severity !== (string) $raw ) {
			wpat_log(
				'record.severity_clamped',
				array(
					'given' => (string) $raw,
					'used'  => $severity,
				)
			);
		}

		return $severity;
	}

	/**
	 * Resolves an event time to the exact UTC `Y-m-d H:i:s` string the DATETIME column stores.
	 *
	 * The canonical form hashes occurred_at as a string, and verification re-hashes it as read
	 * back from the column. Anything MySQL would reformat on insert (a `T` separator, a missing
	 * seconds field, a timezone suffix, an impossible date it silently zeroes) would chain one
	 * value and store another. Accepted inputs are that exact string, a Unix timestamp, a
	 * DateTimeInterface, or any string PHP can parse unambiguously; everything is converted to
	 * UTC. An unusable value is replaced by the current time and logged, because dropping the
	 * event would lose the record entirely.
	 *
	 * @param mixed $raw Time from the listener, or null for now.
	 * @return string UTC datetime.
	 */
	private function occurred_at( $raw ) {
		$now = gmdate( 'Y-m-d H:i:s' );

		if ( null === $raw || '' === $raw ) {
			return $now;
		}

		$utc  = new DateTimeZone( 'UTC' );
		$time = null;

		try {
			if ( $raw instanceof DateTimeInterface ) {
				$time = DateTimeImmutable::createFromInterface( $raw )->setTimezone( $utc );
			} elseif ( is_int( $raw ) || ( is_string( $raw ) && ctype_digit( $raw ) ) ) {
				$time = ( new DateTimeImmutable( '@' . $raw ) )->setTimezone( $utc );
			} elseif ( is_string( $raw ) ) {
				$exact = DateTimeImmutable::createFromFormat( '!Y-m-d H:i:s', $raw, $utc );

				if ( false !== $exact && $exact->format( 'Y-m-d H:i:s' ) === $raw ) {
					$time = $exact;
				} else {
					$parsed = new DateTimeImmutable( $raw, $utc );
					$errors = DateTimeImmutable::getLastErrors();

					// A date that only parses by rolling over (Feb 30 becoming Mar 2) is not the
					// time the caller meant; treat it as unusable rather than record another day.
					if ( ! is_array( $errors ) || ( 0 === $errors['warning_count'] && 0 === $errors['error_count'] ) ) {
						$time = $parsed->setTimezone( $utc );
					}
				}
			}
		} catch ( Exception $e ) {
			$time = null;
		}

		$year = null === $time ? 0 : (int) $time->format( 'Y' );

		if ( $year < 1000 || $year > 9999 ) {
			wpat_log(
				'record.occurred_at_replaced',
				array(
					'given' => is_scalar( $raw ) ? mb_substr( (string) $raw, 0, 64 ) : gettype( $raw ),
					'used'  => $now,
				)
			);

			return $now;
		}

		return $time->format( 'Y-m-d H:i:s' );
	}

	/**
	 * Redacts a payload and encodes it as the JSON string that gets chained.
	 *
	 * An already-encoded string payload is decoded and redacted too, and re-encoded only when
	 * redaction changed something, so a caller cannot bypass the redactor by pre-encoding.
	 *
	 * @param mixed $raw Payload from the listener: an array, an object, or a JSON string.
	 * @return string Encoded payload.
	 */
	private function encode_payload( $raw ) {
		if ( is_string( $raw ) ) {
			$decoded = json_decode( $raw, true );

			if ( ! is_array( $decoded ) ) {
				return $raw;
			}

			$redacted = WPAT_Redactor::redact( $decoded );

			if ( $redacted === $decoded ) {
				return $raw;
			}

			$raw = $redacted;
		} else {
			$raw = WPAT_Redactor::redact( $raw );
		}

		$payload = wp_json_encode( $raw );

		return false === $payload ? '"[payload encode failed]"' : $payload;
	}

	/**
	 * Returns the request user agent, or an empty string in CLI and cron contexts.
	 *
	 * @return string User agent.
	 */
	private function user_agent() {
		if ( ! isset( $_SERVER['HTTP_USER_AGENT'] ) ) {
			return '';
		}

		return sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) );
	}

	/**
	 * Truncates a value to its column width.
	 *
	 * The columns are VARCHAR, whose width MySQL counts in characters, not bytes, so the value is
	 * cut by characters. Cutting by bytes would also split a multibyte character in half and
	 * store a different string than the one that was hashed.
	 *
	 * @param string $value  Value.
	 * @param int    $length Maximum characters.
	 * @return string Truncated value.
	 */
	private function cap( $value, $length ) {
		return mb_substr( (string) $value, 0, $length );
	}

	/**
	 * Returns the character set of the log's text columns, lowercased.
	 *
	 * Every text column shares the table's character set. $wpdb caches the column metadata for
	 * the request, and its own insert() reads the same cache, so this costs no extra query.
	 *
	 * @return string Character set such as utf8mb4, or an empty string when it cannot be read.
	 */
	public static function column_charset() {
		global $wpdb;

		$charset = $wpdb->get_col_charset( WPAT_Migrations::events_table(), 'summary' );

		return is_string( $charset ) ? strtolower( $charset ) : '';
	}

	/**
	 * Makes a text value storable in the log exactly as it will be hashed.
	 *
	 * $wpdb->insert() refuses a whole row when any value holds characters its column cannot
	 * store, and the batch it belongs to is then spilled instead of chained. Two kinds of
	 * characters do that: bytes that are not valid UTF-8, on any table, and characters outside
	 * the Basic Multilingual Plane (emoji and the like) on a `utf8`/`utf8mb3` table, which holds
	 * at most three bytes per character. Without this, a failed login sent with an emoji in its
	 * user agent would never reach the chain. Invalid bytes become `?`, and on a three-byte table
	 * a four-byte character is written as a numeric HTML entity such as `&#x1f600;`, the form
	 * WordPress core uses for emoji on those tables, so the original character can still be read
	 * back. This runs before hashing, so the stored value is the hashed one.
	 *
	 * Tables in a non-Unicode character set such as `latin1` fail differently: $wpdb lets a
	 * `latin1` row through, and MySQL then stores `?` for every character the column cannot hold
	 * (Cyrillic, Arabic, CJK, emoji), so the stored row no longer matches its hash and verification
	 * reports a broken link. Other such character sets make $wpdb refuse the row, which spills it.
	 * When the connection sends UTF-8, each character the column cannot hold is therefore written
	 * as a numeric entity too. A character set this plugin cannot map is treated as ASCII only.
	 * When the connection uses the table's own character set, bytes reach the column unconverted,
	 * so the value is left alone.
	 *
	 * @param string      $value   Value.
	 * @param string      $field   Column name; a key of WIDTHS also caps the result to its width.
	 * @param string|null $charset Column character set, or null to look it up.
	 * @return string Storable value.
	 */
	public static function fit_value( $value, $field, $charset = null ) {
		$value   = (string) $value;
		$charset = null === $charset ? self::column_charset() : (string) $charset;

		if ( ! mb_check_encoding( $value, 'UTF-8' ) ) {
			$value = mb_scrub( $value, 'UTF-8' );
		}

		if ( in_array( $charset, self::BMP_CHARSETS, true ) ) {
			$value = (string) preg_replace_callback(
				'/[\x{10000}-\x{10FFFF}]/u',
				static function ( $matches ) {
					return sprintf( '&#x%x;', mb_ord( $matches[0], 'UTF-8' ) );
				},
				$value
			);
		} elseif ( '' !== $charset && ! in_array( $charset, self::FULL_UNICODE_CHARSETS, true ) && self::connection_is_utf8() ) {
			$encoding = isset( self::CHARSET_ENCODINGS[ $charset ] ) ? self::CHARSET_ENCODINGS[ $charset ] : 'ASCII';
			$value    = (string) preg_replace_callback(
				'/[^\x00-\x7F]/u',
				static function ( $matches ) use ( $encoding ) {
					$char = $matches[0];

					if ( mb_convert_encoding( mb_convert_encoding( $char, $encoding, 'UTF-8' ), 'UTF-8', $encoding ) === $char ) {
						return $char;
					}

					return sprintf( '&#x%x;', mb_ord( $char, 'UTF-8' ) );
				},
				$value
			);
		}

		if ( isset( self::WIDTHS[ $field ] ) ) {
			$value = mb_substr( $value, 0, self::WIDTHS[ $field ] );
		}

		return $value;
	}

	/**
	 * Tells whether the database connection sends text as UTF-8.
	 *
	 * @return bool True for a utf8, utf8mb3 or utf8mb4 connection.
	 */
	private static function connection_is_utf8() {
		global $wpdb;

		$charset = isset( $wpdb->charset ) ? strtolower( (string) $wpdb->charset ) : '';

		return in_array( $charset, array( 'utf8', 'utf8mb3', 'utf8mb4' ), true );
	}

	/**
	 * Applies fit_value() to every text field of a normalized event.
	 *
	 * @param array  $event   Normalized event.
	 * @param string $charset Column character set.
	 * @return array Event whose values the table stores unchanged.
	 */
	private function fit_event( array $event, $charset ) {
		foreach ( array_keys( self::WIDTHS ) as $field ) {
			$event[ $field ] = self::fit_value( $event[ $field ], $field, $charset );
		}

		if ( is_string( $event['payload'] ) ) {
			$event['payload'] = self::fit_value( $event['payload'], 'payload', $charset );
		}

		return $event;
	}

	/**
	 * Chains and inserts a batch under the write lock.
	 *
	 * @param array[] $events Normalized events in capture order.
	 * @return true|WP_Error True on commit, error on lock timeout or database failure.
	 * @throws RuntimeException When hashing or an insert fails; caught locally to roll back.
	 */
	private function write( array $events ) {
		global $wpdb;

		$locks = $this->acquire_locks( self::lock_names() );

		if ( false === $locks ) {
			return new WP_Error( 'wpat_chain_write_failed', 'Timed out waiting for the audit chain lock.' );
		}

		$suppressed = $wpdb->suppress_errors( true );
		$table      = WPAT_Migrations::events_table();

		$wpdb->query( 'START TRANSACTION' );

		try {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Table name is built from $wpdb->prefix; the audit log is deliberately uncached.
			$tail = $wpdb->get_row( "SELECT id, entry_hash FROM {$table} ORDER BY id DESC LIMIT 1", ARRAY_A );

			$prev_hash = ( is_array( $tail ) && ! empty( $tail['entry_hash'] ) ) ? (string) $tail['entry_hash'] : WPAT_Chain::GENESIS;
			$head      = WPAT_Chain::read_head();
			$count     = ( is_array( $head ) && isset( $head['entry_count'] ) ) ? (int) $head['entry_count'] : 0;
			$last_id   = 0;
			$charset   = self::column_charset();

			foreach ( $events as $event ) {
				$event      = $this->fit_event( $event, $charset );
				$entry_hash = WPAT_Chain::entry_hash( $prev_hash, $event );

				if ( is_wp_error( $entry_hash ) ) {
					throw new RuntimeException( $entry_hash->get_error_message() );
				}

				$row = array_merge(
					$event,
					array(
						'prev_hash'  => $prev_hash,
						'entry_hash' => $entry_hash,
					)
				);

				$inserted = $wpdb->insert(
					$table,
					$row,
					array( '%s', '%d', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' )
				);

				if ( false === $inserted ) {
					throw new RuntimeException( 'Audit event insert failed.' );
				}

				$prev_hash = $entry_hash;
				$last_id   = (int) $wpdb->insert_id;
				++$count;
			}

			WPAT_Chain::write_head( WPAT_Chain::build_head( $last_id, $prev_hash, $count ) );

			$wpdb->query( 'COMMIT' );
		} catch ( Throwable $e ) {
			$wpdb->query( 'ROLLBACK' );
			// The head option participates in the transaction, so its cached copy is now stale.
			wp_cache_delete( 'wpat_chain_head', 'options' );
			$this->release_locks( $locks );
			$wpdb->suppress_errors( $suppressed );

			return new WP_Error( 'wpat_chain_write_failed', $e->getMessage() );
		}

		$this->release_locks( $locks );
		$wpdb->suppress_errors( $suppressed );

		return true;
	}

	/**
	 * Returns the named locks a chain write holds, in the order they are taken.
	 *
	 * MySQL named locks are server-wide, so the name must identify this site's log, not just its
	 * table prefix: two sites in different databases on one server, both using `wp_`, used to
	 * share `wpat_chain_wp_` and queue behind each other's writes. The name now hashes the
	 * database name together with the prefix, which also keeps it under MySQL's 64-character
	 * limit for lock names.
	 *
	 * During an update, a server still running the previous version takes only the old
	 * prefix-only name, so for this release the old name is taken as well, after the new one.
	 * That keeps old and new code from writing the same chain at once while a deploy rolls out.
	 * Once every server runs this version, define `WPAT_LEGACY_CHAIN_LOCK` as false to stop
	 * taking it; a later release drops it.
	 *
	 * @return string[] Lock names.
	 */
	public static function lock_names() {
		global $wpdb;

		$database = defined( 'DB_NAME' ) ? (string) DB_NAME : '';

		if ( '' === $database && isset( $wpdb->dbname ) ) {
			$database = (string) $wpdb->dbname;
		}

		$names = array( 'wpat_chain_' . md5( $database . '.' . $wpdb->prefix ) );

		if ( ! defined( 'WPAT_LEGACY_CHAIN_LOCK' ) || false !== WPAT_LEGACY_CHAIN_LOCK ) {
			$names[] = 'wpat_chain_' . $wpdb->prefix;
		}

		return $names;
	}

	/**
	 * Takes every named lock in order, or none of them.
	 *
	 * @param string[] $names Lock names, in the order to take them.
	 * @return string[]|false The locks now held, or false when one timed out (none are held then).
	 */
	private function acquire_locks( array $names ) {
		$held = array();

		foreach ( $names as $name ) {
			if ( ! $this->acquire_lock( $name ) ) {
				$this->release_locks( $held );

				return false;
			}

			$held[] = $name;
		}

		return $held;
	}

	/**
	 * Releases named locks in the reverse of the order they were taken.
	 *
	 * @param string[] $names Lock names that are held.
	 * @return void
	 */
	private function release_locks( array $names ) {
		foreach ( array_reverse( $names ) as $name ) {
			$this->release_lock( $name );
		}
	}

	/**
	 * Takes the named lock, retrying once before giving up.
	 *
	 * @param string $lock Lock name.
	 * @return bool True when held.
	 */
	private function acquire_lock( $lock ) {
		global $wpdb;

		for ( $attempt = 0; $attempt < 2; $attempt++ ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Named lock, not cacheable.
			$got = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $lock, self::LOCK_TIMEOUT ) );

			if ( '1' === (string) $got ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Releases the named lock.
	 *
	 * @param string $lock Lock name.
	 * @return void
	 */
	private function release_lock( $lock ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Named lock, not cacheable.
		$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
	}

	/**
	 * Writes unchainable events to the error log and counts them.
	 *
	 * The full event, payload included, goes to the log on purpose: at this point it is the only
	 * remaining copy of the record. Payloads went through WPAT_Redactor in normalize(), so no
	 * secret is added to the log by spilling one.
	 *
	 * @param array[] $events  Events that could not be chained.
	 * @param string  $code    Error code.
	 * @param string  $message Error detail for the log.
	 * @return void
	 */
	private function spill( array $events, $code, $message ) {
		foreach ( $events as $event ) {
			wpat_log(
				'flush.spilled',
				array(
					'code'    => $code,
					'message' => $message,
					'event'   => $event,
				)
			);
		}

		self::adjust_dropped( count( $events ) );
	}

	/**
	 * Returns the number of spilled events nobody has acknowledged yet.
	 *
	 * Read straight from the database for the same reason as the sealed head: the counter is
	 * changed by other processes, and a cached copy is exactly the number that is out of date.
	 *
	 * @return int Unacknowledged spilled events.
	 */
	public static function dropped_count() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Cross-process counter; a cached value is the bug.
		$raw = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", self::DROPPED_OPTION ) );

		return max( 0, (int) $raw );
	}

	/**
	 * Marks spilled events as seen, keeping any that were spilled after the caller looked.
	 *
	 * The caller passes the count it displayed, not zero, so spills that land between showing
	 * the notice and pressing the button stay counted instead of being wiped with the rest.
	 *
	 * @param int $seen Number of spilled events the administrator acknowledged.
	 * @return int Unacknowledged events left afterwards.
	 */
	public static function acknowledge_dropped( $seen ) {
		$seen = max( 0, (int) $seen );

		if ( $seen > 0 ) {
			self::adjust_dropped( -$seen );
		}

		return self::dropped_count();
	}

	/**
	 * Atomically adds to the dropped-events counter, never letting it go below zero.
	 *
	 * Spills happen precisely when writers contend for the chain lock, so a get_option() plus
	 * update_option() read-modify-write lost increments: each process added to the value it had
	 * cached and overwrote the others. A single upsert with arithmetic in SQL cannot lose one.
	 *
	 * @param int $delta Amount to add; negative to subtract.
	 * @return void
	 */
	private static function adjust_dropped( $delta ) {
		global $wpdb;

		$delta = (int) $delta;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic counter update; the caches are cleared below.
		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'off')
				ON DUPLICATE KEY UPDATE option_value = CAST( GREATEST( CAST( option_value AS SIGNED ) + %d, 0 ) AS CHAR )",
				self::DROPPED_OPTION,
				(string) max( 0, $delta ),
				$delta
			)
		);

		wp_cache_delete( self::DROPPED_OPTION, 'options' );
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'notoptions', 'options' );
	}
}
