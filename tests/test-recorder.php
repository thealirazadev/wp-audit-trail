<?php
/**
 * Buffering, flush timing, and the spill path.
 *
 * @package WP_Audit_Trail
 */

/**
 * Covers WPAT_Recorder.
 *
 * The recorder commits its own transaction, so these tests cannot rely on the suite rolling the
 * outer transaction back; each one truncates the log itself.
 */
class WPAT_Test_Recorder extends WP_UnitTestCase {

	/**
	 * Empties the log before each test.
	 */
	public function set_up() {
		parent::set_up();

		global $wpdb;

		WPAT_Recorder::instance()->flush();

		$table = WPAT_Migrations::events_table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Test fixture reset.
		$wpdb->query( "TRUNCATE TABLE {$table}" );
		delete_option( 'wpat_chain_head' );
		update_option( 'wpat_dropped_events', 0, false );
	}

	/**
	 * Builds a minimal event.
	 *
	 * @param string $type     Event type.
	 * @param int    $severity Severity.
	 * @return array Event.
	 */
	private function event( $type, $severity ) {
		return array(
			'event_type'  => $type,
			'severity'    => $severity,
			'actor_id'    => 7,
			'actor_login' => 'tester',
			'object_type' => 'user',
			'object_id'   => '7',
			'summary'     => $type,
		);
	}

	/**
	 * Reads every row in chain order.
	 *
	 * @return array[] Rows.
	 */
	private function rows() {
		global $wpdb;

		$table = WPAT_Migrations::events_table();

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Test assertion read.
		return $wpdb->get_results( "SELECT * FROM {$table} ORDER BY id ASC", ARRAY_A );
	}

	/**
	 * Info events cost no queries until the buffer is flushed.
	 */
	public function test_info_events_are_buffered_until_flush() {
		WPAT_Recorder::instance()->record( $this->event( 'auth.login', 1 ) );
		WPAT_Recorder::instance()->record( $this->event( 'auth.logout', 1 ) );

		$this->assertCount( 0, $this->rows() );

		WPAT_Recorder::instance()->flush();

		$rows = $this->rows();
		$this->assertCount( 2, $rows );
		$this->assertSame( 'auth.login', $rows[0]['event_type'] );
		$this->assertSame( 'auth.logout', $rows[1]['event_type'] );
	}

	/**
	 * A warning flushes the whole buffer at capture time, in capture order.
	 */
	public function test_warning_flushes_the_buffer_immediately() {
		WPAT_Recorder::instance()->record( $this->event( 'auth.login', 1 ) );
		WPAT_Recorder::instance()->record( $this->event( 'auth.login_failed', 3 ) );

		$rows = $this->rows();
		$this->assertCount( 2, $rows );
		$this->assertSame( 'auth.login', $rows[0]['event_type'] );
		$this->assertSame( 'auth.login_failed', $rows[1]['event_type'] );
	}

	/**
	 * Rows link to each other and the hashes recompute independently.
	 */
	public function test_rows_are_chained_and_sealed() {
		for ( $i = 0; $i < 3; $i++ ) {
			WPAT_Recorder::instance()->record( $this->event( 'auth.login', 1 ) );
		}

		WPAT_Recorder::instance()->flush();

		$rows = $this->rows();
		$prev = WPAT_Chain::GENESIS;

		foreach ( $rows as $row ) {
			$this->assertSame( $prev, $row['prev_hash'] );
			$this->assertSame( hash( 'sha256', $prev . '|' . WPAT_Chain::canonical_json( $row ) ), $row['entry_hash'] );
			$prev = $row['entry_hash'];
		}

		$head = WPAT_Chain::read_head();
		$this->assertTrue( WPAT_Chain::verify_head( $head ) );
		$this->assertSame( 3, $head['entry_count'] );
		$this->assertSame( (int) $rows[2]['id'], $head['last_id'] );
		$this->assertSame( $rows[2]['entry_hash'], $head['last_hash'] );
	}

	/**
	 * Values longer than their column are truncated rather than rejected by the database.
	 */
	public function test_long_values_are_capped() {
		$event                 = $this->event( 'auth.login_failed', 3 );
		$event['object_label'] = str_repeat( 'x', 400 );
		$event['summary']      = str_repeat( 'y', 400 );

		WPAT_Recorder::instance()->record( $event );

		$rows = $this->rows();
		$this->assertCount( 1, $rows );
		$this->assertSame( 255, strlen( $rows[0]['object_label'] ) );
		$this->assertSame( 255, strlen( $rows[0]['summary'] ) );
	}

	/**
	 * Multibyte values are capped by characters, matching the VARCHAR width, and still verify.
	 */
	public function test_multibyte_values_are_capped_by_characters() {
		$event                 = $this->event( 'auth.login_failed', 3 );
		$event['object_label'] = str_repeat( "\u{00e9}", 300 );

		WPAT_Recorder::instance()->record( $event );

		$rows = $this->rows();
		$this->assertCount( 1, $rows );
		$this->assertSame( 255, mb_strlen( $rows[0]['object_label'] ) );
		$this->assertSame( 510, strlen( $rows[0]['object_label'] ) );
		$this->assertSame( hash( 'sha256', WPAT_Chain::GENESIS . '|' . WPAT_Chain::canonical_json( $rows[0] ) ), $rows[0]['entry_hash'] );
	}

	/**
	 * Secret-looking payload values are masked before they are chained.
	 */
	public function test_payload_secrets_are_redacted_before_chaining() {
		$event            = $this->event( 'user.updated', 3 );
		$event['payload'] = array(
			'changed' => array(
				'user_pass'  => 'hunter2',
				'user_email' => 'b@example.com',
			),
		);

		WPAT_Recorder::instance()->record( $event );

		$rows    = $this->rows();
		$payload = json_decode( $rows[0]['payload'], true );

		$this->assertStringNotContainsString( 'hunter2', $rows[0]['payload'] );
		$this->assertSame( WPAT_Redactor::MASK, $payload['changed']['user_pass'] );
		$this->assertSame( 'b@example.com', $payload['changed']['user_email'] );
	}

	/**
	 * A pre-encoded JSON payload is redacted too, and left byte-identical when nothing matches.
	 */
	public function test_string_payloads_are_redacted() {
		$secret            = $this->event( 'auth.login_failed', 3 );
		$secret['payload'] = '{"username":"bob","password":"hunter2"}';
		$plain             = $this->event( 'auth.login_failed', 3 );
		$plain['payload']  = '{"username":"bob"}';

		WPAT_Recorder::instance()->record( $secret );
		WPAT_Recorder::instance()->record( $plain );

		$rows = $this->rows();
		$this->assertStringNotContainsString( 'hunter2', $rows[0]['payload'] );
		$this->assertSame( '{"username":"bob"}', $rows[1]['payload'] );
	}

	/**
	 * An event without a type never reaches the chain.
	 */
	public function test_invalid_events_are_not_chained() {
		WPAT_Recorder::instance()->record( array( 'severity' => 3 ) );

		$this->assertCount( 0, $this->rows() );
	}

	/**
	 * A missing table spills the event and increments the dropped counter instead of fataling.
	 */
	public function test_missing_table_spills_instead_of_fataling() {
		global $wpdb;

		$table = WPAT_Migrations::events_table();

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Simulating an unwritable log.
		$wpdb->query( "RENAME TABLE {$table} TO {$table}_hidden" );

		WPAT_Recorder::instance()->record( $this->event( 'auth.login_failed', 3 ) );

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Restoring the log.
		$wpdb->query( "RENAME TABLE {$table}_hidden TO {$table}" );

		$this->assertSame( 1, (int) get_option( 'wpat_dropped_events' ) );
		$this->assertCount( 0, $this->rows() );
	}

	/**
	 * Lock names a chain write takes: the database-specific one, and the old prefix-only one.
	 *
	 * @return array[] Cases of ( lock name ).
	 */
	public function data_chain_locks() {
		global $wpdb;

		return array(
			'database and prefix lock' => array( 'wpat_chain_' . md5( DB_NAME . '.' . $wpdb->prefix ) ),
			'legacy prefix-only lock'  => array( 'wpat_chain_' . $wpdb->prefix ),
		);
	}

	/**
	 * The lock name includes the database, so sites sharing a server and a prefix can be told
	 * apart, and the old name is still taken so a server on the previous version cannot write the
	 * same chain mid-update.
	 */
	public function test_lock_names_include_the_database_and_keep_the_legacy_name() {
		global $wpdb;

		$this->assertSame(
			array( 'wpat_chain_' . md5( DB_NAME . '.' . $wpdb->prefix ), 'wpat_chain_' . $wpdb->prefix ),
			WPAT_Recorder::lock_names()
		);
	}

	/**
	 * A lock held by another connection makes the recorder spill rather than fork the chain.
	 *
	 * @dataProvider data_chain_locks
	 *
	 * @param string $lock Lock the other connection holds.
	 */
	public function test_lock_contention_spills( $lock ) {
		$holder = new wpdb( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST );
		$got    = $holder->get_var( $holder->prepare( 'SELECT GET_LOCK(%s, %d)', $lock, 5 ) );

		$this->assertSame( '1', (string) $got );

		WPAT_Recorder::instance()->record( $this->event( 'auth.login_failed', 3 ) );

		$holder->get_var( $holder->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );

		$this->assertCount( 0, $this->rows() );
		$this->assertSame( 1, (int) get_option( 'wpat_dropped_events' ) );
	}

	/**
	 * Time inputs that MySQL would reformat on insert, and the UTC value that must be stored.
	 *
	 * @return array[] Cases of ( input, expected stored value ).
	 */
	public function data_occurred_at_inputs() {
		return array(
			'exact UTC string'       => array( '2026-01-01 10:00:00', '2026-01-01 10:00:00' ),
			'ISO 8601 with Z'        => array( '2026-01-01T10:00:00Z', '2026-01-01 10:00:00' ),
			'ISO 8601 with offset'   => array( '2026-01-01T12:30:00+02:00', '2026-01-01 10:30:00' ),
			'missing seconds'        => array( '2026-01-01 10:00', '2026-01-01 10:00:00' ),
			'unix timestamp int'     => array( 1700000000, '2023-11-14 22:13:20' ),
			'unix timestamp string'  => array( '1700000000', '2023-11-14 22:13:20' ),
			'DateTime in another tz' => array( new DateTimeImmutable( '2026-06-01 09:00:00', new DateTimeZone( 'Asia/Karachi' ) ), '2026-06-01 04:00:00' ),
		);
	}

	/**
	 * Every accepted time is stored exactly as it was hashed, so the chain still verifies.
	 *
	 * Before normalization these were chained as given and stored reformatted by MySQL, which
	 * made an untouched chain fail verification forever.
	 *
	 * @dataProvider data_occurred_at_inputs
	 *
	 * @param mixed  $input    occurred_at passed by the listener.
	 * @param string $expected Value the column must hold.
	 */
	public function test_occurred_at_is_stored_as_hashed( $input, $expected ) {
		$event                = $this->event( 'auth.login', 1 );
		$event['occurred_at'] = $input;

		WPAT_Recorder::instance()->record( $event );
		WPAT_Recorder::instance()->flush();

		$rows = $this->rows();

		$this->assertCount( 1, $rows );
		$this->assertSame( $expected, $rows[0]['occurred_at'] );
		$this->assertTrue( ( new WPAT_Verifier() )->run()['passed'] );
	}

	/**
	 * A time that cannot be stored faithfully is replaced by the current time, not dropped.
	 *
	 * @return array[] Cases of ( input ).
	 */
	public function data_unusable_occurred_at_inputs() {
		return array(
			'rolled-over date' => array( '2026-02-30 10:00:00' ),
			'garbage'          => array( 'not a date' ),
			'year below range' => array( '0999-12-31 23:59:59' ),
			'float'            => array( 1700000000.5 ),
		);
	}

	/**
	 * Unusable times fall back to now and the chain still verifies.
	 *
	 * @dataProvider data_unusable_occurred_at_inputs
	 *
	 * @param mixed $input occurred_at passed by the listener.
	 */
	public function test_unusable_occurred_at_falls_back_to_now( $input ) {
		$event                = $this->event( 'auth.login', 1 );
		$event['occurred_at'] = $input;
		$before               = time();

		WPAT_Recorder::instance()->record( $event );
		WPAT_Recorder::instance()->flush();

		$rows = $this->rows();

		$this->assertCount( 1, $rows );
		$this->assertMatchesRegularExpression( '/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', $rows[0]['occurred_at'] );
		$this->assertGreaterThanOrEqual( $before - 1, strtotime( $rows[0]['occurred_at'] . ' UTC' ) );
		$this->assertTrue( ( new WPAT_Verifier() )->run()['passed'] );
	}

	/**
	 * Out-of-range severities are clamped to the catalog scale instead of by the column.
	 */
	public function test_out_of_range_severity_is_clamped_before_hashing() {
		WPAT_Recorder::instance()->record( $this->event( 'probe.high', 300 ) );
		WPAT_Recorder::instance()->record( $this->event( 'probe.low', -1 ) );
		WPAT_Recorder::instance()->record( $this->event( 'probe.string', '2' ) );
		WPAT_Recorder::instance()->flush();

		$rows = $this->rows();

		$this->assertCount( 3, $rows );
		$this->assertSame( '4', $rows[0]['severity'] );
		$this->assertSame( '1', $rows[1]['severity'] );
		$this->assertSame( '2', $rows[2]['severity'] );
		$this->assertTrue( ( new WPAT_Verifier() )->run()['passed'] );
	}

	/**
	 * A clamped severity that reaches the warning threshold still flushes at capture time.
	 */
	public function test_clamped_severity_still_triggers_sync_flush() {
		WPAT_Recorder::instance()->record( $this->event( 'probe.high', 9 ) );

		$this->assertCount( 1, $this->rows() );
	}

	/**
	 * A non-numeric severity is invalid input, like a missing one.
	 */
	public function test_non_numeric_severity_is_not_chained() {
		WPAT_Recorder::instance()->record( $this->event( 'probe.bad', 'critical' ) );
		WPAT_Recorder::instance()->flush();

		$this->assertCount( 0, $this->rows() );
	}

	/**
	 * A negative actor id is stored as the anonymous actor rather than wrapped by the column.
	 */
	public function test_negative_actor_id_is_stored_as_anonymous() {
		$event             = $this->event( 'auth.login', 1 );
		$event['actor_id'] = -5;

		WPAT_Recorder::instance()->record( $event );
		WPAT_Recorder::instance()->flush();

		$rows = $this->rows();

		$this->assertSame( '0', $rows[0]['actor_id'] );
		$this->assertTrue( ( new WPAT_Verifier() )->run()['passed'] );
	}

	/**
	 * Reports the log's columns as three-byte utf8, the way an older install's table is.
	 *
	 * $wpdb->insert() reads the same filtered value, so it refuses four-byte characters exactly
	 * as it would on a real utf8mb3 table.
	 *
	 * @param string|null $charset Charset found so far.
	 * @param string      $table   Table name.
	 * @return string|null Charset.
	 */
	public function utf8mb3_log( $charset, $table ) {
		return WPAT_Migrations::events_table() === $table ? 'utf8' : $charset;
	}

	/**
	 * An emoji in the user agent or the typed name is chained on a utf8mb3 table, not spilled.
	 *
	 * Before values were fitted to the column charset, $wpdb refused the row and the failed
	 * login only reached the error log, so anyone could keep their attempts out of the chain.
	 */
	public function test_four_byte_characters_are_chained_on_a_utf8mb3_table() {
		add_filter( 'pre_get_col_charset', array( $this, 'utf8mb3_log' ), 10, 2 );

		$saved_ua                   = isset( $_SERVER['HTTP_USER_AGENT'] ) ? $_SERVER['HTTP_USER_AGENT'] : null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Saved verbatim and restored below.
		$_SERVER['HTTP_USER_AGENT'] = "Mozilla/5.0 \u{1F600}";

		$event                 = $this->event( 'auth.login_failed', 3 );
		$event['object_id']    = "bob\u{1F525}";
		$event['object_label'] = "bob\u{1F525}";
		$event['payload']      = "{\"username\":\"bob\u{1F525}\"}";

		WPAT_Recorder::instance()->record( $event );

		if ( null === $saved_ua ) {
			unset( $_SERVER['HTTP_USER_AGENT'] );
		} else {
			$_SERVER['HTTP_USER_AGENT'] = $saved_ua;
		}

		$rows = $this->rows();

		$this->assertCount( 1, $rows );
		$this->assertSame( 0, WPAT_Recorder::dropped_count() );
		$this->assertSame( 'Mozilla/5.0 &#x1f600;', $rows[0]['actor_ua'] );
		$this->assertSame( 'bob&#x1f525;', $rows[0]['object_id'] );
		$this->assertSame( '{"username":"bob&#x1f525;"}', $rows[0]['payload'] );
		$this->assertTrue( ( new WPAT_Verifier() )->run()['passed'] );
	}

	/**
	 * Reports the log's columns as latin1, the way a table created on an old server can be.
	 *
	 * $wpdb lets any bytes through to a latin1 column, so on a real latin1 table MySQL would store
	 * `?` for every character outside Windows-1252 and the row would no longer match its hash.
	 *
	 * @param string|null $charset Charset found so far.
	 * @param string      $table   Table name.
	 * @return string|null Charset.
	 */
	public function latin1_log( $charset, $table ) {
		return WPAT_Migrations::events_table() === $table ? 'latin1' : $charset;
	}

	/**
	 * Text a latin1 table cannot hold is chained as numeric entities, and Latin-1 text as it is,
	 * so the stored row is the hashed one and the chain verifies.
	 */
	public function test_text_outside_latin1_is_chained_as_entities_on_a_latin1_table() {
		global $wpdb;

		if ( ! in_array( strtolower( (string) $wpdb->charset ), array( 'utf8', 'utf8mb3', 'utf8mb4' ), true ) ) {
			$this->markTestSkipped( 'Needs a UTF-8 database connection.' );
		}

		add_filter( 'pre_get_col_charset', array( $this, 'latin1_log' ), 10, 2 );

		$event                 = $this->event( 'auth.login_failed', 3 );
		$event['object_id']    = "Мария\u{1F525}";
		$event['object_label'] = 'José';
		$event['payload']      = '{"username":"Мария"}';

		WPAT_Recorder::instance()->record( $event );

		$rows = $this->rows();

		$this->assertCount( 1, $rows );
		$this->assertSame( 0, WPAT_Recorder::dropped_count() );
		$this->assertSame( '&#x41c;&#x430;&#x440;&#x438;&#x44f;&#x1f525;', $rows[0]['object_id'] );
		$this->assertSame( 'José', $rows[0]['object_label'] );
		$this->assertSame( '{"username":"&#x41c;&#x430;&#x440;&#x438;&#x44f;"}', $rows[0]['payload'] );
		$this->assertTrue( ( new WPAT_Verifier() )->run()['passed'] );
	}

	/**
	 * Characters a single-byte character set can hold are kept, the rest become entities.
	 */
	public function test_single_byte_charsets_keep_only_what_they_can_hold() {
		$this->assertSame( 'Łódź &#x416;', WPAT_Recorder::fit_value( 'Łódź Ж', 'summary', 'latin2' ) );
		$this->assertSame( 'Мария', WPAT_Recorder::fit_value( 'Мария', 'summary', 'cp1251' ) );
		$this->assertSame( 'caf&#xe9;', WPAT_Recorder::fit_value( 'café', 'summary', 'ascii' ) );
	}

	/**
	 * Four-byte characters are kept as they are on a utf8mb4 table.
	 */
	public function test_four_byte_characters_are_kept_on_a_utf8mb4_table() {
		$this->assertSame( "bob\u{1F525}", WPAT_Recorder::fit_value( "bob\u{1F525}", 'object_id', 'utf8mb4' ) );
	}

	/**
	 * A pre-encoded payload with bytes that are not UTF-8 is scrubbed before hashing, so it is
	 * stored and still verifies instead of being refused by $wpdb.
	 */
	public function test_invalid_utf8_payload_is_scrubbed_before_hashing() {
		$event            = $this->event( 'auth.login_failed', 3 );
		$event['payload'] = "{\"username\":\"bad \xC3\x28\"}";

		WPAT_Recorder::instance()->record( $event );

		$rows = $this->rows();

		$this->assertCount( 1, $rows );
		$this->assertSame( '{"username":"bad ?("}', $rows[0]['payload'] );
		$this->assertTrue( ( new WPAT_Verifier() )->run()['passed'] );
	}

	/**
	 * A four-byte character expanded to an entity is still capped to the column width.
	 */
	public function test_fitted_values_are_capped_to_the_column_width() {
		$fitted = WPAT_Recorder::fit_value( str_repeat( "\u{1F600}", 100 ), 'object_label', 'utf8' );

		$this->assertSame( 255, mb_strlen( $fitted ) );
		$this->assertStringStartsWith( '&#x1f600;&#x1f600;', $fitted );
	}
	/**
	 * Lets the next test start from a request that has not reached shutdown.
	 */
	public function tear_down() {
		$shut_down = new ReflectionProperty( 'WPAT_Recorder', 'shut_down' );
		$shut_down->setAccessible( true );
		$shut_down->setValue( WPAT_Recorder::instance(), false );

		parent::tear_down();
	}

	/**
	 * An event recorded by an option hook while a batch is being written is chained by the same
	 * flush, instead of sitting in the buffer for a flush that never comes.
	 */
	public function test_events_recorded_during_a_flush_are_chained_by_it() {
		$recorded = false;
		$callback = function ( $option ) use ( &$recorded ) {
			if ( 'wpat_chain_head' === $option && ! $recorded ) {
				$recorded = true;
				WPAT_Recorder::instance()->record( $this->event( 'option.updated', 1 ) );
			}
		};

		add_action( 'added_option', $callback );
		add_action( 'updated_option', $callback );

		WPAT_Recorder::instance()->record( $this->event( 'auth.login_failed', 3 ) );

		remove_action( 'added_option', $callback );
		remove_action( 'updated_option', $callback );

		$rows = $this->rows();

		$this->assertCount( 2, $rows );
		$this->assertSame( 'option.updated', $rows[1]['event_type'] );
		$this->assertSame( 2, WPAT_Chain::read_head()['entry_count'] );
		$this->assertTrue( ( new WPAT_Verifier() )->run()['passed'] );
	}

	/**
	 * A hook that records on every head write cannot keep a flush running forever: after the
	 * last allowed batch the rest is spilled and counted.
	 */
	public function test_a_recording_loop_is_cut_off_and_spilled() {
		$callback = function ( $option ) {
			if ( 'wpat_chain_head' === $option ) {
				WPAT_Recorder::instance()->record( $this->event( 'option.updated', 1 ) );
			}
		};

		add_action( 'added_option', $callback );
		add_action( 'updated_option', $callback );

		WPAT_Recorder::instance()->record( $this->event( 'auth.login_failed', 3 ) );

		remove_action( 'added_option', $callback );
		remove_action( 'updated_option', $callback );

		$this->assertCount( WPAT_Recorder::MAX_FLUSH_PASSES, $this->rows() );
		$this->assertSame( 1, WPAT_Recorder::dropped_count() );
		$this->assertTrue( ( new WPAT_Verifier() )->run()['passed'] );
	}

	/**
	 * Once the shutdown flush has run, a low severity event is written straight away, because no
	 * later flush would pick it up from the buffer.
	 */
	public function test_events_after_the_shutdown_flush_are_written_at_once() {
		WPAT_Recorder::instance()->record( $this->event( 'auth.login', 1 ) );
		WPAT_Recorder::instance()->shutdown();

		$this->assertCount( 1, $this->rows() );

		WPAT_Recorder::instance()->record( $this->event( 'auth.logout', 1 ) );

		$rows = $this->rows();

		$this->assertCount( 2, $rows );
		$this->assertSame( 'auth.logout', $rows[1]['event_type'] );
	}
}
