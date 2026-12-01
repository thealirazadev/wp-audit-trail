<?php
/**
 * Streaming export and `wp audit export`.
 *
 * @package WP_Audit_Trail
 */

// phpcs:disable WordPress.WP.AlternativeFunctions -- The exporter streams to handles; the tests read them back the same way, which WP_Filesystem cannot.

/**
 * Covers WPAT_Exporter and WPAT_Cli::export().
 */
class WPAT_Test_Exporter extends WP_UnitTestCase {

	/**
	 * Messages written to error output.
	 *
	 * @var string[]
	 */
	private $err = array();

	/**
	 * Messages written to the status channel.
	 *
	 * @var string[]
	 */
	private $notes = array();

	/**
	 * Files to delete after the test.
	 *
	 * @var string[]
	 */
	private $files = array();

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

		$this->err   = array();
		$this->notes = array();
	}

	/**
	 * Removes files written by a test.
	 */
	public function tear_down() {
		foreach ( $this->files as $file ) {
			if ( file_exists( $file ) ) {
				wp_delete_file( $file );
			}
		}

		$this->files = array();

		parent::tear_down();
	}

	/**
	 * Records one event and flushes it.
	 *
	 * @param array $fields Fields over the defaults.
	 * @return void
	 */
	private function add( array $fields ) {
		WPAT_Recorder::instance()->record(
			array_merge(
				array(
					'event_type'  => 'auth.login',
					'severity'    => 1,
					'actor_id'    => 7,
					'actor_login' => 'tester',
					'object_type' => 'user',
					'object_id'   => '7',
					'summary'     => 'tester logged in',
				),
				$fields
			)
		);
		WPAT_Recorder::instance()->flush();
	}

	/**
	 * Writes many events in one flush.
	 *
	 * @param int $count How many.
	 * @return void
	 */
	private function seed( $count ) {
		for ( $i = 0; $i < $count; $i++ ) {
			WPAT_Recorder::instance()->record(
				array(
					'event_type'  => 0 === $i % 2 ? 'auth.login' : 'auth.logout',
					'severity'    => 1,
					'actor_id'    => 7,
					'actor_login' => 'tester',
					'object_id'   => (string) $i,
					'summary'     => 'seeded event ' . $i,
				)
			);
		}

		WPAT_Recorder::instance()->flush();
	}

	/**
	 * Runs an export into memory.
	 *
	 * @param string $format  csv or json.
	 * @param array  $filters Raw filters.
	 * @return string Output.
	 */
	private function export( $format, array $filters = array() ) {
		$parsed = WPAT_Exporter::parse_filters( $filters );

		$this->assertIsArray( $parsed );

		$stream   = fopen( 'php://memory', 'w+b' );
		$exporter = new WPAT_Exporter( $parsed );
		$result   = 'json' === $format ? $exporter->write_json( $stream ) : $exporter->write_csv( $stream );

		$this->assertIsInt( $result );

		rewind( $stream );
		$output = (string) stream_get_contents( $stream );
		fclose( $stream );

		return $output;
	}

	/**
	 * Parses CSV output into rows keyed by header.
	 *
	 * @param string $csv CSV text.
	 * @return array[] Rows.
	 */
	private function parse_csv( $csv ) {
		$lines  = array();
		$stream = fopen( 'php://memory', 'w+b' );
		fwrite( $stream, $csv );
		rewind( $stream );

		$header = fgetcsv( $stream, 0, ',', '"', '' );

		while ( false !== ( $cells = fgetcsv( $stream, 0, ',', '"', '' ) ) ) { // phpcs:ignore Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition -- Standard read loop.
			$lines[] = array_combine( $header, $cells );
		}

		fclose( $stream );

		return $lines;
	}

	/**
	 * Builds a CLI handler wired to the capture buffers.
	 *
	 * @return WPAT_Cli Handler.
	 */
	private function cli() {
		return new WPAT_Cli(
			static function () {},
			function ( $message ) {
				$this->err[] = $message;
			},
			function ( $message ) {
				$this->notes[] = $message;
			}
		);
	}

	/**
	 * CSV has the documented header and every row in chain order with its hashes.
	 */
	public function test_csv_has_the_contract_header_and_rows_in_chain_order() {
		$this->add( array( 'summary' => 'first' ) );
		$this->add(
			array(
				'event_type' => 'auth.login_failed',
				'severity'   => 3,
				'summary'    => 'second',
				'payload'    => array( 'username' => 'bob' ),
			)
		);

		$csv  = $this->export( 'csv' );
		$rows = $this->parse_csv( $csv );

		$this->assertSame( implode( ',', WPAT_Exporter::COLUMNS ), strtok( $csv, "\n" ) );
		$this->assertCount( 2, $rows );
		$this->assertSame( 'first', $rows[0]['summary'] );
		$this->assertSame( '', $rows[0]['payload'] );
		$this->assertSame( '{"username":"bob"}', $rows[1]['payload'] );
		$this->assertSame( $rows[0]['entry_hash'], $rows[1]['prev_hash'] );
		$this->assertSame( WPAT_Chain::GENESIS, $rows[0]['prev_hash'] );
	}

	/**
	 * Formula-looking cells are prefixed, and dropping one leading quote restores them exactly.
	 */
	public function test_csv_neutralizes_formulas_reversibly() {
		$values = array( '=HYPERLINK("http://evil.example")', '+1', '-2', '@SUM(A1)', "'quoted", 'plain' );

		foreach ( $values as $value ) {
			$this->add( array( 'summary' => $value ) );
		}

		$rows = $this->parse_csv( $this->export( 'csv' ) );

		$this->assertSame( "'=HYPERLINK(\"http://evil.example\")", $rows[0]['summary'] );
		$this->assertSame( "''quoted", $rows[4]['summary'] );
		$this->assertSame( 'plain', $rows[5]['summary'] );

		foreach ( $values as $i => $value ) {
			$cell     = $rows[ $i ]['summary'];
			$restored = ( '' !== $cell && "'" === $cell[0] ) ? substr( $cell, 1 ) : $cell;

			$this->assertSame( $value, $restored );
		}
	}

	/**
	 * JSON rows keep integer types and the exact payload, so they re-hash offline.
	 */
	public function test_json_rows_rehash_to_their_entry_hash() {
		$this->add( array( 'summary' => 'one' ) );
		$this->add(
			array(
				'summary' => 'two',
				'payload' => array(
					'path'  => 'plugins/x/y.php',
					'emoji' => "caf\u{e9}",
				),
			)
		);
		$this->add( array( 'summary' => '=not a formula in json' ) );

		$rows = json_decode( $this->export( 'json' ), true );

		$this->assertIsArray( $rows );
		$this->assertCount( 3, $rows );
		$this->assertIsInt( $rows[0]['id'] );
		$this->assertIsInt( $rows[0]['severity'] );
		$this->assertIsInt( $rows[0]['actor_id'] );
		$this->assertNull( $rows[0]['payload'] );
		$this->assertSame( '=not a formula in json', $rows[2]['summary'] );

		$prev = WPAT_Chain::GENESIS;

		foreach ( $rows as $row ) {
			$this->assertSame( $prev, $row['prev_hash'] );
			$this->assertSame( $row['entry_hash'], hash( 'sha256', $prev . '|' . WPAT_Chain::canonical_json( $row ) ) );
			$prev = $row['entry_hash'];
		}
	}

	/**
	 * An empty log still produces a well-formed document.
	 */
	public function test_empty_log_exports_header_or_empty_array() {
		$this->assertSame( implode( ',', WPAT_Exporter::COLUMNS ) . "\n", $this->export( 'csv' ) );
		$this->assertSame( array(), json_decode( $this->export( 'json' ), true ) );
	}

	/**
	 * Type, severity, and date filters combine; after is inclusive and before exclusive.
	 */
	public function test_filters_combine() {
		$this->add(
			array(
				'occurred_at' => '2026-06-30 23:59:59',
				'event_type'  => 'auth.login_failed',
				'severity'    => 3,
				'summary'     => 'june',
			)
		);
		$this->add(
			array(
				'occurred_at' => '2026-07-01 00:00:00',
				'event_type'  => 'auth.login_failed',
				'severity'    => 3,
				'summary'     => 'july start',
			)
		);
		$this->add(
			array(
				'occurred_at' => '2026-07-15 12:00:00',
				'event_type'  => 'auth.login',
				'severity'    => 1,
				'summary'     => 'july info',
			)
		);
		$this->add(
			array(
				'occurred_at' => '2026-07-20 12:00:00',
				'event_type'  => 'auth.logout',
				'severity'    => 3,
				'summary'     => 'july warning logout',
			)
		);
		$this->add(
			array(
				'occurred_at' => '2026-08-01 00:00:00',
				'event_type'  => 'auth.login_failed',
				'severity'    => 3,
				'summary'     => 'august',
			)
		);

		$july = $this->parse_csv(
			$this->export(
				'csv',
				array(
					'after'  => '2026-07-01',
					'before' => '2026-08-01',
				)
			)
		);
		$this->assertSame( array( 'july start', 'july info', 'july warning logout' ), array_column( $july, 'summary' ) );

		$warnings = $this->parse_csv(
			$this->export(
				'csv',
				array(
					'after'    => '2026-07-01',
					'before'   => '2026-08-01',
					'severity' => '3',
				)
			)
		);
		$this->assertSame( array( 'july start', 'july warning logout' ), array_column( $warnings, 'summary' ) );

		$types = $this->parse_csv( $this->export( 'csv', array( 'type' => 'auth.login_failed, auth.logout' ) ) );
		$this->assertSame( array( 'june', 'july start', 'july warning logout', 'august' ), array_column( $types, 'summary' ) );
	}

	/**
	 * Filtered rows spread across several batches are each exported once, in order.
	 */
	public function test_batches_are_exact_across_the_boundary() {
		$this->seed( WPAT_Exporter::BATCH * 2 + 3 );

		$all = json_decode( $this->export( 'json' ), true );
		$this->assertCount( WPAT_Exporter::BATCH * 2 + 3, $all );

		$ids = array_column( $all, 'id' );
		$this->assertSame( $ids, array_values( array_unique( $ids ) ) );
		$sorted = $ids;
		sort( $sorted );
		$this->assertSame( $sorted, $ids );

		$logouts = json_decode( $this->export( 'json', array( 'type' => 'auth.logout' ) ), true );
		$this->assertCount( WPAT_Exporter::BATCH + 1, $logouts );
	}

	/**
	 * Rows written while an export runs are not part of its slice.
	 */
	public function test_rows_written_during_an_export_are_left_out() {
		$this->seed( WPAT_Exporter::BATCH + 5 );

		$exporter = new WPAT_Exporter( WPAT_Exporter::parse_filters( array() ) );
		$batches  = 0;
		$total    = $exporter->each_batch(
			function ( array $rows ) use ( &$batches ) {
				unset( $rows );

				if ( 0 === $batches++ ) {
					$this->add( array( 'summary' => 'written mid-export' ) );
				}
			}
		);

		$this->assertSame( WPAT_Exporter::BATCH + 5, $total );
		$this->assertSame( 2, $batches );
	}

	/**
	 * Invalid filters name the field and are rejected.
	 *
	 * @return array[] Cases of ( raw filters, expected message fragment ).
	 */
	public function data_invalid_filters() {
		return array(
			'bad after'         => array( array( 'after' => 'yesterday' ), '--after' ),
			'rolled-over date'  => array( array( 'before' => '2026-02-30' ), '--before' ),
			'after not before'  => array(
				array(
					'after'  => '2026-07-02',
					'before' => '2026-07-01',
				),
				'--before',
			),
			'injection in type' => array( array( 'type' => "auth.login') OR 1=1 -- " ), '--type' ),
			'severity range'    => array( array( 'severity' => '5' ), '--severity' ),
			'severity text'     => array( array( 'severity' => 'high' ), '--severity' ),
		);
	}

	/**
	 * Filter validation rejects bad input with wpat_invalid_input.
	 *
	 * @dataProvider data_invalid_filters
	 *
	 * @param array  $raw      Raw filters.
	 * @param string $fragment Expected message fragment.
	 */
	public function test_invalid_filters_are_rejected( array $raw, $fragment ) {
		$result = WPAT_Exporter::parse_filters( $raw );

		$this->assertWPError( $result );
		$this->assertSame( 'wpat_invalid_input', $result->get_error_code() );
		$this->assertStringContainsString( $fragment, $result->get_error_message() );
	}

	/**
	 * The CLI writes to the given stream, and the count goes to the status channel only.
	 */
	public function test_cli_streams_data_and_reports_count_separately() {
		$this->add( array( 'summary' => 'one' ) );
		$this->add( array( 'summary' => 'two' ) );

		$stream = fopen( 'php://memory', 'w+b' );
		$code   = $this->cli()->export( array(), array( 'format' => 'json' ), $stream );

		rewind( $stream );
		$rows = json_decode( (string) stream_get_contents( $stream ), true );
		fclose( $stream );

		$this->assertSame( 0, $code );
		$this->assertCount( 2, $rows );
		$this->assertSame( array( 'Exported 2 rows.' ), $this->notes );
		$this->assertSame( array(), $this->err );
	}

	/**
	 * --output writes the file and names it in the summary.
	 */
	public function test_cli_output_writes_a_file() {
		$this->add( array( 'summary' => 'to disk' ) );

		$path          = wp_tempnam( 'wpat-export' );
		$this->files[] = $path;

		$code = $this->cli()->export( array(), array( 'output' => $path ) );

		$this->assertSame( 0, $code );
		$this->assertSame( array( 'Exported 1 rows to ' . $path ), $this->notes );
		$this->assertCount( 1, $this->parse_csv( (string) file_get_contents( $path ) ) );
	}

	/**
	 * A file the export creates is readable by its owner only, and the process umask is restored.
	 */
	public function test_cli_output_creates_an_owner_only_file() {
		$this->add( array( 'summary' => 'private' ) );

		$path          = trailingslashit( get_temp_dir() ) . 'wpat-export-perm-' . wp_generate_password( 8, false ) . '.csv';
		$this->files[] = $path;
		$umask         = umask();

		$this->assertFileDoesNotExist( $path );
		$this->assertSame( 0, $this->cli()->export( array(), array( 'output' => $path ) ) );

		clearstatcache();
		$this->assertSame( '0600', substr( sprintf( '%o', fileperms( $path ) ), -4 ) );
		$this->assertSame( $umask, umask() );
	}

	/**
	 * Usage errors exit 2 and write nothing at all.
	 */
	public function test_cli_usage_errors_write_nothing() {
		$this->add( array( 'summary' => 'present' ) );

		$path = trailingslashit( get_temp_dir() ) . 'wpat-export-never-' . wp_generate_password( 8, false ) . '.csv';

		$stream = fopen( 'php://memory', 'w+b' );

		$this->assertSame( 2, $this->cli()->export( array(), array( 'format' => 'xml' ), $stream ) );
		$this->assertSame(
			2,
			$this->cli()->export(
				array(),
				array(
					'after'  => 'not a date',
					'output' => $path,
				),
				$stream
			)
		);
		$this->assertSame( 2, $this->cli()->export( array(), array( 'output' => get_temp_dir() ), $stream ) );

		rewind( $stream );
		$this->assertSame( '', (string) stream_get_contents( $stream ) );
		fclose( $stream );

		$this->assertFileDoesNotExist( $path );
		$this->assertCount( 3, $this->err );
		$this->assertSame( array(), $this->notes );
	}

	/**
	 * Returns the audit.exported rows, oldest first.
	 *
	 * @return array[] Rows with the payload decoded.
	 */
	private function export_events() {
		global $wpdb;

		$table = WPAT_Migrations::events_table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Test assertion on stored rows.
		$rows = $wpdb->get_results( "SELECT * FROM {$table} WHERE event_type = 'audit.exported' ORDER BY id ASC", ARRAY_A );

		foreach ( $rows as &$row ) {
			$row['payload'] = json_decode( (string) $row['payload'], true );
		}

		return $rows;
	}

	/**
	 * An export is itself chained as audit.exported, with who ran it and exactly what left.
	 */
	public function test_cli_export_records_an_audit_event() {
		$admin = self::factory()->user->create(
			array(
				'role'       => 'administrator',
				'user_login' => 'exporter',
			)
		);
		wp_set_current_user( $admin );

		$this->add( array( 'summary' => 'one' ) );
		$this->add(
			array(
				'summary'  => 'two',
				'severity' => 3,
			)
		);
		$this->add( array( 'summary' => 'three' ) );

		$stream = fopen( 'php://memory', 'w+b' );
		$code   = $this->cli()->export(
			array(),
			array(
				'format'   => 'json',
				'severity' => '1',
				'after'    => '2000-01-01',
			),
			$stream
		);

		rewind( $stream );
		$exported = json_decode( (string) stream_get_contents( $stream ), true );
		fclose( $stream );

		$this->assertSame( 0, $code );
		$this->assertCount( 3, $exported );
		$this->assertNotContains( 'audit.exported', array_column( $exported, 'event_type' ), 'The event describing an export is never inside it.' );

		$events = $this->export_events();

		$this->assertCount( 1, $events );
		$this->assertSame( '3', (string) $events[0]['severity'] );
		$this->assertSame( (string) $admin, (string) $events[0]['actor_id'] );
		$this->assertSame( 'exporter', $events[0]['actor_login'] );
		$this->assertSame( 'audit', $events[0]['object_type'] );
		$this->assertSame( 'stdout', $events[0]['object_label'] );
		$this->assertSame(
			array(
				'format'      => 'json',
				'destination' => 'stdout',
				'rows'        => 3,
				'complete'    => true,
				'first_id'    => (int) $exported[0]['id'],
				'last_id'     => (int) $exported[2]['id'],
				'filters'     => array(
					'after'        => '2000-01-01 00:00:00',
					'before'       => '',
					'types'        => array(),
					'min_severity' => 1,
				),
			),
			$events[0]['payload']
		);

		$this->assertSame( 0, $this->cli()->verify(), 'The export event extends the chain like any other.' );
	}

	/**
	 * A file export names the file, and the next export carries the previous export event.
	 */
	public function test_file_export_is_recorded_and_shows_up_in_later_exports() {
		$this->add( array( 'summary' => 'to disk' ) );

		$path          = wp_tempnam( 'wpat-export' );
		$this->files[] = $path;

		$this->assertSame( 0, $this->cli()->export( array(), array( 'output' => $path ) ) );

		$events = $this->export_events();

		$this->assertCount( 1, $events );
		$this->assertSame( $path, $events[0]['payload']['destination'] );
		$this->assertSame( 'csv', $events[0]['payload']['format'] );
		$this->assertSame( 1, $events[0]['payload']['rows'] );

		$rows = json_decode( $this->export( 'json', array( 'type' => 'audit.exported' ) ), true );

		$this->assertCount( 1, $rows );
		$this->assertSame( $events[0]['entry_hash'], $rows[0]['entry_hash'] );
	}

	/**
	 * An export that failed part-way is still recorded, as incomplete.
	 */
	public function test_failed_export_is_recorded_as_incomplete() {
		$this->add( array( 'summary' => 'unwritable' ) );

		$read_only = fopen( 'php://memory', 'rb' );
		$code      = $this->cli()->export( array(), array(), $read_only );
		fclose( $read_only );

		$events = $this->export_events();

		$this->assertSame( 1, $code );
		$this->assertCount( 1, $events );
		$this->assertFalse( $events[0]['payload']['complete'] );
		$this->assertSame( 0, $events[0]['payload']['rows'] );
	}

	/**
	 * A usage error reads nothing, so it records nothing.
	 */
	public function test_usage_errors_record_no_export_event() {
		$this->add( array( 'summary' => 'present' ) );

		$this->assertSame( 2, $this->cli()->export( array(), array( 'severity' => '9' ) ) );
		$this->assertSame( array(), $this->export_events() );
	}
}
