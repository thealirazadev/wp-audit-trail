<?php
/**
 * Dropped-events counter, notice, and acknowledgement.
 *
 * @package WP_Audit_Trail
 */

/**
 * Covers WPAT_Admin and the recorder's dropped-events counter.
 */
class WPAT_Test_Admin extends WP_UnitTestCase {

	/**
	 * Empties the log and the counter before each test.
	 */
	public function set_up() {
		parent::set_up();

		global $wpdb;

		WPAT_Recorder::instance()->flush();

		$table = WPAT_Migrations::events_table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Test fixture reset.
		$wpdb->query( "TRUNCATE TABLE {$table}" );
		delete_option( 'wpat_chain_head' );
		update_option( WPAT_Recorder::DROPPED_OPTION, 0, false );
	}

	/**
	 * Restores the current user.
	 */
	public function tear_down() {
		wp_set_current_user( 0 );
		unset( $_POST['acknowledged'], $_POST['_wpnonce'], $_REQUEST['_wpnonce'] );

		parent::tear_down();
	}

	/**
	 * Makes the recorder spill one warning event by hiding the table.
	 *
	 * @return void
	 */
	private function spill_one() {
		global $wpdb;

		$table = WPAT_Migrations::events_table();

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Simulating an unwritable log.
		$wpdb->query( "RENAME TABLE {$table} TO {$table}_hidden" );

		WPAT_Recorder::instance()->record(
			array(
				'event_type' => 'auth.login_failed',
				'severity'   => 3,
				'actor_id'   => 0,
				'summary'    => 'spilled on purpose',
			)
		);

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Restoring the log.
		$wpdb->query( "RENAME TABLE {$table}_hidden TO {$table}" );
	}

	/**
	 * Writes the counter the way another PHP process would: in the database, behind this
	 * process's option cache.
	 *
	 * @param int $value Counter value.
	 * @return void
	 */
	private function set_counter_from_another_process( $value ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Simulating a concurrent writer.
		$wpdb->update( $wpdb->options, array( 'option_value' => (string) $value ), array( 'option_name' => WPAT_Recorder::DROPPED_OPTION ) );
	}

	/**
	 * Reads the events recorded by an acknowledgement.
	 *
	 * @return array[] Rows.
	 */
	private function acknowledgement_rows() {
		global $wpdb;

		$table = WPAT_Migrations::events_table();

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Test assertion read.
		return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE event_type = %s ORDER BY id ASC", 'audit.dropped_acknowledged' ), ARRAY_A );
	}

	/**
	 * Captures the notice markup.
	 *
	 * @return string HTML.
	 */
	private function notice() {
		ob_start();
		( new WPAT_Admin() )->dropped_events_notice();

		return (string) ob_get_clean();
	}

	/**
	 * A spill adds to what the database holds, not to this process's cached copy.
	 *
	 * The old get_option() + update_option() pair overwrote increments made by concurrent
	 * requests, which are exactly the requests that spill under lock contention.
	 */
	public function test_spill_increments_the_stored_counter_not_a_stale_copy() {
		$this->assertSame( 0, (int) get_option( WPAT_Recorder::DROPPED_OPTION ) );

		$this->set_counter_from_another_process( 5 );
		$this->spill_one();

		$this->assertSame( 6, WPAT_Recorder::dropped_count() );
		$this->assertSame( 6, (int) get_option( WPAT_Recorder::DROPPED_OPTION ) );
	}

	/**
	 * The counter is created on first spill when activation never ran.
	 */
	public function test_spill_creates_a_missing_counter() {
		delete_option( WPAT_Recorder::DROPPED_OPTION );

		$this->spill_one();

		$this->assertSame( 1, WPAT_Recorder::dropped_count() );
	}

	/**
	 * Nothing is shown while nothing has been dropped.
	 */
	public function test_notice_is_silent_without_dropped_events() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );

		$this->assertSame( '', $this->notice() );
	}

	/**
	 * Administrators see the count and an acknowledge form carrying it.
	 */
	public function test_notice_shows_the_count_to_administrators() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->spill_one();
		$this->spill_one();

		$html = $this->notice();

		$this->assertStringContainsString( '2 events were written to the PHP error log', $html );
		$this->assertStringContainsString( 'name="acknowledged" value="2"', $html );
		$this->assertStringContainsString( 'value="' . WPAT_Admin::RESET_ACTION . '"', $html );
		$this->assertStringContainsString( '_wpnonce', $html );
	}

	/**
	 * Users without manage_options see nothing.
	 */
	public function test_notice_is_hidden_from_non_administrators() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$this->spill_one();

		$this->assertSame( '', $this->notice() );
	}

	/**
	 * Acknowledging keeps spills that landed after the notice was rendered.
	 */
	public function test_acknowledge_keeps_events_spilled_after_the_notice_was_shown() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->spill_one();
		$this->spill_one();

		$shown = WPAT_Recorder::dropped_count();
		$this->spill_one();

		$remaining = ( new WPAT_Admin() )->acknowledge( $shown );

		$this->assertSame( 1, $remaining );
		$this->assertSame( 1, WPAT_Recorder::dropped_count() );
	}

	/**
	 * A stale or forged count cannot push the counter below zero.
	 */
	public function test_acknowledge_never_goes_below_zero() {
		$this->spill_one();

		$remaining = ( new WPAT_Admin() )->acknowledge( 500 );

		$this->assertSame( 0, $remaining );
		$this->assertSame( 0, WPAT_Recorder::dropped_count() );
	}

	/**
	 * Clearing the counter is itself a chained warning event, and the chain still verifies.
	 */
	public function test_acknowledge_is_recorded_in_the_chain() {
		$admin_id = self::factory()->user->create(
			array(
				'role'       => 'administrator',
				'user_login' => 'ack_admin',
			)
		);
		wp_set_current_user( $admin_id );
		$this->spill_one();
		$this->spill_one();

		( new WPAT_Admin() )->acknowledge( 2 );

		$rows = $this->acknowledgement_rows();

		$this->assertCount( 1, $rows );
		$this->assertSame( '3', $rows[0]['severity'] );
		$this->assertSame( (string) $admin_id, $rows[0]['actor_id'] );
		$this->assertSame( 'ack_admin', $rows[0]['actor_login'] );
		$this->assertSame( '{"acknowledged":2,"remaining":0}', $rows[0]['payload'] );
		$this->assertTrue( ( new WPAT_Verifier() )->run()['passed'] );
	}

	/**
	 * Acknowledging nothing writes nothing.
	 */
	public function test_acknowledge_with_nothing_dropped_records_nothing() {
		( new WPAT_Admin() )->acknowledge( 3 );

		$this->assertCount( 0, $this->acknowledgement_rows() );
	}

	/**
	 * The admin-post handler refuses users without manage_options.
	 */
	public function test_handler_refuses_non_administrators() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$this->spill_one();

		$_POST['acknowledged'] = '1';
		$_REQUEST['_wpnonce']  = wp_create_nonce( WPAT_Admin::RESET_ACTION );

		try {
			( new WPAT_Admin() )->handle_reset();
			$this->fail( 'The handler did not stop.' );
		} catch ( WPDieException $e ) {
			$this->assertSame( 1, WPAT_Recorder::dropped_count() );
		}
	}

	/**
	 * The admin-post handler refuses a request without a valid nonce.
	 */
	public function test_handler_refuses_a_bad_nonce() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->spill_one();

		$_POST['acknowledged'] = '1';
		$_REQUEST['_wpnonce']  = 'not-a-nonce';

		try {
			( new WPAT_Admin() )->handle_reset();
			$this->fail( 'The handler did not stop.' );
		} catch ( WPDieException $e ) {
			$this->assertSame( 1, WPAT_Recorder::dropped_count() );
		}
	}

	/**
	 * With a valid nonce the handler acknowledges the posted count and redirects.
	 */
	public function test_handler_acknowledges_and_redirects() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->spill_one();
		$this->spill_one();

		$_POST['acknowledged'] = '2';
		$_REQUEST['_wpnonce']  = wp_create_nonce( WPAT_Admin::RESET_ACTION );

		$stop = static function () {
			throw new RuntimeException( 'redirected' );
		};
		add_filter( 'wp_redirect', $stop );

		try {
			( new WPAT_Admin() )->handle_reset();
			$this->fail( 'The handler did not redirect.' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 'redirected', $e->getMessage() );
		} finally {
			remove_filter( 'wp_redirect', $stop );
		}

		$this->assertSame( 0, WPAT_Recorder::dropped_count() );
		$this->assertCount( 1, $this->acknowledgement_rows() );
	}
}
