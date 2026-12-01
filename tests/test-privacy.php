<?php
/**
 * Personal data export and erasure.
 *
 * @package WP_Audit_Trail
 */

/**
 * Covers WPAT_Privacy.
 */
class WPAT_Test_Privacy extends WP_UnitTestCase {

	/**
	 * Handler under test.
	 *
	 * @var WPAT_Privacy
	 */
	private $privacy;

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

		$this->privacy = new WPAT_Privacy();
	}

	/**
	 * Counts rows in the log.
	 *
	 * @return int Rows.
	 */
	private function row_count() {
		global $wpdb;

		$table = WPAT_Migrations::events_table();

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Test assertion read.
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );
	}

	/**
	 * Returns the summaries of an export page, in order.
	 *
	 * @param array $page Export page.
	 * @return string[] Summaries.
	 */
	private function summaries( array $page ) {
		$out = array();

		foreach ( $page['data'] as $item ) {
			$out[] = $item['data'][2]['value'];
		}

		return $out;
	}

	/**
	 * Creates a user and records a login, a logout, and failed logins by login name and email.
	 *
	 * @param string $login Login name.
	 * @param string $email Email address.
	 * @return int User id.
	 */
	private function user_with_history( $login, $email ) {
		$user_id = self::factory()->user->create(
			array(
				'user_login' => $login,
				'user_email' => $email,
			)
		);
		$user    = get_userdata( $user_id );

		do_action( 'wp_login_failed', $login, null );
		do_action( 'wp_login_failed', strtoupper( $email ), null );
		do_action( 'wp_login_failed', $email, null );
		do_action( 'wp_login', $login, $user );
		do_action( 'wp_logout', $user_id );
		WPAT_Recorder::instance()->flush();

		return $user_id;
	}

	/**
	 * The exporter and eraser are registered with core's privacy tools.
	 */
	public function test_registered_with_core() {
		$exporters = apply_filters( 'wp_privacy_personal_data_exporters', array() );
		$erasers   = apply_filters( 'wp_privacy_personal_data_erasers', array() );

		$this->assertArrayHasKey( WPAT_Privacy::KEY, $exporters );
		$this->assertArrayHasKey( WPAT_Privacy::KEY, $erasers );
		$this->assertIsCallable( $exporters[ WPAT_Privacy::KEY ]['callback'] );
		$this->assertIsCallable( $erasers[ WPAT_Privacy::KEY ]['callback'] );
	}

	/**
	 * A user's export holds their own events and failed logins under their name or address,
	 * whatever case the address was typed in, since WordPress accepts it in any case.
	 */
	public function test_export_holds_the_users_events() {
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';

		$this->user_with_history( 'jane_private', 'jane@example.com' );
		$this->user_with_history( 'someone_else', 'else@example.com' );

		$page = $this->privacy->export( 'jane@example.com', 1 );

		$this->assertTrue( $page['done'] );
		$this->assertSame(
			array(
				'Failed login for jane_private',
				'Failed login for JANE@EXAMPLE.COM',
				'Failed login for jane@example.com',
				'jane_private logged in',
				'jane_private logged out',
			),
			$this->summaries( $page )
		);

		$first = $page['data'][0];

		$this->assertSame( WPAT_Privacy::KEY, $first['group_id'] );
		$this->assertStringStartsWith( 'wpat-event-', $first['item_id'] );
		$this->assertSame( 'auth.login_failed', $first['data'][1]['value'] );
		$this->assertSame( '203.0.113.9', $first['data'][3]['value'] );
	}

	/**
	 * Failed logins with an address that has no account are still exported to its owner.
	 */
	public function test_export_for_an_address_without_an_account() {
		do_action( 'wp_login_failed', 'nobody@example.com', null );
		do_action( 'wp_login_failed', 'admin', null );

		$page = $this->privacy->export( 'nobody@example.com', 1 );

		$this->assertSame( array( 'Failed login for nobody@example.com' ), $this->summaries( $page ) );
	}

	/**
	 * A failed login typed as a number is not mistaken for the user with that id.
	 */
	public function test_typed_number_is_not_a_user_id() {
		$user_id = self::factory()->user->create( array( 'user_email' => 'numbers@example.com' ) );

		do_action( 'wp_login_failed', (string) $user_id, null );

		$page = $this->privacy->export( 'numbers@example.com', 1 );

		$this->assertSame( array(), $page['data'] );
		$this->assertTrue( $page['done'] );
	}

	/**
	 * An empty address matches nothing rather than everything.
	 */
	public function test_empty_address_matches_nothing() {
		do_action( 'wp_login_failed', '', null );
		do_action( 'wp_login_failed', 'admin', null );

		$this->assertSame( array(), $this->privacy->export( '', 1 )['data'] );
		$this->assertFalse( $this->privacy->erase( '', 1 )['items_retained'] );
	}

	/**
	 * Exports page through large histories without repeating or skipping rows.
	 */
	public function test_export_pages() {
		$user_id = self::factory()->user->create( array( 'user_email' => 'busy@example.com' ) );

		for ( $i = 0; $i < WPAT_Privacy::PER_PAGE + 3; $i++ ) {
			WPAT_Recorder::instance()->record(
				array(
					'event_type'  => 'auth.logout',
					'severity'    => 1,
					'actor_id'    => $user_id,
					'actor_login' => 'busy',
					'summary'     => 'event ' . $i,
				)
			);
		}

		WPAT_Recorder::instance()->flush();

		$first  = $this->privacy->export( 'busy@example.com', 1 );
		$second = $this->privacy->export( 'busy@example.com', 2 );

		$this->assertFalse( $first['done'] );
		$this->assertCount( WPAT_Privacy::PER_PAGE, $first['data'] );
		$this->assertTrue( $second['done'] );
		$this->assertSame( array( 'event 500', 'event 501', 'event 502' ), $this->summaries( $second ) );
	}

	/**
	 * Erasure keeps every row, reports them as retained with the reason, and the chain verifies.
	 */
	public function test_erase_retains_and_explains() {
		$this->user_with_history( 'jane_erase', 'erase@example.com' );
		$this->user_with_history( 'other_erase', 'other@example.com' );

		$before = $this->row_count();
		$result = $this->privacy->erase( 'erase@example.com', 1 );

		$this->assertFalse( $result['items_removed'] );
		$this->assertTrue( $result['items_retained'] );
		$this->assertTrue( $result['done'] );
		$this->assertCount( 1, $result['messages'] );
		$this->assertStringStartsWith( '5 security audit log entries were retained.', $result['messages'][0] );
		$this->assertSame( $before, $this->row_count() );

		$verifier = new WPAT_Verifier();
		$this->assertTrue( $verifier->run()['passed'] );
	}

	/**
	 * Erasure for someone the log never mentions reports nothing retained.
	 */
	public function test_erase_with_nothing_logged() {
		$result = $this->privacy->erase( 'stranger@example.com', 1 );

		$this->assertFalse( $result['items_removed'] );
		$this->assertFalse( $result['items_retained'] );
		$this->assertSame( array(), $result['messages'] );
		$this->assertTrue( $result['done'] );
	}

	/**
	 * The booted plugin registers the suggested privacy policy text on admin_init.
	 */
	public function test_policy_text_hook_is_registered() {
		global $wp_filter;

		$hooked = false;

		foreach ( $wp_filter['admin_init']->callbacks as $callbacks ) {
			foreach ( $callbacks as $callback ) {
				if ( is_array( $callback['function'] ) && $callback['function'][0] instanceof WPAT_Privacy && 'add_policy_content' === $callback['function'][1] ) {
					$hooked = true;
				}
			}
		}

		$this->assertTrue( $hooked );
	}

	/**
	 * The suggested text describes what is kept and why it cannot be erased.
	 */
	public function test_policy_text_is_added() {
		global $wp_actions;

		set_current_screen( 'dashboard' );

		$saved                    = isset( $wp_actions['admin_init'] ) ? $wp_actions['admin_init'] : null;
		$wp_actions['admin_init'] = 1;

		$this->privacy->add_policy_content();

		$property = new ReflectionProperty( 'WP_Privacy_Policy_Content', 'policy_content' );
		$property->setAccessible( true );
		$content = $property->getValue();

		if ( null === $saved ) {
			unset( $wp_actions['admin_init'] );
		} else {
			$wp_actions['admin_init'] = $saved;
		}

		set_current_screen( 'front' );

		$ours = array_values( wp_list_filter( $content, array( 'plugin_name' => 'WP Audit Trail' ) ) );

		$this->assertCount( 1, $ours );
		$this->assertStringContainsString( 'IP address', $ours[0]['policy_text'] );
		$this->assertStringContainsString( 'cannot be edited or removed', $ours[0]['policy_text'] );
	}
}
