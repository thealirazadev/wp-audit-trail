<?php
/**
 * Activation lifecycle and the one-time chain key notice.
 *
 * @package WP_Audit_Trail
 */

/**
 * Covers WPAT_Plugin::activate() and WPAT_Plugin::chain_key_notice().
 */
class WPAT_Test_Plugin extends WP_UnitTestCase {

	/**
	 * Starts every test as an administrator on a site that has never shown the notice.
	 */
	public function set_up() {
		parent::set_up();

		if ( WPAT_Chain::has_dedicated_key() ) {
			$this->markTestSkipped( 'The notice is suppressed when WPAT_CHAIN_KEY is defined.' );
		}

		delete_option( WPAT_Plugin::KEY_NOTICE_OPTION );
		delete_transient( WPAT_Plugin::LEGACY_KEY_TRANSIENT );

		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
	}

	/**
	 * Renders the notice and returns its HTML.
	 *
	 * @return string Output.
	 */
	private function render_notice() {
		ob_start();
		WPAT_Plugin::instance()->chain_key_notice();

		return (string) ob_get_clean();
	}

	/**
	 * Pulls the suggested key out of the notice HTML.
	 *
	 * @param string $html Notice output.
	 * @return string The 64-character key, or an empty string when none is shown.
	 */
	private function key_in( $html ) {
		return 1 === preg_match( '/WPAT_CHAIN_KEY&#039;, &#039;([0-9a-f]{64})&#039;/', $html, $m ) ? $m[1] : '';
	}

	/**
	 * Counts options and transients whose value contains a string.
	 *
	 * @param string $needle Text to look for.
	 * @return int Matching rows in the options table.
	 */
	private function options_containing( $needle ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Asserting on what is physically stored.
		return (int) $wpdb->get_var(
			$wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_value LIKE %s", '%' . $wpdb->esc_like( $needle ) . '%' )
		);
	}

	/**
	 * Activation stores a flag, never a key.
	 */
	public function test_activation_stores_no_key() {
		global $wpdb;

		WPAT_Plugin::instance()->activate();

		$this->assertSame( 'pending', get_option( WPAT_Plugin::KEY_NOTICE_OPTION ) );
		$this->assertFalse( get_transient( WPAT_Plugin::LEGACY_KEY_TRANSIENT ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Asserting on what is physically stored.
		$hex_values = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE '%wpat%' AND option_name <> 'wpat_chain_head' AND option_value REGEXP '[0-9a-f]{64}'" );

		$this->assertSame( 0, $hex_values, 'Apart from the head hash, no wpat option may hold a 64-hex value after activation.' );
	}

	/**
	 * The key shown in the notice is not in the database, before or after rendering.
	 */
	public function test_displayed_key_is_never_persisted() {
		WPAT_Plugin::instance()->activate();

		$key = $this->key_in( $this->render_notice() );

		$this->assertMatchesRegularExpression( '/^[0-9a-f]{64}$/', $key );
		$this->assertSame( 0, $this->options_containing( $key ) );
		$this->assertSame( 'shown', get_option( WPAT_Plugin::KEY_NOTICE_OPTION ) );
	}

	/**
	 * The notice shows once, and a later activation brings it back with a different key.
	 */
	public function test_notice_shows_once_per_activation() {
		WPAT_Plugin::instance()->activate();

		$first = $this->key_in( $this->render_notice() );

		$this->assertNotSame( '', $first );
		$this->assertSame( '', $this->render_notice() );

		WPAT_Plugin::instance()->activate();

		$second = $this->key_in( $this->render_notice() );

		$this->assertNotSame( '', $second );
		$this->assertNotSame( $first, $second );
	}

	/**
	 * A user who cannot manage options neither sees nor consumes the notice.
	 */
	public function test_non_admin_does_not_consume_the_notice() {
		WPAT_Plugin::instance()->activate();

		wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );

		$this->assertSame( '', $this->render_notice() );
		$this->assertSame( 'pending', get_option( WPAT_Plugin::KEY_NOTICE_OPTION ) );
	}

	/**
	 * An install that parked a key in the old transient loses it, and shows a new one instead.
	 */
	public function test_unseen_legacy_key_is_deleted_and_replaced() {
		$legacy = WPAT_Chain::generate_key();
		set_transient( WPAT_Plugin::LEGACY_KEY_TRANSIENT, $legacy, HOUR_IN_SECONDS );

		$key = $this->key_in( $this->render_notice() );

		$this->assertMatchesRegularExpression( '/^[0-9a-f]{64}$/', $key );
		$this->assertNotSame( $legacy, $key );
		$this->assertFalse( get_transient( WPAT_Plugin::LEGACY_KEY_TRANSIENT ) );
		$this->assertSame( 0, $this->options_containing( $legacy ) );
		$this->assertSame( 0, $this->options_containing( $key ) );
	}

	/**
	 * An install with no flag and no legacy transient settles on "shown" quietly.
	 */
	public function test_upgraded_install_without_pending_key_stays_quiet() {
		$this->assertSame( '', $this->render_notice() );
		$this->assertSame( 'shown', get_option( WPAT_Plugin::KEY_NOTICE_OPTION ) );
	}
}
