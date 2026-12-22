<?php
/**
 * Schema version bookkeeping.
 *
 * @package WP_Audit_Trail
 */

/**
 * Covers WPAT_Migrations::run().
 */
class WPAT_Test_Migrations extends WP_UnitTestCase {

	/**
	 * Reads the autoload flag of the schema version option straight from the table.
	 *
	 * @return string|null Autoload value, or null when the option is missing.
	 */
	private function autoload_flag() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Asserting on what is physically stored.
		return $wpdb->get_var( $wpdb->prepare( "SELECT autoload FROM {$wpdb->options} WHERE option_name = %s", WPAT_Migrations::VERSION_OPTION ) );
	}

	/**
	 * An up-to-date install learns that from the autoloaded options, without a query.
	 */
	public function test_up_to_date_install_runs_no_query() {
		global $wpdb;

		WPAT_Migrations::run();

		// A new request: only the autoloaded options are in memory.
		wp_cache_delete( WPAT_Migrations::VERSION_OPTION, 'options' );
		wp_cache_delete( 'alloptions', 'options' );
		wp_load_alloptions();

		$before = $wpdb->num_queries;
		WPAT_Migrations::run();

		$this->assertSame( $before, $wpdb->num_queries );
	}

	/**
	 * A version option stored by an older release with autoload off is switched to autoload.
	 */
	public function test_non_autoloaded_version_from_an_older_release_is_switched_on() {
		update_option( WPAT_Migrations::VERSION_OPTION, WPAT_Migrations::DB_VERSION, false );
		wp_set_option_autoload( WPAT_Migrations::VERSION_OPTION, false );

		$this->assertContains( $this->autoload_flag(), array( 'no', 'off' ) );

		WPAT_Migrations::run();

		$this->assertContains( $this->autoload_flag(), array( 'yes', 'on', 'auto-on' ) );
		$this->assertSame( WPAT_Migrations::DB_VERSION, (int) get_option( WPAT_Migrations::VERSION_OPTION ) );
	}

	/**
	 * A fresh install records the schema version as an autoloaded option.
	 */
	public function test_fresh_install_autoloads_the_version() {
		delete_option( WPAT_Migrations::VERSION_OPTION );

		WPAT_Migrations::run();

		$this->assertContains( $this->autoload_flag(), array( 'yes', 'on', 'auto-on' ) );
		$this->assertSame( WPAT_Migrations::DB_VERSION, (int) get_option( WPAT_Migrations::VERSION_OPTION ) );
	}
}
