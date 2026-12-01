<?php
/**
 * Plugin orchestrator.
 *
 * @package WP_Audit_Trail
 */

defined( 'ABSPATH' ) || exit;

/**
 * Wires the plugin's parts together and owns the activation lifecycle.
 */
class WPAT_Plugin {

	/**
	 * Singleton instance.
	 *
	 * @var WPAT_Plugin|null
	 */
	private static $instance = null;

	/**
	 * Whether boot() has already run.
	 *
	 * @var bool
	 */
	private $booted = false;

	/**
	 * Option tracking the one-time chain key notice: `pending` until an administrator has seen
	 * it, then `shown`. It never holds the key itself.
	 */
	const KEY_NOTICE_OPTION = 'wpat_chain_key_notice';

	/**
	 * Transient that releases up to 0.1.0 used to park the suggested key in. Only ever deleted.
	 */
	const LEGACY_KEY_TRANSIENT = 'wpat_chain_key_suggestion';

	/**
	 * Returns the shared instance.
	 *
	 * @return WPAT_Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	/**
	 * Registers runtime hooks. Safe to call more than once.
	 *
	 * @return void
	 */
	public function boot() {
		if ( $this->booted ) {
			return;
		}

		$this->booted = true;

		add_action( 'plugins_loaded', array( $this, 'load_textdomain' ) );
		add_action( 'plugins_loaded', array( 'WPAT_Migrations', 'run' ) );
		add_action( 'admin_notices', array( $this, 'chain_key_notice' ) );

		$privacy = new WPAT_Privacy();
		$privacy->boot();

		WPAT_Recorder::instance()->boot();

		$listeners = new WPAT_Listeners();
		$listeners->boot();

		if ( is_admin() ) {
			$admin = new WPAT_Admin();
			$admin->boot();
		}

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			WPAT_Cli::register();
		}
	}

	/**
	 * Loads the plugin text domain.
	 *
	 * @return void
	 */
	public function load_textdomain() {
		load_plugin_textdomain( 'wp-audit-trail', false, dirname( plugin_basename( WPAT_FILE ) ) . '/languages' );
	}

	/**
	 * Runs on activation.
	 *
	 * @return void
	 */
	public function activate() {
		add_option( WPAT_Recorder::DROPPED_OPTION, 0, '', false );
		WPAT_Migrations::run();

		if ( ! WPAT_Chain::has_dedicated_key() ) {
			update_option( self::KEY_NOTICE_OPTION, 'pending', true );
		}
	}

	/**
	 * Shows a freshly generated chain key once, right after activation.
	 *
	 * The key is generated while the notice renders and is never written anywhere: not to an
	 * option, not to a transient, not to the log. Storing it, even briefly, would put the
	 * secret meant to live in wp-config.php into the database (and into every backup taken in
	 * the meantime), so anyone who could read the table would know the seal key before the
	 * site even started using it. Only the non-secret "pending" flag is stored.
	 *
	 * @return void
	 */
	public function chain_key_notice() {
		if ( 'pending' !== $this->key_notice_state() || ! current_user_can( 'manage_options' ) ) {
			return;
		}

		update_option( self::KEY_NOTICE_OPTION, 'shown', true );

		if ( WPAT_Chain::has_dedicated_key() ) {
			return;
		}

		$line = sprintf( "define( 'WPAT_CHAIN_KEY', '%s' );", WPAT_Chain::generate_key() );

		echo '<div class="notice notice-warning"><p>';
		echo esc_html__( 'WP Audit Trail: add this line to wp-config.php so the audit chain seal does not depend on your WordPress salts. It is shown only once and is not saved anywhere, so copy it now.', 'wp-audit-trail' );
		echo '</p><p><code>' . esc_html( $line ) . '</code></p><p>';
		echo esc_html__( 'Without it the plugin falls back to wp_salt( auth ), which works, but rotating salts will make verification report a seal failure. Any long random string works as the key if you miss this one.', 'wp-audit-trail' );
		echo '</p></div>';
	}

	/**
	 * Reads the notice state, upgrading installs that predate the flag.
	 *
	 * Those installs parked the key in a transient. It is deleted here, and the notice is shown
	 * with a new key instead when that transient means the old one was never displayed.
	 *
	 * @return string `pending` or `shown`.
	 */
	private function key_notice_state() {
		$state = get_option( self::KEY_NOTICE_OPTION, '' );

		if ( 'pending' === $state || 'shown' === $state ) {
			return $state;
		}

		$unseen = false !== get_transient( self::LEGACY_KEY_TRANSIENT );

		delete_transient( self::LEGACY_KEY_TRANSIENT );

		$state = $unseen ? 'pending' : 'shown';
		update_option( self::KEY_NOTICE_OPTION, $state, true );

		return $state;
	}

	/**
	 * Runs on deactivation. Never touches logged data.
	 *
	 * @return void
	 */
	public function deactivate() {
	}
}
