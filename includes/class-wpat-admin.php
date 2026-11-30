<?php
/**
 * Admin notices and actions.
 *
 * @package WP_Audit_Trail
 */

defined( 'ABSPATH' ) || exit;

/**
 * Surfaces spilled events to administrators and lets them acknowledge the count.
 *
 * A spill is the one way an event can miss the chain, so it must be loud: the counter is shown
 * on every admin screen until someone with manage_options acknowledges it, and the
 * acknowledgement itself is written to the audit log. Clearing a sign of lost records is exactly
 * the kind of action an intruder would want to hide.
 */
class WPAT_Admin {

	/**
	 * The admin-post action, also used as the nonce action, for acknowledging spilled events.
	 */
	const RESET_ACTION = 'wpat_reset_dropped';

	/**
	 * Registers the notice and the admin-post handler.
	 *
	 * @return void
	 */
	public function boot() {
		add_action( 'admin_notices', array( $this, 'dropped_events_notice' ) );
		add_action( 'admin_post_' . self::RESET_ACTION, array( $this, 'handle_reset' ) );
	}

	/**
	 * Shows the number of spilled events with an acknowledge button.
	 *
	 * @return void
	 */
	public function dropped_events_notice() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$dropped = WPAT_Recorder::dropped_count();

		if ( $dropped < 1 ) {
			return;
		}

		echo '<div class="notice notice-error"><p><strong>';
		echo esc_html__( 'WP Audit Trail could not write some events to the audit chain.', 'wp-audit-trail' );
		echo '</strong> ';
		echo esc_html(
			sprintf(
				/* translators: %s: number of events. */
				_n(
					'%s event was written to the PHP error log as a wpat.flush.spilled line instead. Copy it from there before the log rotates; it is the only record of that event.',
					'%s events were written to the PHP error log as wpat.flush.spilled lines instead. Copy them from there before the log rotates; they are the only record of those events.',
					$dropped,
					'wp-audit-trail'
				),
				number_format_i18n( $dropped )
			)
		);
		echo '</p><form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><p>';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::RESET_ACTION ) . '" />';
		echo '<input type="hidden" name="acknowledged" value="' . esc_attr( (string) $dropped ) . '" />';
		wp_nonce_field( self::RESET_ACTION );
		echo '<button type="submit" class="button">' . esc_html__( 'I have saved them, clear this notice', 'wp-audit-trail' ) . '</button>';
		echo '</p></form></div>';
	}

	/**
	 * Handles the acknowledge button.
	 *
	 * @return void
	 */
	public function handle_reset() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'wp-audit-trail' ), '', array( 'response' => 403 ) );
		}

		check_admin_referer( self::RESET_ACTION );

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified by check_admin_referer() above.
		$seen = isset( $_POST['acknowledged'] ) ? absint( wp_unslash( $_POST['acknowledged'] ) ) : 0;

		$this->acknowledge( $seen );

		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url() );
		exit;
	}

	/**
	 * Acknowledges spilled events and records that it happened.
	 *
	 * Never acknowledges more than are currently counted, so a forged or stale form cannot push
	 * the counter past events that were spilled after it was rendered.
	 *
	 * @param int $seen Count the administrator was shown.
	 * @return int Unacknowledged events left afterwards.
	 */
	public function acknowledge( $seen ) {
		$seen = min( max( 0, (int) $seen ), WPAT_Recorder::dropped_count() );

		if ( 0 === $seen ) {
			return WPAT_Recorder::dropped_count();
		}

		$remaining = WPAT_Recorder::acknowledge_dropped( $seen );

		WPAT_Recorder::instance()->record(
			array(
				'event_type'   => 'audit.dropped_acknowledged',
				'severity'     => 3,
				'object_type'  => 'audit',
				'object_id'    => 'dropped_events',
				'object_label' => __( 'Dropped events counter', 'wp-audit-trail' ),
				/* translators: %d: number of events. */
				'summary'      => sprintf( __( 'Acknowledged %d spilled audit events', 'wp-audit-trail' ), $seen ),
				'payload'      => array(
					'acknowledged' => $seen,
					'remaining'    => $remaining,
				),
			)
		);

		return $remaining;
	}
}
