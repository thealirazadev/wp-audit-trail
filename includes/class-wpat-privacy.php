<?php
/**
 * WordPress privacy tools integration.
 *
 * @package WP_Audit_Trail
 */

defined( 'ABSPATH' ) || exit;

/**
 * Answers personal data export and erasure requests for the audit log.
 *
 * Audit rows hold personal data (login name, IP address, user agent), so a data subject access
 * request made through Tools > Export Personal Data has to include them. Erasure is different:
 * a chained row can never be edited or removed without breaking verification for every row
 * after it, and the log exists to keep a record of security events that the person it names may
 * well have reasons to want gone. The eraser therefore removes nothing and reports the rows as
 * retained, with the reason, which is how the WordPress privacy tools expect a legally required
 * or legitimate-interest retention to be reported.
 */
class WPAT_Privacy {

	/**
	 * Key under which the exporter and eraser are registered.
	 */
	const KEY = 'wp-audit-trail';

	/**
	 * Rows returned per exporter page.
	 */
	const PER_PAGE = 500;

	/**
	 * Registers the exporter, the eraser, and the suggested privacy policy text.
	 *
	 * @return void
	 */
	public function boot() {
		add_filter( 'wp_privacy_personal_data_exporters', array( $this, 'register_exporter' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( $this, 'register_eraser' ) );
		add_action( 'admin_init', array( $this, 'add_policy_content' ) );
	}

	/**
	 * Adds the audit log exporter.
	 *
	 * @param array $exporters Registered exporters.
	 * @return array Exporters.
	 */
	public function register_exporter( $exporters ) {
		$exporters              = is_array( $exporters ) ? $exporters : array();
		$exporters[ self::KEY ] = array(
			'exporter_friendly_name' => __( 'Security audit log', 'wp-audit-trail' ),
			'callback'               => array( $this, 'export' ),
		);

		return $exporters;
	}

	/**
	 * Adds the audit log eraser.
	 *
	 * @param array $erasers Registered erasers.
	 * @return array Erasers.
	 */
	public function register_eraser( $erasers ) {
		$erasers              = is_array( $erasers ) ? $erasers : array();
		$erasers[ self::KEY ] = array(
			'eraser_friendly_name' => __( 'Security audit log', 'wp-audit-trail' ),
			'callback'             => array( $this, 'erase' ),
		);

		return $erasers;
	}

	/**
	 * Exports one page of the audit rows that name a person.
	 *
	 * @param string $email_address Requester email address.
	 * @param int    $page          Page number, from 1.
	 * @return array{data: array[], done: bool} Export page in the shape core expects.
	 */
	public function export( $email_address, $page = 1 ) {
		global $wpdb;

		$page  = max( 1, (int) $page );
		$match = $this->match_clause( (string) $email_address );
		$table = WPAT_Migrations::events_table();

		if ( null === $match ) {
			return array(
				'data' => array(),
				'done' => true,
			);
		}

		$sql  = "SELECT id, occurred_at, event_type, summary, actor_ip, actor_ua FROM {$table} WHERE {$match['sql']} ORDER BY id ASC LIMIT %d OFFSET %d";
		$args = array_merge( $match['args'], array( self::PER_PAGE, ( $page - 1 ) * self::PER_PAGE ) );

		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Table name is built from $wpdb->prefix and the clause holds only placeholders; the log is deliberately uncached.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, $args ), ARRAY_A );
		$rows = is_array( $rows ) ? $rows : array();
		$data = array();

		foreach ( $rows as $row ) {
			$data[] = array(
				'group_id'          => self::KEY,
				'group_label'       => __( 'Security audit log', 'wp-audit-trail' ),
				'group_description' => __( 'Security events this site recorded about your account or sign-in attempts.', 'wp-audit-trail' ),
				'item_id'           => 'wpat-event-' . (int) $row['id'],
				'data'              => array(
					array(
						'name'  => __( 'Date (UTC)', 'wp-audit-trail' ),
						'value' => (string) $row['occurred_at'],
					),
					array(
						'name'  => __( 'Event', 'wp-audit-trail' ),
						'value' => (string) $row['event_type'],
					),
					array(
						'name'  => __( 'Summary', 'wp-audit-trail' ),
						'value' => (string) $row['summary'],
					),
					array(
						'name'  => __( 'IP address', 'wp-audit-trail' ),
						'value' => (string) $row['actor_ip'],
					),
					array(
						'name'  => __( 'Browser user agent', 'wp-audit-trail' ),
						'value' => (string) $row['actor_ua'],
					),
				),
			);
		}

		return array(
			'data' => $data,
			'done' => count( $rows ) < self::PER_PAGE,
		);
	}

	/**
	 * Answers an erasure request without touching the chain.
	 *
	 * @param string $email_address Requester email address.
	 * @param int    $page          Page number (unused; one pass covers every row).
	 * @return array{items_removed: bool, items_retained: bool, messages: string[], done: bool} Result in the shape core expects.
	 */
	public function erase( $email_address, $page = 1 ) {
		global $wpdb;

		unset( $page );

		$match    = $this->match_clause( (string) $email_address );
		$table    = WPAT_Migrations::events_table();
		$count    = 0;
		$messages = array();

		if ( null !== $match ) {
			$sql = "SELECT COUNT(*) FROM {$table} WHERE {$match['sql']}";

			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Table name is built from $wpdb->prefix and the clause holds only placeholders; the log is deliberately uncached.
			$count = (int) $wpdb->get_var( $wpdb->prepare( $sql, $match['args'] ) );
		}

		if ( $count > 0 ) {
			$messages[] = sprintf(
				/* translators: %d: number of audit log entries. */
				_n(
					'%d security audit log entry was retained. Audit entries are kept to protect the site and its users, and are linked in a tamper-evident chain that cannot be edited without invalidating the whole log.',
					'%d security audit log entries were retained. Audit entries are kept to protect the site and its users, and are linked in a tamper-evident chain that cannot be edited without invalidating the whole log.',
					$count,
					'wp-audit-trail'
				),
				$count
			);
		}

		return array(
			'items_removed'  => false,
			'items_retained' => $count > 0,
			'messages'       => $messages,
			'done'           => true,
		);
	}

	/**
	 * Builds the WHERE clause that selects the rows naming a person.
	 *
	 * A registered user is matched as the actor of an event and as the user an event is about.
	 * Failed logins are matched by the name that was typed, which is either the login name or the
	 * email address, normalized exactly as the listener stores it, so they are found even for an
	 * address that has no account. A failed login is never matched by user id: its object_id is
	 * the typed text, so a typed "5" must not count as user 5. Comparison follows the column
	 * collation, case-insensitive by default, which is how WordPress itself accepts a login name
	 * or address typed in any case.
	 *
	 * @param string $email_address Requester email address.
	 * @return array{sql: string, args: array}|null Clause of placeholders and its arguments, or null
	 *                                           when there is nothing to match.
	 */
	private function match_clause( $email_address ) {
		$typed = array( $this->as_typed( $email_address ) );
		$user  = '' !== $email_address ? get_user_by( 'email', $email_address ) : false;
		$sql   = array();
		$args  = array();

		if ( $user instanceof WP_User ) {
			$sql[]   = 'actor_id = %d';
			$args[]  = (int) $user->ID;
			$sql[]   = "( object_type = 'user' AND event_type <> 'auth.login_failed' AND object_id = %s )";
			$args[]  = (string) $user->ID;
			$typed[] = $this->as_typed( $user->user_login );
		}

		$typed = array_values( array_unique( array_filter( $typed, 'strlen' ) ) );

		if ( ! empty( $typed ) ) {
			$sql[] = "( event_type = 'auth.login_failed' AND object_id IN (" . implode( ', ', array_fill( 0, count( $typed ), '%s' ) ) . ') )';
			$args  = array_merge( $args, $typed );
		}

		if ( empty( $sql ) ) {
			return null;
		}

		return array(
			'sql'  => '( ' . implode( ' OR ', $sql ) . ' )',
			'args' => $args,
		);
	}

	/**
	 * Normalizes a name the way WPAT_Listeners::on_login_failed() and the recorder store it.
	 *
	 * @param string $name Login name or email address.
	 * @return string Stored form.
	 */
	private function as_typed( $name ) {
		return WPAT_Recorder::fit_value( mb_substr( sanitize_text_field( (string) $name ), 0, 60 ), 'object_id' );
	}

	/**
	 * Suggests privacy policy text describing what the audit log keeps.
	 *
	 * @return void
	 */
	public function add_policy_content() {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}

		$content  = '<p>' . esc_html__( 'This site keeps a tamper-evident security audit log. When you sign in, sign out, or a sign-in attempt is made with your username or email address, the log records the time, the event, the username, the IP address, and the browser user agent of the request.', 'wp-audit-trail' ) . '</p>';
		$content .= '<p>' . esc_html__( 'These records are kept to protect the site and its users, and are included when you request an export of your personal data. Because each record is cryptographically linked to the ones before it so that tampering can be detected, they cannot be edited or removed individually on request.', 'wp-audit-trail' ) . '</p>';

		wp_add_privacy_policy_content( __( 'WP Audit Trail', 'wp-audit-trail' ), wp_kses_post( $content ) );
	}
}
