<?php
/**
 * Client IP resolution behind trusted reverse proxies.
 *
 * @package WP_Audit_Trail
 */

/**
 * Covers wpat_client_ip() and its helpers.
 */
class WPAT_Test_Client_IP extends WP_UnitTestCase {

	/**
	 * $_SERVER keys a test may set.
	 *
	 * @var string[]
	 */
	const SERVER_KEYS = array( 'REMOTE_ADDR', 'HTTP_X_FORWARDED_FOR', 'HTTP_CF_CONNECTING_IP' );

	/**
	 * $_SERVER values before the test.
	 *
	 * @var array
	 */
	private $saved = array();

	/**
	 * Saves the request globals the tests overwrite.
	 */
	public function set_up() {
		parent::set_up();

		foreach ( self::SERVER_KEYS as $key ) {
			$this->saved[ $key ] = isset( $_SERVER[ $key ] ) ? $_SERVER[ $key ] : null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Saved verbatim and restored in tear_down.
			unset( $_SERVER[ $key ] );
		}
	}

	/**
	 * Restores the request globals.
	 */
	public function tear_down() {
		foreach ( $this->saved as $key => $value ) {
			if ( null === $value ) {
				unset( $_SERVER[ $key ] );
			} else {
				$_SERVER[ $key ] = $value;
			}
		}

		parent::tear_down();
	}

	/**
	 * Sets the request's peer address and forwarding header.
	 *
	 * @param string      $remote    REMOTE_ADDR.
	 * @param string|null $forwarded X-Forwarded-For, or null for none.
	 * @return void
	 */
	private function request( $remote, $forwarded = null ) {
		$_SERVER['REMOTE_ADDR'] = $remote;

		if ( null !== $forwarded ) {
			$_SERVER['HTTP_X_FORWARDED_FOR'] = $forwarded;
		}
	}

	/**
	 * Trusts the given proxies for the rest of the test.
	 *
	 * @param mixed $proxies Value the filter returns.
	 * @return void
	 */
	private function trust( $proxies ) {
		add_filter(
			'wpat_trusted_proxies',
			static function () use ( $proxies ) {
				return $proxies;
			}
		);
	}

	/**
	 * With no trusted proxies, a forwarding header is ignored entirely.
	 */
	public function test_forwarded_header_is_ignored_by_default() {
		$this->request( '203.0.113.9', '198.51.100.66' );

		$this->assertSame( '203.0.113.9', wpat_client_ip() );
	}

	/**
	 * A forwarding header from an untrusted peer is ignored even when proxies are configured.
	 */
	public function test_header_from_an_untrusted_peer_is_ignored() {
		$this->trust( array( '10.0.0.0/8' ) );
		$this->request( '203.0.113.9', '198.51.100.66' );

		$this->assertSame( '203.0.113.9', wpat_client_ip() );
	}

	/**
	 * Behind a trusted proxy, the address it appended is the client.
	 */
	public function test_client_behind_a_trusted_proxy() {
		$this->trust( array( '10.0.0.1' ) );
		$this->request( '10.0.0.1', '198.51.100.7' );

		$this->assertSame( '198.51.100.7', wpat_client_ip() );
	}

	/**
	 * Entries the client wrote itself, left of the proxy's own, cannot spoof the address.
	 */
	public function test_client_supplied_entries_cannot_spoof_the_address() {
		$this->trust( array( '10.0.0.0/8' ) );
		$this->request( '10.0.0.1', '1.1.1.1, 127.0.0.1, 198.51.100.7' );

		$this->assertSame( '198.51.100.7', wpat_client_ip() );
	}

	/**
	 * Several trusted hops are skipped from the right.
	 */
	public function test_chain_of_trusted_proxies_is_skipped() {
		$this->trust( '10.0.0.0/8, 172.16.0.0/12' );
		$this->request( '10.0.0.1', '6.6.6.6, 198.51.100.7, 172.16.4.2, 10.9.9.9' );

		$this->assertSame( '198.51.100.7', wpat_client_ip() );
	}

	/**
	 * When every hop is a trusted proxy, the leftmost one is the best known origin.
	 */
	public function test_all_trusted_hops_resolve_to_the_leftmost() {
		$this->trust( array( '10.0.0.0/8' ) );
		$this->request( '10.0.0.1', '10.0.0.9, 10.0.0.5' );

		$this->assertSame( '10.0.0.9', wpat_client_ip() );
	}

	/**
	 * A malformed entry stops the walk at the nearest trusted hop instead of trusting what follows.
	 *
	 * @dataProvider data_malformed_headers
	 *
	 * @param string $header   X-Forwarded-For.
	 * @param string $expected Resolved address.
	 */
	public function test_malformed_entries_stop_the_walk( $header, $expected ) {
		$this->trust( array( '10.0.0.0/8' ) );
		$this->request( '10.0.0.1', $header );

		$this->assertSame( $expected, wpat_client_ip() );
	}

	/**
	 * Malformed header cases.
	 *
	 * @return array[] Cases of ( header, expected ).
	 */
	public function data_malformed_headers() {
		return array(
			'unknown'                   => array( 'unknown', '10.0.0.1' ),
			'garbage right of client'   => array( '198.51.100.7, not-an-ip', '10.0.0.1' ),
			'garbage after trusted hop' => array( '198.51.100.7, <script>, 10.0.0.5', '10.0.0.5' ),
			'empty'                     => array( '', '10.0.0.1' ),
			'only commas'               => array( ' , , ', '10.0.0.1' ),
		);
	}

	/**
	 * Ports and brackets that load balancers add are stripped.
	 *
	 * @dataProvider data_hop_formats
	 *
	 * @param string $header   X-Forwarded-For.
	 * @param string $expected Resolved address.
	 */
	public function test_hop_formats( $header, $expected ) {
		$this->trust( array( '10.0.0.0/8' ) );
		$this->request( '10.0.0.1', $header );

		$this->assertSame( $expected, wpat_client_ip() );
	}

	/**
	 * Hop format cases.
	 *
	 * @return array[] Cases of ( header, expected ).
	 */
	public function data_hop_formats() {
		return array(
			'ipv4 with port'          => array( '203.0.113.9:4711', '203.0.113.9' ),
			'bracketed ipv6'          => array( '[2001:db8::7]', '2001:db8::7' ),
			'bracketed ipv6 + port'   => array( '[2001:db8::7]:443', '2001:db8::7' ),
			'bare ipv6'               => array( '2001:db8::7', '2001:db8::7' ),
			'extra whitespace'        => array( "  203.0.113.9  ,\t10.0.0.5 ", '203.0.113.9' ),
			'ipv4 with bad port'      => array( '203.0.113.9:http', '10.0.0.1' ),
			'out of range ipv4 octet' => array( '203.0.113.999', '10.0.0.1' ),
		);
	}

	/**
	 * A single-value header such as CF-Connecting-IP can be configured instead.
	 */
	public function test_alternate_header() {
		$this->trust( array( '173.245.48.0/20' ) );
		add_filter(
			'wpat_client_ip_header',
			static function () {
				return 'CF-Connecting-IP';
			}
		);

		$this->request( '173.245.48.17', '6.6.6.6' );
		$_SERVER['HTTP_CF_CONNECTING_IP'] = '198.51.100.7';

		$this->assertSame( '198.51.100.7', wpat_client_ip() );
	}

	/**
	 * A header name that is not a token falls back to X-Forwarded-For.
	 */
	public function test_invalid_header_name_falls_back() {
		add_filter(
			'wpat_client_ip_header',
			static function () {
				return 'X-Forwarded-For"; DROP';
			}
		);

		$this->assertSame( 'X-Forwarded-For', wpat_client_ip_header() );
	}

	/**
	 * IPv6 proxies and IPv4-mapped peer addresses match their ranges.
	 */
	public function test_ipv6_and_mapped_proxies() {
		$this->trust( array( '2001:db8::/32', '10.0.0.0/8' ) );

		$this->request( '2001:db8:1::1', '198.51.100.7' );
		$this->assertSame( '198.51.100.7', wpat_client_ip() );

		$this->request( '::ffff:10.0.0.1', '198.51.100.8' );
		$this->assertSame( '198.51.100.8', wpat_client_ip() );
	}

	/**
	 * Range matching, including prefixes that do not fall on a byte boundary.
	 *
	 * @dataProvider data_ranges
	 *
	 * @param string $ip       Address.
	 * @param string $range    Range.
	 * @param bool   $expected Whether it matches.
	 */
	public function test_ip_in_range( $ip, $range, $expected ) {
		$this->assertSame( $expected, wpat_ip_in_range( $ip, $range ) );
	}

	/**
	 * Range cases.
	 *
	 * @return array[] Cases of ( ip, range, expected ).
	 */
	public function data_ranges() {
		return array(
			'exact match'              => array( '10.1.2.3', '10.1.2.3', true ),
			'exact mismatch'           => array( '10.1.2.4', '10.1.2.3', false ),
			'/20 inside'               => array( '173.245.63.255', '173.245.48.0/20', true ),
			'/20 just outside'         => array( '173.245.64.0', '173.245.48.0/20', false ),
			'/0 matches the family'    => array( '8.8.8.8', '0.0.0.0/0', true ),
			'/32'                      => array( '10.0.0.1', '10.0.0.1/32', true ),
			'ipv6 /32'                 => array( '2001:db8:ffff::1', '2001:db8::/32', true ),
			'ipv6 /33 outside'         => array( '2001:db8:8000::1', '2001:db8::/33', false ),
			'family mismatch'          => array( '10.0.0.1', '::/0', false ),
			'mapped range'             => array( '10.4.5.6', '::ffff:10.0.0.0/104', true ),
			'prefix too long'          => array( '10.0.0.1', '10.0.0.0/33', false ),
			'prefix not a number'      => array( '10.0.0.1', '10.0.0.0/eight', false ),
			'negative prefix'          => array( '10.0.0.1', '10.0.0.0/-1', false ),
			'not a range'              => array( '10.0.0.1', 'localhost', false ),
			'not an address'           => array( 'nope', '0.0.0.0/0', false ),
			'mapped range prefix < 96' => array( '10.4.5.6', '::ffff:10.0.0.0/64', false ),
		);
	}

	/**
	 * The proxy list parses the documented constant formats.
	 */
	public function test_proxy_list_formats() {
		$this->assertSame( array( '10.0.0.0/8', '192.168.1.10', '2001:db8::/32' ), wpat_parse_proxy_list( " 10.0.0.0/8,192.168.1.10\n 2001:db8::/32 ," ) );
		$this->assertSame( array( '10.0.0.0/8', '192.168.1.10' ), wpat_parse_proxy_list( array( ' 10.0.0.0/8 ', '', 42, '192.168.1.10' ) ) );
		$this->assertSame( array(), wpat_parse_proxy_list( null ) );
	}

	/**
	 * A filter that returns a raw header instead of an address is ignored.
	 */
	public function test_filter_returning_a_non_address_is_ignored() {
		$this->request( '203.0.113.9', '6.6.6.6, 203.0.113.9' );

		add_filter(
			'wpat_client_ip',
			static function () {
				return isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) : '';
			}
		);

		$this->assertSame( '203.0.113.9', wpat_client_ip() );
	}

	/**
	 * A filter may still replace the address, or record none at all.
	 */
	public function test_filter_can_replace_or_drop_the_address() {
		$this->request( '203.0.113.9' );

		$replace = static function ( $ip, $remote ) {
			return '203.0.113.9' === $remote ? '2001:db8::1' : $ip;
		};

		add_filter( 'wpat_client_ip', $replace, 10, 2 );
		$this->assertSame( '2001:db8::1', wpat_client_ip() );
		remove_filter( 'wpat_client_ip', $replace, 10 );

		add_filter( 'wpat_client_ip', '__return_empty_string' );
		$this->assertSame( '', wpat_client_ip() );
	}

	/**
	 * No REMOTE_ADDR (CLI, cron) records no IP, whatever the header says.
	 */
	public function test_no_remote_addr_records_nothing() {
		$this->trust( array( '0.0.0.0/0' ) );
		$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.7';

		$this->assertSame( '', wpat_client_ip() );
	}

	/**
	 * End to end: a failed login with a forged header behind a proxy records the real client, and
	 * the chain still verifies.
	 */
	public function test_failed_login_records_the_real_client() {
		global $wpdb;

		WPAT_Recorder::instance()->flush();

		$table = WPAT_Migrations::events_table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Test fixture reset.
		$wpdb->query( "TRUNCATE TABLE {$table}" );
		delete_option( 'wpat_chain_head' );

		$this->trust( array( '10.0.0.0/8' ) );
		$this->request( '10.0.0.1', '127.0.0.1, 198.51.100.7' );

		do_action( 'wp_login_failed', 'admin' );

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Test assertion read.
		$this->assertSame( '198.51.100.7', $wpdb->get_var( "SELECT actor_ip FROM {$table} ORDER BY id DESC LIMIT 1" ) );

		$verifier = new WPAT_Verifier();
		$this->assertTrue( $verifier->run()['passed'] );
	}
}
