<?php
/**
 * Shared helper functions.
 *
 * @package WP_Audit_Trail
 */

defined( 'ABSPATH' ) || exit;

/**
 * Writes one structured log line to the PHP error log.
 *
 * Format is `wpat.{area}.{action} {json context}` so lines are greppable and machine-parsable.
 * Never pass secrets, payload bodies, or the chain key in the context.
 *
 * @param string $event_key Dotted key, for example `flush.spilled`.
 * @param array  $context   Context values; must be JSON encodable.
 * @return void
 */
function wpat_log( $event_key, array $context = array() ) {
	$json = wp_json_encode( $context );

	if ( false === $json ) {
		$json = '{"wpat_context_encode_failed":true}';
	}

	// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Structured logging is the documented error channel for this plugin.
	error_log( sprintf( 'wpat.%s %s', $event_key, $json ) );
}

/**
 * Returns the plugin settings merged over the documented defaults.
 *
 * @return array Settings array.
 */
function wpat_settings() {
	$defaults = array(
		'retention_days'   => 90,
		'digest_enabled'   => false,
		'digest_recipient' => get_option( 'admin_email' ),
		'scan_enabled'     => false,
		'scan_time_budget' => 20,
	);

	$stored = get_option( 'wpat_settings', array() );

	if ( ! is_array( $stored ) ) {
		$stored = array();
	}

	return array_merge( $defaults, $stored );
}

/**
 * Returns the reverse proxies whose forwarding header may be believed.
 *
 * The list comes from the `WPAT_TRUSTED_PROXIES` constant in wp-config.php (a comma- or
 * space-separated string, or an array, of IP addresses and CIDR ranges such as `10.0.0.0/8` or
 * `2001:db8::/32`) and then the `wpat_trusted_proxies` filter. It is kept out of the database on
 * purpose: whoever can rewrite options must not be able to decide which IP the log attributes
 * the next events to.
 *
 * @return string[] Addresses and CIDR ranges, unvalidated.
 */
function wpat_trusted_proxies() {
	$proxies = defined( 'WPAT_TRUSTED_PROXIES' ) ? wpat_parse_proxy_list( WPAT_TRUSTED_PROXIES ) : array();

	/**
	 * Filters the reverse proxies whose forwarding header is trusted.
	 *
	 * @param string[] $proxies IP addresses and CIDR ranges.
	 */
	$proxies = apply_filters( 'wpat_trusted_proxies', $proxies );

	return wpat_parse_proxy_list( $proxies );
}

/**
 * Normalizes a trusted proxy list.
 *
 * @param mixed $raw A comma- or space-separated string, or an array of strings.
 * @return string[] Non-empty, trimmed entries.
 */
function wpat_parse_proxy_list( $raw ) {
	if ( is_string( $raw ) ) {
		$raw = preg_split( '/[\s,]+/', $raw, -1, PREG_SPLIT_NO_EMPTY );
	}

	if ( ! is_array( $raw ) ) {
		return array();
	}

	return array_values( array_filter( array_map( 'trim', array_filter( $raw, 'is_string' ) ), 'strlen' ) );
}

/**
 * Returns the request header a trusted proxy puts the client address in.
 *
 * `X-Forwarded-For` by default. Set `WPAT_CLIENT_IP_HEADER` (or use the `wpat_client_ip_header`
 * filter) for proxies that send a single-value header instead, such as `CF-Connecting-IP` or
 * `X-Real-IP`. A single-value header is read as a list of one.
 *
 * @return string Header name.
 */
function wpat_client_ip_header() {
	$header = defined( 'WPAT_CLIENT_IP_HEADER' ) ? (string) WPAT_CLIENT_IP_HEADER : 'X-Forwarded-For';

	/**
	 * Filters the header read for the client address behind a trusted proxy.
	 *
	 * @param string $header Header name, for example X-Forwarded-For.
	 */
	$header = apply_filters( 'wpat_client_ip_header', $header );

	if ( ! is_string( $header ) || 1 !== preg_match( '/^[A-Za-z0-9-]+$/', $header ) ) {
		return 'X-Forwarded-For';
	}

	return $header;
}

/**
 * Parses one address from a forwarding header.
 *
 * Accepts a bare IPv4 or IPv6 address, an IPv4 address with a port (`203.0.113.9:4711`), and a
 * bracketed IPv6 address with or without a port (`[2001:db8::1]:4711`), which some load
 * balancers send.
 *
 * @param string $hop One comma-separated entry.
 * @return string Validated address, or an empty string when the entry is not an address.
 */
function wpat_parse_forwarded_ip( $hop ) {
	$hop = trim( (string) $hop );

	if ( 1 === preg_match( '/^\[([0-9A-Fa-f:.]+)\](?::\d{1,5})?$/', $hop, $match ) ) {
		$hop = $match[1];
	} elseif ( 1 === preg_match( '/^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/', $hop, $match ) ) {
		$hop = $match[1];
	}

	$valid = filter_var( $hop, FILTER_VALIDATE_IP );

	return false === $valid ? '' : $valid;
}

/**
 * Packs an address for range matching, unwrapping IPv4-mapped IPv6 (`::ffff:10.0.0.1`).
 *
 * @param string $ip Address.
 * @return string|false 4 or 16 bytes, or false when it is not an address.
 */
function wpat_pack_ip( $ip ) {
	if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
		return false;
	}

	$packed = inet_pton( $ip );

	if ( false !== $packed && 16 === strlen( $packed ) && str_repeat( "\0", 10 ) . "\xff\xff" === substr( $packed, 0, 12 ) ) {
		return substr( $packed, 12 );
	}

	return $packed;
}

/**
 * Whether an address falls inside an address or CIDR range.
 *
 * An entry that is not a valid address or range never matches, so a typo in the trusted proxy
 * list fails closed: the proxy is simply not trusted and its own address is recorded.
 *
 * @param string $ip    Address.
 * @param string $range Address, or address/prefix length.
 * @return bool True when the address is inside the range.
 */
function wpat_ip_in_range( $ip, $range ) {
	$parts  = explode( '/', trim( (string) $range ), 2 );
	$net    = wpat_pack_ip( $parts[0] );
	$packed = wpat_pack_ip( (string) $ip );

	if ( false === $net || false === $packed ) {
		return false;
	}

	$max  = strlen( $net ) * 8;
	$bits = $max;

	if ( isset( $parts[1] ) ) {
		if ( 1 !== preg_match( '/^\d{1,3}$/', $parts[1] ) ) {
			return false;
		}

		$bits = (int) $parts[1];

		// An IPv4-mapped IPv6 range such as ::ffff:10.0.0.0/104 was unwrapped to 4 bytes above.
		if ( 4 === strlen( $net ) && false !== strpos( $parts[0], ':' ) ) {
			$bits -= 96;
		}

		if ( $bits < 0 || $bits > $max ) {
			return false;
		}
	}

	if ( strlen( $net ) !== strlen( $packed ) ) {
		return false;
	}

	$bytes = intdiv( $bits, 8 );

	if ( substr( $net, 0, $bytes ) !== substr( $packed, 0, $bytes ) ) {
		return false;
	}

	$rest = $bits % 8;

	if ( 0 === $rest ) {
		return true;
	}

	$mask = ( 0xff << ( 8 - $rest ) ) & 0xff;

	return ( ord( $net[ $bytes ] ) & $mask ) === ( ord( $packed[ $bytes ] ) & $mask );
}

/**
 * Whether an address belongs to one of the trusted proxies.
 *
 * @param string   $ip      Address.
 * @param string[] $proxies Trusted proxies.
 * @return bool True when trusted.
 */
function wpat_is_trusted_proxy( $ip, array $proxies ) {
	foreach ( $proxies as $range ) {
		if ( wpat_ip_in_range( $ip, $range ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Returns the client IP for the current request.
 *
 * `REMOTE_ADDR` is the default and the only value taken on trust. The forwarding header is read
 * only when `REMOTE_ADDR` itself is one of the configured trusted proxies, and then it is walked
 * from the right: each proxy appends the address it received the request from, so the first
 * entry that is not a trusted proxy is the client. Anything to the left of that entry was
 * written by the client and is ignored, which is what makes a forged `X-Forwarded-For` useless.
 * A malformed entry stops the walk at the nearest trusted hop.
 *
 * @return string IP address, or an empty string in CLI and cron contexts.
 */
function wpat_client_ip() {
	$remote = '';

	if ( isset( $_SERVER['REMOTE_ADDR'] ) ) {
		$remote = wpat_parse_forwarded_ip( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) );
	}

	$ip      = $remote;
	$proxies = '' === $remote ? array() : wpat_trusted_proxies();

	if ( ! empty( $proxies ) && wpat_is_trusted_proxy( $remote, $proxies ) ) {
		$key = 'HTTP_' . strtoupper( str_replace( '-', '_', wpat_client_ip_header() ) );

		if ( isset( $_SERVER[ $key ] ) && is_string( $_SERVER[ $key ] ) ) {
			$hops = array_reverse( explode( ',', sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ) ) );

			// Bounded so an oversized header cannot turn every request into a long loop.
			foreach ( array_slice( $hops, 0, 32 ) as $hop ) {
				$candidate = wpat_parse_forwarded_ip( $hop );

				if ( '' === $candidate ) {
					break;
				}

				$ip = $candidate;

				if ( ! wpat_is_trusted_proxy( $candidate, $proxies ) ) {
					break;
				}
			}
		}
	}

	/**
	 * Filters the client IP recorded on audit events.
	 *
	 * Return an empty string to record no IP. Any other value that is not a valid IP address is
	 * ignored, so a filter that hands back a raw header cannot put arbitrary text in the log.
	 *
	 * @param string $ip     Resolved client IP, or an empty string.
	 * @param string $remote Validated REMOTE_ADDR, or an empty string.
	 */
	$filtered = apply_filters( 'wpat_client_ip', $ip, $remote );

	if ( '' === $filtered ) {
		return '';
	}

	$valid = is_string( $filtered ) ? filter_var( trim( $filtered ), FILTER_VALIDATE_IP ) : false;

	if ( false === $valid ) {
		wpat_log( 'client_ip.filter_invalid', array( 'type' => gettype( $filtered ) ) );

		return $ip;
	}

	return $valid;
}
