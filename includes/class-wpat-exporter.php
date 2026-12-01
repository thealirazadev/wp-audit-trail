<?php
/**
 * Streaming export of the audit log.
 *
 * @package WP_Audit_Trail
 */

defined( 'ABSPATH' ) || exit;

/**
 * Writes a filtered slice of the log as CSV or JSON, one batch of rows at a time.
 *
 * Memory stays O(batch) whatever the table size: rows are read by keyset pagination on the
 * primary key, never OFFSET, and written to the stream as they are read. The slice is fixed when
 * the export starts (rows with an id above the tail at that moment are left out), so an export
 * taken on a busy site is still one contiguous, re-verifiable piece of the chain.
 *
 * Shared by `wp audit export` and, when the admin screens land, the admin-post export action.
 * Both record the export itself as an `audit.exported` event through record_export(), because
 * taking a copy of the log out of WordPress is exactly what an audit trail must not miss.
 */
class WPAT_Exporter {

	/**
	 * Rows read and written per query.
	 */
	const BATCH = 1000;

	/**
	 * Exported columns, in order. Matches the CSV header in docs/api-contracts.md.
	 *
	 * @var string[]
	 */
	const COLUMNS = array(
		'id',
		'occurred_at',
		'event_type',
		'severity',
		'actor_id',
		'actor_login',
		'actor_ip',
		'actor_ua',
		'object_type',
		'object_id',
		'object_label',
		'summary',
		'payload',
		'prev_hash',
		'entry_hash',
	);

	/**
	 * Columns exported as JSON integers.
	 *
	 * @var string[]
	 */
	const INT_COLUMNS = array( 'id', 'severity', 'actor_id' );

	/**
	 * Validated filters.
	 *
	 * @var array{after: string, before: string, types: string[], min_severity: int}
	 */
	private $filters;

	/**
	 * Lowest and highest row id handed to a writer by the last each_batch() run, 0 when none.
	 *
	 * @var int[]
	 */
	private $id_range = array( 0, 0 );

	/**
	 * Builds an exporter over already validated filters.
	 *
	 * @param array $filters Output of parse_filters().
	 */
	public function __construct( array $filters = array() ) {
		$this->filters = array_merge(
			array(
				'after'        => '',
				'before'       => '',
				'types'        => array(),
				'min_severity' => 0,
			),
			$filters
		);
	}

	/**
	 * Validates raw filter input.
	 *
	 * Dates are UTC and accept `Y-m-d` or `Y-m-d H:i:s`. `after` is inclusive and `before` is
	 * exclusive, so `--after=2026-07-01 --before=2026-08-01` is exactly July. A date-only value
	 * means midnight at the start of that day.
	 *
	 * @param array $raw Keys after, before, type (comma-separated string or list), severity.
	 * @return array|WP_Error Filters, or wpat_invalid_input naming the field.
	 */
	public static function parse_filters( array $raw ) {
		$filters = array(
			'after'        => '',
			'before'       => '',
			'types'        => array(),
			'min_severity' => 0,
		);

		foreach ( array( 'after', 'before' ) as $field ) {
			if ( ! isset( $raw[ $field ] ) || '' === (string) $raw[ $field ] ) {
				continue;
			}

			$value = self::parse_datetime( (string) $raw[ $field ] );

			if ( null === $value ) {
				return new WP_Error(
					'wpat_invalid_input',
					sprintf( 'Invalid --%s value. Use Y-m-d or Y-m-d H:i:s (UTC).', $field )
				);
			}

			$filters[ $field ] = $value;
		}

		if ( '' !== $filters['after'] && '' !== $filters['before'] && $filters['after'] >= $filters['before'] ) {
			return new WP_Error( 'wpat_invalid_input', 'Invalid --before value. It must be later than --after.' );
		}

		if ( isset( $raw['type'] ) && '' !== $raw['type'] ) {
			$types = is_array( $raw['type'] ) ? $raw['type'] : explode( ',', (string) $raw['type'] );

			foreach ( $types as $type ) {
				$type = trim( (string) $type );

				if ( '' === $type ) {
					continue;
				}

				if ( 1 !== preg_match( '/^[a-z0-9_]+\.[a-z0-9_]+$/', $type ) || strlen( $type ) > 64 ) {
					return new WP_Error(
						'wpat_invalid_input',
						sprintf( 'Invalid --type value "%s". Use event types like auth.login_failed.', $type )
					);
				}

				$filters['types'][] = $type;
			}

			$filters['types'] = array_values( array_unique( $filters['types'] ) );
		}

		if ( isset( $raw['severity'] ) && '' !== (string) $raw['severity'] ) {
			$severity = (string) $raw['severity'];

			if ( 1 !== preg_match( '/^[1-4]$/', $severity ) ) {
				return new WP_Error( 'wpat_invalid_input', 'Invalid --severity value. Use a minimum severity from 1 to 4.' );
			}

			$filters['min_severity'] = (int) $severity;
		}

		return $filters;
	}

	/**
	 * Parses a strict UTC date or datetime.
	 *
	 * @param string $value Input.
	 * @return string|null `Y-m-d H:i:s`, or null when invalid.
	 */
	private static function parse_datetime( $value ) {
		$value   = trim( $value );
		$utc     = new DateTimeZone( 'UTC' );
		$formats = array(
			'!Y-m-d H:i:s' => 'Y-m-d H:i:s',
			'!Y-m-d'       => 'Y-m-d',
		);

		foreach ( $formats as $format => $echo ) {
			$parsed = DateTimeImmutable::createFromFormat( $format, $value, $utc );

			// The round trip rejects rolled-over dates such as 2026-02-30.
			if ( false !== $parsed && $parsed->format( $echo ) === $value ) {
				return $parsed->format( 'Y-m-d H:i:s' );
			}
		}

		return null;
	}

	/**
	 * Calls back once per batch of matching rows, in chain order.
	 *
	 * @param callable $callback Receives ( array[] $rows ); return false to stop early.
	 * @return int Rows passed to the callback.
	 */
	public function each_batch( callable $callback ) {
		global $wpdb;

		$table = WPAT_Migrations::events_table();

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Table name is built from $wpdb->prefix; the log is deliberately uncached.
		$ceiling = (int) $wpdb->get_var( "SELECT MAX(id) FROM {$table}" );
		$cursor  = 0;
		$total   = 0;

		$this->id_range = array( 0, 0 );

		list( $where, $args ) = $this->where();

		while ( $cursor < $ceiling ) {
			$sql = "SELECT * FROM {$table} WHERE id > %d AND id <= %d{$where} ORDER BY id ASC LIMIT %d";

			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Every value is a placeholder; $where holds only placeholders built in where().
			$rows = $wpdb->get_results( $wpdb->prepare( $sql, array_merge( array( $cursor, $ceiling ), $args, array( self::BATCH ) ) ), ARRAY_A );

			if ( empty( $rows ) ) {
				break;
			}

			$total += count( $rows );
			$cursor = (int) $rows[ count( $rows ) - 1 ]['id'];

			$this->id_range = array( $this->id_range[0] > 0 ? $this->id_range[0] : (int) $rows[0]['id'], $cursor );

			if ( false === call_user_func( $callback, $rows ) ) {
				break;
			}

			if ( count( $rows ) < self::BATCH ) {
				break;
			}
		}

		return $total;
	}

	/**
	 * Builds the filter clause.
	 *
	 * @return array{0: string, 1: array} SQL fragment of placeholders, and its arguments.
	 */
	private function where() {
		$sql  = '';
		$args = array();

		if ( '' !== $this->filters['after'] ) {
			$sql   .= ' AND occurred_at >= %s';
			$args[] = $this->filters['after'];
		}

		if ( '' !== $this->filters['before'] ) {
			$sql   .= ' AND occurred_at < %s';
			$args[] = $this->filters['before'];
		}

		if ( ! empty( $this->filters['types'] ) ) {
			$sql .= ' AND event_type IN (' . implode( ', ', array_fill( 0, count( $this->filters['types'] ), '%s' ) ) . ')';
			$args = array_merge( $args, $this->filters['types'] );
		}

		if ( $this->filters['min_severity'] > 0 ) {
			$sql   .= ' AND severity >= %d';
			$args[] = (int) $this->filters['min_severity'];
		}

		return array( $sql, $args );
	}

	/**
	 * Writes the slice as RFC 4180 CSV with a header row.
	 *
	 * @param resource $handle Writable stream.
	 * @return int|WP_Error Rows written, or wpat_server_error when the stream refused a write.
	 */
	public function write_csv( $handle ) {
		if ( ! $this->put_csv( $handle, self::COLUMNS ) ) {
			return $this->write_error( 0 );
		}

		$failed  = false;
		$written = 0;

		$this->each_batch(
			function ( array $rows ) use ( $handle, &$failed, &$written ) {
				foreach ( $rows as $row ) {
					$cells = array();

					foreach ( self::COLUMNS as $column ) {
						$cells[] = self::csv_cell( isset( $row[ $column ] ) ? (string) $row[ $column ] : '' );
					}

					if ( ! $this->put_csv( $handle, $cells ) ) {
						$failed = true;

						return false;
					}

					++$written;
				}

				return true;
			}
		);

		return $failed ? $this->write_error( $written ) : $written;
	}

	/**
	 * Writes the slice as one JSON array of row objects.
	 *
	 * Integers stay integers and `payload` stays the exact stored JSON string, so each element
	 * re-hashes to its entry_hash with WPAT_Chain::entry_hash() and no CSV unescaping.
	 *
	 * @param resource $handle Writable stream.
	 * @return int|WP_Error Rows written, or wpat_server_error when the stream refused a write.
	 */
	public function write_json( $handle ) {
		if ( ! $this->put( $handle, '[' ) ) {
			return $this->write_error( 0 );
		}

		$failed  = false;
		$written = 0;

		$this->each_batch(
			function ( array $rows ) use ( $handle, &$failed, &$written ) {
				foreach ( $rows as $row ) {
					$item = array();

					foreach ( self::COLUMNS as $column ) {
						$value = isset( $row[ $column ] ) ? $row[ $column ] : null;

						if ( in_array( $column, self::INT_COLUMNS, true ) ) {
							$value = (int) $value;
						} elseif ( null !== $value ) {
							$value = (string) $value;
						}

						$item[ $column ] = $value;
					}

					$json = wp_json_encode( $item, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );

					if ( false === $json || ! $this->put( $handle, ( $written > 0 ? ",\n" : "\n" ) . $json ) ) {
						$failed = true;

						return false;
					}

					++$written;
				}

				return true;
			}
		);

		if ( $failed || ! $this->put( $handle, ( $written > 0 ? "\n" : '' ) . "]\n" ) ) {
			return $this->write_error( $written );
		}

		return $written;
	}

	/**
	 * Records that this export happened, as a chained `audit.exported` event.
	 *
	 * Call it once the writer has returned, whether it succeeded or not: a failed export may
	 * still have sent rows out. The event is written after the slice was fixed, so it is never
	 * part of the export it describes, and at warning severity, so it is committed before the
	 * process exits. The acting user is whoever is current (`--user` under WP-CLI).
	 *
	 * @param int|WP_Error $result      What write_csv() or write_json() returned.
	 * @param string       $format      csv or json.
	 * @param string       $destination Where the rows went: a file path, `stdout`, or `download`.
	 * @return void
	 */
	public function record_export( $result, $format, $destination ) {
		$complete = ! is_wp_error( $result );
		$rows     = $complete ? (int) $result : (int) $result->get_error_data( 'wpat_server_error' );

		WPAT_Recorder::instance()->record(
			array(
				'event_type'   => 'audit.exported',
				'severity'     => 3,
				'object_type'  => 'audit',
				'object_id'    => 'export',
				'object_label' => (string) $destination,
				'summary'      => sprintf(
					/* translators: 1: number of events, 2: export format, 3: file path, stdout, or download. */
					__( 'Exported %1$d audit events as %2$s to %3$s', 'wp-audit-trail' ),
					$rows,
					strtoupper( (string) $format ),
					(string) $destination
				),
				'payload'      => array(
					'format'      => (string) $format,
					'destination' => (string) $destination,
					'rows'        => $rows,
					'complete'    => $complete,
					'first_id'    => $this->id_range[0],
					'last_id'     => $this->id_range[1],
					'filters'     => array(
						'after'        => $this->filters['after'],
						'before'       => $this->filters['before'],
						'types'        => array_values( $this->filters['types'] ),
						'min_severity' => (int) $this->filters['min_severity'],
					),
				),
			)
		);
	}

	/**
	 * Neutralizes a cell a spreadsheet would treat as a formula.
	 *
	 * A cell starting with `=`, `+`, `-`, `@`, a tab, or a carriage return gets a leading `'`.
	 * A cell that already starts with `'` gets one too, so the rule is reversible without
	 * ambiguity: to recover the stored value, drop the first character of any cell that starts
	 * with `'`. Offline verification needs the exact stored values; the JSON format provides
	 * them with no unescaping at all.
	 *
	 * @param string $value Stored value.
	 * @return string Cell value.
	 */
	public static function csv_cell( $value ) {
		$value = (string) $value;

		if ( '' !== $value && false !== strpos( "=+-@\t\r'", $value[0] ) ) {
			return "'" . $value;
		}

		return $value;
	}

	/**
	 * Writes one CSV record.
	 *
	 * @param resource $handle Stream.
	 * @param string[] $cells  Cells.
	 * @return bool Whether the write succeeded.
	 */
	private function put_csv( $handle, array $cells ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fputcsv -- Streaming to an open handle; WP_Filesystem cannot stream.
		return false !== fputcsv( $handle, $cells, ',', '"', '' );
	}

	/**
	 * Writes a string.
	 *
	 * @param resource $handle Stream.
	 * @param string   $text   Text.
	 * @return bool Whether the whole string was written.
	 */
	private function put( $handle, $text ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Streaming to an open handle; WP_Filesystem cannot stream.
		return strlen( $text ) === fwrite( $handle, $text );
	}

	/**
	 * Builds the error for a stream that stopped accepting writes.
	 *
	 * @param int $written Rows written before the failure.
	 * @return WP_Error Error, with the rows written as its data.
	 */
	private function write_error( $written ) {
		return new WP_Error(
			'wpat_server_error',
			sprintf( 'Writing the export failed after %d rows.', (int) $written ),
			(int) $written
		);
	}
}
