<?php
/**
 * WP-CLI commands.
 *
 * @package WP_Audit_Trail
 */

defined( 'ABSPATH' ) || exit;

/**
 * Handlers behind `wp audit`.
 *
 * Output goes through injectable callables so the handlers can be exercised in tests without a
 * WP-CLI harness. Handlers return the process exit code rather than halting, and the thin closure
 * registered with WP-CLI is what turns that into a real exit status.
 */
class WPAT_Cli {

	/**
	 * Standard output writer.
	 *
	 * @var callable
	 */
	private $out;

	/**
	 * Error output writer.
	 *
	 * @var callable
	 */
	private $err;

	/**
	 * Status output writer, kept off STDOUT so piped data stays clean.
	 *
	 * @var callable
	 */
	private $note;

	/**
	 * Builds a handler.
	 *
	 * @param callable|null $out  Receives ( string $text, bool $newline ).
	 * @param callable|null $err  Receives ( string $message ).
	 * @param callable|null $note Receives ( string $message ); defaults to STDERR.
	 */
	public function __construct( $out = null, $err = null, $note = null ) {
		$this->out  = is_callable( $out ) ? $out : array( $this, 'default_out' );
		$this->err  = is_callable( $err ) ? $err : array( $this, 'default_err' );
		$this->note = is_callable( $note ) ? $note : array( $this, 'default_note' );
	}

	/**
	 * Registers the commands with WP-CLI.
	 *
	 * @return void
	 */
	public static function register() {
		WP_CLI::add_command(
			'audit verify',
			static function ( $args, $assoc_args ) {
				$handler = new self();
				WP_CLI::halt( $handler->verify( $args, $assoc_args ) );
			},
			array(
				'shortdesc' => 'Verifies the audit chain and reports the first broken row, if any.',
				'synopsis'  => array(
					array(
						'type'     => 'assoc',
						'name'     => 'format',
						'optional' => true,
						'options'  => array( 'table', 'json' ),
						'default'  => 'table',
					),
				),
			)
		);

		WP_CLI::add_command(
			'audit export',
			static function ( $args, $assoc_args ) {
				$handler = new self();
				WP_CLI::halt( $handler->export( $args, $assoc_args ) );
			},
			array(
				'shortdesc' => 'Streams audit events as CSV or JSON, in chain order, with their hashes.',
				'synopsis'  => array(
					array(
						'type'        => 'assoc',
						'name'        => 'after',
						'optional'    => true,
						'description' => 'Only events at or after this UTC time (Y-m-d or Y-m-d H:i:s).',
					),
					array(
						'type'        => 'assoc',
						'name'        => 'before',
						'optional'    => true,
						'description' => 'Only events before this UTC time (Y-m-d or Y-m-d H:i:s).',
					),
					array(
						'type'        => 'assoc',
						'name'        => 'type',
						'optional'    => true,
						'description' => 'Only these event types, comma-separated.',
					),
					array(
						'type'        => 'assoc',
						'name'        => 'severity',
						'optional'    => true,
						'description' => 'Minimum severity, 1 to 4.',
					),
					array(
						'type'     => 'assoc',
						'name'     => 'format',
						'optional' => true,
						'options'  => array( 'csv', 'json' ),
						'default'  => 'csv',
					),
					array(
						'type'        => 'assoc',
						'name'        => 'output',
						'optional'    => true,
						'description' => 'Write to this file instead of STDOUT.',
					),
				),
			)
		);
	}

	/**
	 * Runs a verification.
	 *
	 * @param array $args       Positional arguments (unused).
	 * @param array $assoc_args Associative arguments; supports `format`.
	 * @return int Exit code: 0 intact, 1 verification failed, 2 usage error.
	 */
	public function verify( $args = array(), $assoc_args = array() ) {
		unset( $args );

		$format = isset( $assoc_args['format'] ) ? (string) $assoc_args['format'] : 'table';

		if ( ! in_array( $format, array( 'table', 'json' ), true ) ) {
			call_user_func( $this->err, 'Invalid --format value. Use table or json.' );

			return 2;
		}

		$verifier = new WPAT_Verifier();
		$header   = false;

		$progress = function ( $state ) use ( &$header, $format ) {
			if ( 'json' === $format ) {
				return;
			}

			if ( ! $header ) {
				$header = true;
				$chunks = max( 1, (int) ceil( (int) $state['total_rows'] / WPAT_Verifier::CHUNK ) );

				call_user_func(
					$this->out,
					sprintf(
						'Verifying %s rows in %d chunks...',
						number_format_i18n( (int) $state['total_rows'] ),
						$chunks
					),
					true
				);
			}

			call_user_func( $this->out, '.', false );
		};

		$result = $verifier->run( $progress );
		$report = is_array( $result['report'] ) ? $result['report'] : array();

		if ( 'json' === $format ) {
			$json = wp_json_encode( $report );
			call_user_func( $this->out, false === $json ? '{}' : $json, true );

			return $result['passed'] ? 0 : 1;
		}

		call_user_func( $this->out, '', true );

		if ( $result['passed'] ) {
			$this->print_pass( $report );

			return 0;
		}

		$this->print_failure( $report );

		return 1;
	}

	/**
	 * Exports events.
	 *
	 * Everything is validated before anything is opened or written, so a usage error never
	 * leaves a partial file behind. The row count goes to the status writer (STDERR), never to
	 * the data stream. Every export that reached the writer, complete or not, is itself
	 * recorded as an `audit.exported` event; usage errors read nothing and record nothing.
	 *
	 * @param array         $args       Positional arguments (unused).
	 * @param array         $assoc_args Supports after, before, type, severity, format, output.
	 * @param resource|null $stream     Stream to write to when no --output is given; STDOUT by default.
	 * @return int Exit code: 0 written, 1 the write failed, 2 usage error.
	 */
	public function export( $args = array(), $assoc_args = array(), $stream = null ) {
		unset( $args );

		$format = isset( $assoc_args['format'] ) ? (string) $assoc_args['format'] : 'csv';

		if ( ! in_array( $format, array( 'csv', 'json' ), true ) ) {
			call_user_func( $this->err, 'Invalid --format value. Use csv or json.' );

			return 2;
		}

		$filters = WPAT_Exporter::parse_filters( $assoc_args );

		if ( is_wp_error( $filters ) ) {
			call_user_func( $this->err, $filters->get_error_message() );

			return 2;
		}

		$path   = isset( $assoc_args['output'] ) ? (string) $assoc_args['output'] : '';
		$handle = $stream;

		if ( '' !== $path ) {
			if ( is_dir( $path ) ) {
				call_user_func( $this->err, 'Invalid --output value. It is a directory.' );

				return 2;
			}

			// The export holds IP addresses, user agents and logins, so a file this command creates
			// is readable by its owner only. An existing path (a file, or /dev/stdout) keeps the
			// permissions it already has.
			$previous_umask = file_exists( $path ) ? null : umask( 0077 );

			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- Streaming export; the failure is reported below.
			$handle = @fopen( $path, 'wb' );

			if ( null !== $previous_umask ) {
				umask( $previous_umask );
			}

			if ( false === $handle ) {
				call_user_func( $this->err, sprintf( 'Could not open %s for writing.', $path ) );

				return 2;
			}
		} elseif ( ! is_resource( $handle ) ) {
			$handle = defined( 'STDOUT' ) ? STDOUT : fopen( 'php://output', 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Standard output stream.
		}

		$exporter = new WPAT_Exporter( $filters );
		$result   = 'json' === $format ? $exporter->write_json( $handle ) : $exporter->write_csv( $handle );

		if ( '' !== $path ) {
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the handle opened above.
		}

		$exporter->record_export( $result, $format, '' !== $path ? $path : 'stdout' );

		if ( is_wp_error( $result ) ) {
			call_user_func( $this->err, $result->get_error_message() );

			return 1;
		}

		call_user_func(
			$this->note,
			'' !== $path
				? sprintf( 'Exported %s rows to %s', number_format_i18n( $result ), $path )
				: sprintf( 'Exported %s rows.', number_format_i18n( $result ) )
		);

		return 0;
	}

	/**
	 * Prints a passing report.
	 *
	 * @param array $report Report body.
	 * @return void
	 */
	private function print_pass( array $report ) {
		call_user_func(
			$this->out,
			sprintf(
				'Chain intact. %s rows verified, %s anchors, lifetime entries %s.',
				number_format_i18n( (int) $report['verified_rows'] ),
				number_format_i18n( (int) $report['anchors_seen'] ),
				number_format_i18n( (int) $report['entry_count'] )
			),
			true
		);

		if ( '' !== (string) $report['sealed_at'] ) {
			call_user_func(
				$this->out,
				sprintf(
					'Head: %s (sealed %s UTC)',
					substr( (string) $report['head_hash'], 0, 16 ),
					(string) $report['sealed_at']
				),
				true
			);
		}
	}

	/**
	 * Prints a failing report.
	 *
	 * @param array $report Report body.
	 * @return void
	 */
	private function print_failure( array $report ) {
		call_user_func( $this->err, (string) $report['message'] );
		call_user_func( $this->out, sprintf( '  kind:     %s', (string) $report['kind'] ), true );
		call_user_func( $this->out, sprintf( '  expected: %s', (string) $report['expected'] ), true );
		call_user_func( $this->out, sprintf( '  actual:   %s', (string) $report['actual'] ), true );
	}

	/**
	 * Default standard output writer.
	 *
	 * @param string $text    Text to write.
	 * @param bool   $newline Whether to append a newline.
	 * @return void
	 */
	private function default_out( $text, $newline = true ) {
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Terminal output, not HTML.
		echo $text . ( $newline ? "\n" : '' );
	}

	/**
	 * Default status writer: STDERR, so piped export data stays clean.
	 *
	 * @param string $message Message to write.
	 * @return void
	 */
	private function default_note( $message ) {
		if ( defined( 'STDERR' ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Terminal output.
			fwrite( STDERR, $message . "\n" );
		}
	}

	/**
	 * Default error output writer.
	 *
	 * @param string $message Message to write.
	 * @return void
	 */
	private function default_err( $message ) {
		if ( class_exists( 'WP_CLI' ) ) {
			WP_CLI::error( $message, false );

			return;
		}

		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Terminal output, not HTML.
		echo 'Error: ' . $message . "\n";
	}
}
