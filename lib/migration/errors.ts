export type MigrationErrorCode =
	| 'validation_error'
	| 'confirmation_refused'
	| 'checkpoint_mismatch'
	| 'forbidden_target'
	| 'secret_file_exists'
	| 'io_error'
	| 'auth_error'
	| 'not_found'
	| 'network_error'
	| 'rate_limited';

export type MigrationExitCode = 1 | 2 | 3 | 4;

/*
 * Structured error carried across lib/migration/ and scripts/migration/ so every CLI entry point maps
 * failures to documented exit codes without leaking secret payloads in messages or details.
 */
export class MigrationError extends Error {
	constructor(
		readonly code: MigrationErrorCode,
		message: string,
		readonly exitCode: MigrationExitCode,
		readonly details?: Record<string, unknown>
	) {
		super(message);
		this.name = 'MigrationError';
	}
}
