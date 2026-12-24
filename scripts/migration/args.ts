import { selectBackend } from '../../lib/adapters/selectBackend.js';
import { MigrationError } from '../../lib/migration/errors.js';

export interface ParsedArgs {
	flags: Record<string, string | undefined>;
	multi: Record<string, string[] | undefined>;
	booleans: Set<string>;
}

const BOOLEAN_FLAGS = new Set([
	'resume',
	'overwrite-secrets',
	'redact-secrets',
	'include-system-clients',
	'omit-passwords',
	'generate-missing-ids',
	'help'
]);

const REPEATABLE_FLAGS = new Set(['ack']);

export function parseCliArgs(argv: readonly string[]): ParsedArgs {
	const flags: Record<string, string> = {};
	const multi: Record<string, string[]> = {};
	const booleans = new Set<string>();

	for (let i = 0; i < argv.length; i += 1) {
		const token = argv[i] ?? '';
		if (!token.startsWith('--')) {
			throw new MigrationError(
				'validation_error',
				`unexpected positional argument: ${token}`,
				2
			);
		}
		const name = token.slice(2);
		if (name === '') {
			throw new MigrationError('validation_error', 'empty flag name', 2);
		}
		if (BOOLEAN_FLAGS.has(name)) {
			booleans.add(name);
			continue;
		}
		if (i + 1 >= argv.length || argv[i + 1].startsWith('--')) {
			throw new MigrationError(
				'validation_error',
				`flag --${name} requires a value`,
				2
			);
		}
		const value = argv[i + 1];
		i += 1;
		if (REPEATABLE_FLAGS.has(name)) {
			(multi[name] ??= []).push(value);
		} else {
			flags[name] = value;
		}
	}

	return { flags, multi, booleans };
}

export function requiredFlag(args: ParsedArgs, name: string): string {
	const value = args.flags[name];
	if (value === undefined || value.trim() === '') {
		throw new MigrationError(
			'validation_error',
			`missing required flag --${name}`,
			2
		);
	}
	return value.trim();
}

export function optionalIntFlag(
	args: ParsedArgs,
	name: string
): number | undefined {
	const raw = args.flags[name];
	if (raw === undefined) return undefined;
	const parsed = Number(raw);
	if (!Number.isInteger(parsed)) {
		throw new MigrationError(
			'validation_error',
			`flag --${name} must be an integer`,
			2
		);
	}
	return parsed;
}

/* Checked before importing adapters so running without a datastore fails loudly instead of touching memory. */
export function requireDatastore(): void {
	if (selectBackend(process.env) === 'memory') {
		console.error(
			'no datastore is configured. Set MONGODB_URI or POSTGRES_URL.'
		);
		process.exit(1);
	}
}

export async function runCli(
	usage: string,
	main: (args: ParsedArgs) => Promise<number>
): Promise<never> {
	try {
		const args = parseCliArgs(process.argv.slice(2));
		if (args.booleans.has('help')) {
			console.log(usage);
			process.exit(0);
		}
		const exitCode = await main(args);
		process.exit(exitCode);
	} catch (error) {
		if (error instanceof MigrationError) {
			console.error(`error [${error.code}]: ${error.message}`);
			process.exit(error.exitCode);
		}
		const message =
			error instanceof Error ? error.message : 'unexpected migration failure';
		console.error(`error: ${message}`);
		process.exit(1);
	}
}
