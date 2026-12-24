import fs from 'node:fs/promises';

import {
	extractFirebaseAuth,
	type FirebaseHashConfig
} from '../../lib/migration/extractors/firebase.js';
import { MigrationError } from '../../lib/migration/errors.js';
import { optionalIntFlag, requiredFlag, runCli } from './args.js';

const USAGE = `Usage: bun run migration:extract-firebase --input <path> --out <dir> --source-issuer <url> [--hash-config <path>] [--omit-passwords] [--jwks <path>] [--retention-hours <1..168>]`;

await runCli(USAGE, async (args) => {
	let hashConfig: FirebaseHashConfig | undefined;
	if (args.flags['hash-config']) {
		try {
			hashConfig = JSON.parse(
				await fs.readFile(args.flags['hash-config'], 'utf8')
			) as FirebaseHashConfig;
		} catch {
			throw new MigrationError(
				'validation_error',
				`could not read or parse hash-config JSON: ${args.flags['hash-config']}`,
				2
			);
		}
	}

	const summary = await extractFirebaseAuth({
		inputPath: requiredFlag(args, 'input'),
		outputDir: requiredFlag(args, 'out'),
		sourceIssuer: requiredFlag(args, 'source-issuer'),
		hashConfig,
		omitPasswords: args.booleans.has('omit-passwords'),
		jwksPath: args.flags.jwks,
		retentionHours: optionalIntFlag(args, 'retention-hours')
	});

	console.log(`source: ${summary.source}`);
	console.log(`bundle: ${summary.bundlePath}`);
	console.log(`users: ${summary.usersPath} (${String(summary.userCount)})`);
	console.log(`skipped: ${JSON.stringify(summary.skipped)}`);
	if (summary.osPermissionWarning) {
		console.warn(`warning: ${summary.osPermissionWarning}`);
	}
	return 0;
});
