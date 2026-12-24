import fs from 'node:fs/promises';

import {
	extractCsvUsers,
	type CsvColumnMapping
} from '../../lib/migration/extractors/csv.js';
import { MigrationError } from '../../lib/migration/errors.js';
import { optionalIntFlag, requiredFlag, runCli } from './args.js';

const USAGE = `Usage: bun run migration:extract-csv --input <path> --out <dir> --source-issuer <url> [--mapping <path>] [--delimiter <char>] [--group-separator <char>] [--generate-missing-ids] [--jwks <path>] [--retention-hours <1..168>]`;

await runCli(USAGE, async (args) => {
	let mapping: CsvColumnMapping | undefined;
	if (args.flags.mapping) {
		try {
			mapping = JSON.parse(
				await fs.readFile(args.flags.mapping, 'utf8')
			) as CsvColumnMapping;
		} catch {
			throw new MigrationError(
				'validation_error',
				`could not read or parse CSV mapping JSON: ${args.flags.mapping}`,
				2
			);
		}
	}

	const summary = await extractCsvUsers({
		inputPath: requiredFlag(args, 'input'),
		outputDir: requiredFlag(args, 'out'),
		sourceIssuer: requiredFlag(args, 'source-issuer'),
		mapping,
		delimiter: args.flags.delimiter,
		groupSeparator: args.flags['group-separator'],
		generateMissingIds: args.booleans.has('generate-missing-ids'),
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
