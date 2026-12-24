import { MigrationError } from '../../lib/migration/errors.js';
import { extractClerkInstance } from '../../lib/migration/extractors/clerk.js';
import { optionalIntFlag, requiredFlag, runCli } from './args.js';

const USAGE = `Usage: CLERK_SECRET_KEY=<key> bun run migration:extract-clerk --source-issuer <url> --out <dir> [--api-base-url <url>] [--jwks <path>] [--retention-hours <1..168>] [--page-size <1..500>]`;

await runCli(USAGE, async (args) => {
	const secretKey = process.env.CLERK_SECRET_KEY?.trim() ?? '';
	if (secretKey === '') {
		throw new MigrationError(
			'validation_error',
			'missing required environment variable CLERK_SECRET_KEY',
			2
		);
	}
	const summary = await extractClerkInstance({
		sourceIssuer: requiredFlag(args, 'source-issuer'),
		secretKey,
		outputDir: requiredFlag(args, 'out'),
		apiBaseUrl: args.flags['api-base-url'],
		jwksPath: args.flags.jwks,
		retentionHours: optionalIntFlag(args, 'retention-hours'),
		pageSize: optionalIntFlag(args, 'page-size')
	});
	console.log(JSON.stringify(summary));
	return 0;
});
