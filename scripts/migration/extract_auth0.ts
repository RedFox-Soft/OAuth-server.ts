import { MigrationError } from '../../lib/migration/errors.js';
import { extractAuth0Tenant } from '../../lib/migration/extractors/auth0.js';
import { optionalIntFlag, requiredFlag, runCli } from './args.js';

const USAGE = `Usage: AUTH0_MGMT_TOKEN=<token> bun run migration:extract-auth0 --domain <host> --out <dir> [--source-issuer <url>] [--api-base-url <url>] [--jwks <path>] [--password-export <path>] [--retention-hours <1..168>] [--page-size <1..100>]`;

await runCli(USAGE, async (args) => {
	const managementToken = process.env.AUTH0_MGMT_TOKEN?.trim() ?? '';
	if (managementToken === '') {
		throw new MigrationError(
			'validation_error',
			'missing required environment variable AUTH0_MGMT_TOKEN',
			2
		);
	}
	const summary = await extractAuth0Tenant({
		domain: requiredFlag(args, 'domain'),
		managementToken,
		outputDir: requiredFlag(args, 'out'),
		sourceIssuer: args.flags['source-issuer'],
		apiBaseUrl: args.flags['api-base-url'],
		jwksPath: args.flags.jwks,
		passwordExportPath: args.flags['password-export'],
		retentionHours: optionalIntFlag(args, 'retention-hours'),
		pageSize: optionalIntFlag(args, 'page-size')
	});
	console.log(JSON.stringify(summary));
	return 0;
});
