import { extractKeycloakRealm } from '../../lib/migration/extractors/keycloak.js';
import { optionalIntFlag, requiredFlag, runCli } from './args.js';

const USAGE = `Usage: bun run migration:extract-keycloak --input <path> --out <dir> --source-issuer <url> [--jwks <path>] [--retention-hours <1..168>] [--include-system-clients]`;

await runCli(USAGE, async (args) => {
	const summary = await extractKeycloakRealm({
		inputPath: requiredFlag(args, 'input'),
		outputDir: requiredFlag(args, 'out'),
		sourceIssuer: requiredFlag(args, 'source-issuer'),
		jwksPath: args.flags.jwks,
		retentionHours: optionalIntFlag(args, 'retention-hours'),
		includeSystemClients: args.booleans.has('include-system-clients')
	});

	console.log(`source: ${summary.source} (${summary.exportMode ?? 'full'})`);
	console.log(`bundle: ${summary.bundlePath}`);
	console.log(`users: ${summary.usersPath} (${String(summary.userCount)})`);
	console.log(`skipped: ${JSON.stringify(summary.skipped)}`);
	if (summary.osPermissionWarning) {
		console.warn(`warning: ${summary.osPermissionWarning}`);
	}
	return 0;
});
