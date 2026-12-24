import { MigrationError } from '../../lib/migration/errors.js';
import { extractCognitoUserPool } from '../../lib/migration/extractors/cognito.js';
import { optionalIntFlag, requiredFlag, runCli } from './args.js';

const USAGE = `Usage: AWS_ACCESS_KEY_ID=<id> AWS_SECRET_ACCESS_KEY=<key> [AWS_SESSION_TOKEN=<token>] bun run migration:extract-cognito --user-pool-id <id> --region <region> --out <dir> [--source-issuer <url>] [--endpoint <url>] [--jwks <path>] [--retention-hours <1..168>] [--page-size <1..60>]`;

await runCli(USAGE, async (args) => {
	const accessKeyId = process.env.AWS_ACCESS_KEY_ID?.trim() ?? '';
	const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY?.trim() ?? '';
	if (accessKeyId === '' || secretAccessKey === '') {
		throw new MigrationError(
			'validation_error',
			'missing required environment variables AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY',
			2
		);
	}
	const sessionToken = process.env.AWS_SESSION_TOKEN?.trim() || undefined;
	const summary = await extractCognitoUserPool({
		userPoolId: requiredFlag(args, 'user-pool-id'),
		region: requiredFlag(args, 'region'),
		accessKeyId,
		secretAccessKey,
		...(sessionToken ? { sessionToken } : {}),
		outputDir: requiredFlag(args, 'out'),
		sourceIssuer: args.flags['source-issuer'],
		endpoint: args.flags.endpoint,
		jwksPath: args.flags.jwks,
		retentionHours: optionalIntFlag(args, 'retention-hours'),
		pageSize: optionalIntFlag(args, 'page-size')
	});
	console.log(JSON.stringify(summary));
	return 0;
});
