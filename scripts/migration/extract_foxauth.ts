import {
	optionalIntFlag,
	requireDatastore,
	requiredFlag,
	runCli
} from './args.js';

const USAGE = `Usage: bun run migration:extract-foxauth --source-bucket <id> --out <dir> [--retention-hours <1..168>] [--redact-secrets]`;

await runCli(USAGE, async (args) => {
	const sourceBucketId = requiredFlag(args, 'source-bucket');
	const outputDir = requiredFlag(args, 'out');
	const retentionHours = optionalIntFlag(args, 'retention-hours');
	const includeSecrets = !args.booleans.has('redact-secrets');

	requireDatastore();
	const { extractFoxAuthProject } =
		await import('../../lib/migration/extract_foxauth.js');

	const result = await extractFoxAuthProject({
		sourceBucketId,
		outputDir,
		retentionHours,
		includeSecrets
	});

	console.log(`exported: ${result.bundlePath}`);
	console.log(
		`users: ${result.usersPath} (${String(result.userCount)} record(s))`
	);
	console.log(`bundleSha256: ${result.bundleSha256}`);
	console.log(`usersSha256: ${result.usersSha256}`);
	return 0;
});
