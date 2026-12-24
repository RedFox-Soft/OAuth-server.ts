import fs from 'node:fs/promises';

import { requireDatastore, requiredFlag, runCli } from './args.js';

const USAGE = `Usage: bun run migration:verify --package <dir> --target-bucket <id> --plan-hash <planHash> [--plan-file <path>] [--ack <stepId>]... [--decisions <path>] [--out-json <path>] [--out-md <path>]`;

await runCli(USAGE, async (args) => {
	const packageDir = requiredFlag(args, 'package');
	const targetBucketId = requiredFlag(args, 'target-bucket');
	const planHash = requiredFlag(args, 'plan-hash');
	const acknowledgedSteps = args.multi.ack ?? [];

	let decisions: Record<string, unknown> | undefined;
	if (args.flags.decisions) {
		decisions = JSON.parse(
			await fs.readFile(args.flags.decisions, 'utf8')
		) as Record<string, unknown>;
	}

	requireDatastore();
	const { verifyMigration, renderVerifyMarkdown } =
		await import('../../lib/migration/verify.js');

	const report = await verifyMigration({
		packageDir,
		targetBucketId,
		planHash,
		decisions,
		acknowledgedSteps,
		planFile: args.flags['plan-file']
	});

	if (args.flags['out-json']) {
		await fs.writeFile(
			args.flags['out-json'],
			JSON.stringify(report, null, 2),
			'utf8'
		);
	}
	if (args.flags['out-md']) {
		await fs.writeFile(
			args.flags['out-md'],
			renderVerifyMarkdown(report),
			'utf8'
		);
	}

	console.log(`verdict: ${report.verdict}`);
	for (const check of report.checks) {
		console.log(
			`  [${check.status.toUpperCase()}] ${check.label}: ${check.detail}`
		);
	}
	return report.verdict === 'GO' ? 0 : 5;
});
