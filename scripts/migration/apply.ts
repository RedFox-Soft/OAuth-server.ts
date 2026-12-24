import fs from 'node:fs/promises';
import path from 'node:path';

import { requireDatastore, requiredFlag, runCli } from './args.js';

const USAGE = `Usage: bun run migration:apply --package <dir> --target-bucket <id> --confirm <planHash> --job-id <id> [--resume] [--decisions <path>] [--checkpoint-dir <dir>] [--secrets-out <path>] [--secrets-format json|env] [--overwrite-secrets] [--out-md <path>]`;

await runCli(USAGE, async (args) => {
	const packageDir = requiredFlag(args, 'package');
	const targetBucketId = requiredFlag(args, 'target-bucket');
	const confirmPlanHash = requiredFlag(args, 'confirm');
	const jobId = requiredFlag(args, 'job-id');
	const checkpointDir =
		args.flags['checkpoint-dir'] ?? '.foxauth-migration-checkpoints';
	const secretsFormat = args.flags['secrets-format'] === 'env' ? 'env' : 'json';
	const outMd = args.flags['out-md'] ?? path.join(packageDir, 'cutover.md');

	let decisions: Record<string, unknown> | undefined;
	if (args.flags.decisions) {
		decisions = JSON.parse(
			await fs.readFile(args.flags.decisions, 'utf8')
		) as Record<string, unknown>;
	}

	requireDatastore();
	const { applyMigration, renderCutoverMarkdown } =
		await import('../../lib/migration/apply.js');
	const { FileCheckpointStore } =
		await import('../../lib/migration/checkpoint.js');

	const report = await applyMigration({
		packageDir,
		targetBucketId,
		confirmPlanHash,
		jobId,
		decisions,
		checkpointStore: new FileCheckpointStore(checkpointDir),
		resume: args.booleans.has('resume'),
		rotatedSecretsPath: args.flags['secrets-out'],
		rotatedSecretsFormat: secretsFormat,
		overwriteSecrets: args.booleans.has('overwrite-secrets')
	});

	await fs.writeFile(outMd, renderCutoverMarkdown(report), 'utf8');
	console.log(`jobId: ${report.jobId}`);
	console.log(`status: ${report.status}`);
	console.log(`rotatedSecretsCount: ${String(report.rotatedSecretsCount)}`);
	if (report.osPermissionWarning) {
		console.warn(`warning: ${report.osPermissionWarning}`);
	}
	console.log(`wrote: ${outMd}`);
	return report.status === 'completed' ? 0 : 1;
});
