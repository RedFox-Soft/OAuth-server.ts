import fs from 'node:fs/promises';
import path from 'node:path';

import { requireDatastore, requiredFlag, runCli } from './args.js';

const USAGE = `Usage: bun run migration:plan --package <dir> --target-bucket <id> [--decisions <path>] [--out-json <path>] [--out-md <path>]`;

await runCli(USAGE, async (args) => {
	const packageDir = requiredFlag(args, 'package');
	const targetBucketId = requiredFlag(args, 'target-bucket');
	const outJson = args.flags['out-json'] ?? path.join(packageDir, 'plan.json');
	const outMd = args.flags['out-md'] ?? path.join(packageDir, 'plan.md');

	let decisions: Record<string, unknown> | undefined;
	if (args.flags.decisions) {
		decisions = JSON.parse(
			await fs.readFile(args.flags.decisions, 'utf8')
		) as Record<string, unknown>;
	}

	requireDatastore();
	const { planMigration, renderPlanMarkdown } =
		await import('../../lib/migration/plan.js');

	const { plan } = await planMigration({
		packageDir,
		targetBucketId,
		decisions
	});

	await fs.writeFile(outJson, JSON.stringify(plan, null, 2), 'utf8');
	await fs.writeFile(outMd, renderPlanMarkdown(plan), 'utf8');

	console.log(`planHash: ${plan.planHash}`);
	console.log(`issuerCutoverMode: ${plan.issuerCutoverMode}`);
	console.log(`canApply: ${String(plan.canApply)}`);
	console.log(`wrote: ${outJson}, ${outMd}`);
	return plan.canApply ? 0 : 2;
});
