import fs from 'node:fs/promises';

import {
	adapter,
	getBucketGroupStore,
	getBucketKeysStore,
	getBucketStore,
	getProtectedResourceStore,
	getUserStore
} from '../adapters/index.js';
import { isAddressable } from '../admin/auth/bucketAddress.js';
import { issuerFor } from '../configs/issuer.js';
import { jwkKidOf } from './canonical.js';
import { MigrationError } from './errors.js';
import { planMigration } from './plan.js';
import {
	normalizeDecisions,
	type MigrationDecisions,
	type MigrationPlan,
	type VerifyCheck,
	type VerifyReport
} from './types.js';

export interface VerifyMigrationInput {
	packageDir: string;
	targetBucketId: string;
	planHash: string;
	decisions?: Partial<MigrationDecisions>;
	acknowledgedSteps?: string[];
	planFile?: string;
}

/*
 * Strictly read-only post-migration cutover readiness check (specs/149). Evaluates the target project
 * against the bundle and decisions (never requiring equality with pre-apply targetStateDigest) and
 * returns `GO` iff every automated check passes and every blocking `before_cutover` step is acknowledged.
 */
export async function verifyMigration(
	input: VerifyMigrationInput
): Promise<VerifyReport> {
	const mergedAck = [
		...(input.decisions?.acknowledgedSteps ?? []),
		...(input.acknowledgedSteps ?? [])
	];
	const decisions = normalizeDecisions({
		...input.decisions,
		acknowledgedSteps: mergedAck
	});
	const ackSet = new Set(decisions.acknowledgedSteps);

	const bucket = await getBucketStore().find(input.targetBucketId);
	if (!bucket) {
		throw new MigrationError(
			'validation_error',
			`target project not found: ${input.targetBucketId}`,
			2
		);
	}

	const { plan, validation } = await planMigration({
		packageDir: input.packageDir,
		targetBucketId: input.targetBucketId,
		decisions
	});
	const { bundle } = validation;
	const targetIssuer = issuerFor(bucket);
	const checks: VerifyCheck[] = [];

	if (input.planFile) {
		let savedPlan: MigrationPlan;
		try {
			savedPlan = JSON.parse(
				await fs.readFile(input.planFile, 'utf8')
			) as MigrationPlan;
		} catch {
			throw new MigrationError(
				'validation_error',
				`could not read plan file: ${input.planFile}`,
				2
			);
		}
		const matches =
			savedPlan.planHash === input.planHash &&
			savedPlan.bundleSha256 === validation.bundleSha256 &&
			savedPlan.usersSha256 === validation.usersSha256;
		checks.push({
			id: 'plan-file-integrity',
			label: 'Saved plan file integrity',
			status: matches ? 'pass' : 'fail',
			detail: matches
				? 'Saved plan.json matches planHash, bundleSha256, and usersSha256.'
				: 'Saved plan.json does not match the provided planHash or package digests.',
			...(matches
				? {}
				: {
						remediation:
							'Re-run migration:plan and verify against the reviewed plan.json.'
					})
		});
	}

	checks.push({
		id: 'target-issuer',
		label: 'Target issuer',
		status: 'pass',
		detail: `${targetIssuer} (${plan.issuerCutoverMode})`
	});

	const now = Date.now();
	const keys = await getBucketKeysStore().listByBucket(bucket._id);
	const activeSigners = keys.filter(
		(k) => k.use === 'sig' && k.state === 'signing'
	);
	if (isAddressable(bucket)) {
		checks.push({
			id: 'active-signing-key',
			label: 'Active project signing key',
			status: activeSigners.length > 0 ? 'pass' : 'fail',
			detail:
				activeSigners.length > 0
					? `${String(activeSigners.length)} active signing key(s) present.`
					: 'No active signing key found in target project.',
			...(activeSigners.length > 0
				? {}
				: {
						remediation:
							'Trigger key initialization by requesting the project JWKS endpoint.'
					})
		});
	}

	const inc = (cat: keyof MigrationDecisions['includeCategories']) =>
		decisions.includeCategories[cat] !== false;

	// Verification keys
	if (inc('verificationKeys') && bundle.verificationKeys.length > 0) {
		const missingOrExpired: string[] = [];
		for (const entry of bundle.verificationKeys) {
			const kid = jwkKidOf(entry.jwk);
			const found = keys.find((k) => k.kid === kid);
			const ok =
				found !== undefined &&
				found.state !== 'revoked' &&
				(found.state !== 'verify_only' ||
					(found.expiresAt !== undefined && now < found.expiresAt.getTime()));
			if (!ok) {
				missingOrExpired.push(kid || 'unknown');
			}
		}
		checks.push({
			id: 'verification-keys',
			label: 'Temporary verification-only keys',
			status: missingOrExpired.length === 0 ? 'pass' : 'fail',
			detail:
				missingOrExpired.length === 0
					? `All ${String(bundle.verificationKeys.length)} verification key(s) are active and non-expired.`
					: `Missing or expired key(s): ${missingOrExpired.join(', ')}`,
			...(missingOrExpired.length === 0
				? {}
				: {
						remediation:
							'Re-import missing verification keys before cutover or acknowledge if window already ended.'
					})
		});
	}

	// Federation providers
	if (inc('federationProviders') && bundle.federationProviders.length > 0) {
		const presentIds = new Set(bucket.federation.map((p) => p.id));
		const missing = bundle.federationProviders
			.map((p) => p.id)
			.filter((id) => !presentIds.has(id));
		checks.push({
			id: 'federation-providers',
			label: 'Sign-in providers',
			status: missing.length === 0 ? 'pass' : 'fail',
			detail:
				missing.length === 0
					? `All ${String(bundle.federationProviders.length)} sign-in provider(s) present.`
					: `Missing provider(s): ${missing.join(', ')}`,
			...(missing.length === 0
				? {}
				: { remediation: 'Apply migration or add the missing providers.' })
		});
	}

	// Groups
	if (inc('groups') && bundle.groups.length > 0) {
		const targetGroups = await getBucketGroupStore().query(
			{ bucketId: bucket._id },
			{ startIndex: 0, count: 1000 }
		);
		const names = new Set(
			targetGroups.groups.map((g) => g.displayName.toLowerCase())
		);
		const missing = bundle.groups
			.filter((g) => !names.has(g.displayName.toLowerCase()))
			.map((g) => g.displayName);
		checks.push({
			id: 'groups',
			label: 'User groups',
			status: missing.length === 0 ? 'pass' : 'fail',
			detail:
				missing.length === 0
					? `All ${String(bundle.groups.length)} user group(s) present.`
					: `Missing group(s): ${missing.join(', ')}`,
			...(missing.length === 0
				? {}
				: { remediation: 'Re-run migration apply for missing groups.' })
		});
	}

	// Declared APIs
	if (inc('resources') && bundle.resources.length > 0) {
		const resources = await getProtectedResourceStore().listByBucket(
			bucket._id
		);
		const presentIds = new Set(resources.map((r) => r.identifier));
		const missing = bundle.resources
			.map((r) => r.identifier.replace(/\/+$/, ''))
			.filter((id) => !presentIds.has(id) && !presentIds.has(`${id}/`));
		checks.push({
			id: 'resources',
			label: 'Declared APIs',
			status: missing.length === 0 ? 'pass' : 'fail',
			detail:
				missing.length === 0
					? `All ${String(bundle.resources.length)} declared API(s) present.`
					: `Missing declared API(s): ${missing.join(', ')}`,
			...(missing.length === 0
				? {}
				: { remediation: 'Re-run migration apply for missing APIs.' })
		});
	}

	// Clients
	if (inc('clients') && bundle.clients.length > 0) {
		const storedClients = await adapter('Client').findByIndexed(
			'bucketId',
			bucket._id
		);
		const presentClientIds = new Set(
			storedClients.map((c) => String(c.clientId))
		);
		const expectedClients = bundle.clients.filter((c) => {
			if (decisions.missingClientSecretPolicy === 'skip') {
				return !(
					c.secretUnavailable === true && c.tokenEndpointAuthMethod !== 'none'
				);
			}
			return true;
		});
		const missing = expectedClients
			.map((c) => c.clientId)
			.filter((id) => !presentClientIds.has(id));
		checks.push({
			id: 'clients',
			label: 'Applications',
			status: missing.length === 0 ? 'pass' : 'fail',
			detail:
				missing.length === 0
					? `All ${String(expectedClients.length)} expected application(s) present.`
					: `Missing application(s): ${missing.join(', ')}`,
			...(missing.length === 0
				? {}
				: {
						remediation:
							'Re-run migration apply or import the missing applications.'
					})
		});
	}

	// End users count
	if (inc('users')) {
		const expectedUsers =
			decisions.invalidUserPolicy === 'skip'
				? Math.max(0, validation.userCount - validation.totalInvalidUsers)
				: validation.userCount;
		const tally = await getUserStore(bucket._id).tally();
		const ok = tally.total >= expectedUsers;
		checks.push({
			id: 'users-count',
			label: 'End-user count',
			status: ok ? 'pass' : 'fail',
			detail: `${String(tally.total)} present in target (expected at least ${String(expectedUsers)}).`,
			...(ok
				? {}
				: {
						remediation:
							'Resume or complete the user import before cutting over traffic.'
					})
		});
	}

	const unacknowledgedBlockers = plan.steps.filter(
		(step) =>
			step.phase === 'before_cutover' &&
			step.severity === 'blocking' &&
			!ackSet.has(step.id)
	);
	checks.push({
		id: 'blocking-cutover-steps',
		label: 'Blocking pre-cutover developer steps',
		status: unacknowledgedBlockers.length === 0 ? 'pass' : 'fail',
		detail:
			unacknowledgedBlockers.length === 0
				? 'All blocking pre-cutover steps are acknowledged.'
				: `${String(unacknowledgedBlockers.length)} blocking step(s) unacknowledged: ${unacknowledgedBlockers.map((s) => s.id).join(', ')}`,
		...(unacknowledgedBlockers.length === 0
			? {}
			: {
					remediation:
						'Complete each step and pass --ack <stepId> (or list in decisions.acknowledgedSteps).'
				})
	});

	const hasFailure = checks.some((c) => c.status === 'fail');
	const verdict: VerifyReport['verdict'] =
		!hasFailure && unacknowledgedBlockers.length === 0 ? 'GO' : 'NO-GO';

	return {
		verdict,
		planHash: input.planHash,
		targetBucketId: bucket._id,
		targetIssuer,
		checkedAt: new Date().toISOString(),
		checks,
		unacknowledgedBlockers
	};
}

export function renderVerifyMarkdown(report: VerifyReport): string {
	const lines: string[] = [
		`# Migration Verification — ${report.verdict}`,
		'',
		`- **Verdict**: **${report.verdict}**`,
		`- **Plan Hash**: \`${report.planHash}\``,
		`- **Target Project**: \`${report.targetBucketId}\` (\`${report.targetIssuer}\`)`,
		`- **Checked At**: \`${report.checkedAt}\``,
		'',
		'## Checks',
		'',
		'| Check | Status | Detail |',
		'| --- | --- | --- |'
	];
	for (const c of report.checks) {
		lines.push(`| ${c.label} | ${c.status.toUpperCase()} | ${c.detail} |`);
	}
	if (report.unacknowledgedBlockers.length > 0) {
		lines.push('', '## Unacknowledged Blocking Steps', '');
		for (const step of report.unacknowledgedBlockers) {
			lines.push(`- \`${step.id}\`: ${step.title} — ${step.description}`);
		}
	}
	lines.push('');
	return lines.join('\n');
}
