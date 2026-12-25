import fs from 'node:fs/promises';

import {
	adapter,
	getBucketGroupStore,
	getBucketKeysStore,
	getBucketStore,
	getProtectedResourceStore,
	getUserStore
} from '../adapters/index.js';
import type { MigrationVerifySpec } from '../adapters/types.js';
import { isAddressable } from '../admin/auth/bucketAddress.js';
import { issuerFor } from '../configs/issuer.js';
import { jwkKidOf } from './canonical.js';
import { MigrationError } from './errors.js';
import { planMigration } from './plan.js';
import {
	normalizeDecisions,
	type MigrationBundle,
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

export interface VerifyAgainstTargetInput {
	targetBucketId: string;
	planHash: string;
	plan: MigrationPlan;
	verifySpec: MigrationVerifySpec;
	decisions?: Partial<MigrationDecisions>;
	acknowledgedSteps?: string[];
	initialChecks?: VerifyCheck[];
}

export function buildVerifySpec(
	bundle: MigrationBundle,
	userCount: number,
	totalInvalidUsers: number,
	rawDecisions?: Partial<MigrationDecisions>
): MigrationVerifySpec {
	const decisions = normalizeDecisions(rawDecisions);
	const inc = (cat: keyof MigrationDecisions['includeCategories']) =>
		decisions.includeCategories[cat] !== false;
	return {
		verificationKeyKids: inc('verificationKeys')
			? bundle.verificationKeys.map((entry) => jwkKidOf(entry.jwk) || 'unknown')
			: [],
		providerIds: inc('federationProviders')
			? bundle.federationProviders.map((p) => p.id)
			: [],
		groupNames: inc('groups') ? bundle.groups.map((g) => g.displayName) : [],
		resourceIdentifiers: inc('resources')
			? bundle.resources.map((r) => r.identifier.replace(/\/+$/, ''))
			: [],
		expectedClientIds: inc('clients')
			? bundle.clients
					.filter((c) => {
						if (decisions.missingClientSecretPolicy === 'skip') {
							return !(
								c.secretUnavailable === true &&
								c.tokenEndpointAuthMethod !== 'none'
							);
						}
						return true;
					})
					.map((c) => c.clientId)
			: [],
		expectedUserCount: inc('users')
			? decisions.invalidUserPolicy === 'skip'
				? Math.max(0, userCount - totalInvalidUsers)
				: userCount
			: 0
	};
}

/*
 * Shared live readiness verifier used by both CLI `verifyMigration` (from bundle) and persistent
 * Admin/MCP migration jobs (from non-secret `MigrationVerifySpec`, after staged payload purge).
 */
export async function verifyAgainstTarget(
	input: VerifyAgainstTargetInput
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

	const targetIssuer = issuerFor(bucket);
	const checks: VerifyCheck[] = [...(input.initialChecks ?? [])];

	checks.push({
		id: 'target-issuer',
		label: 'Target issuer',
		status: 'pass',
		detail: `${targetIssuer} (${input.plan.issuerCutoverMode})`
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
							"Open the project's Signing keys tab to generate and promote an active signing key (or request the project JWKS endpoint on a newly addressed project)."
					})
		});
	}

	const { verifySpec } = input;
	if (verifySpec.verificationKeyKids.length > 0) {
		const missingOrExpired: string[] = [];
		for (const kid of verifySpec.verificationKeyKids) {
			const found = keys.find((k) => k.kid === kid);
			const ok =
				found !== undefined &&
				found.state !== 'revoked' &&
				(found.state !== 'verify_only' ||
					(found.expiresAt !== undefined && now < found.expiresAt.getTime()));
			if (!ok) missingOrExpired.push(kid);
		}
		checks.push({
			id: 'verification-keys',
			label: 'Temporary verification-only keys',
			status: missingOrExpired.length === 0 ? 'pass' : 'fail',
			detail:
				missingOrExpired.length === 0
					? `All ${String(verifySpec.verificationKeyKids.length)} verification key(s) are active and non-expired.`
					: `Missing or expired key(s): ${missingOrExpired.join(', ')}`,
			...(missingOrExpired.length === 0
				? {}
				: {
						remediation:
							'Re-import missing verification keys before cutover or acknowledge if window already ended.'
					})
		});
	}

	if (verifySpec.providerIds.length > 0) {
		const presentIds = new Set(bucket.federation.map((p) => p.id));
		const missing = verifySpec.providerIds.filter((id) => !presentIds.has(id));
		checks.push({
			id: 'federation-providers',
			label: 'Sign-in providers',
			status: missing.length === 0 ? 'pass' : 'fail',
			detail:
				missing.length === 0
					? `All ${String(verifySpec.providerIds.length)} sign-in provider(s) present.`
					: `Missing provider(s): ${missing.join(', ')}`,
			...(missing.length === 0
				? {}
				: { remediation: 'Apply migration or add the missing providers.' })
		});
	}

	if (verifySpec.groupNames.length > 0) {
		const targetGroups = await getBucketGroupStore().query(
			{ bucketId: bucket._id },
			{ startIndex: 0, count: 1000 }
		);
		const names = new Set(
			targetGroups.groups.map((g) => g.displayName.toLowerCase())
		);
		const missing = verifySpec.groupNames.filter(
			(name) => !names.has(name.toLowerCase())
		);
		checks.push({
			id: 'groups',
			label: 'User groups',
			status: missing.length === 0 ? 'pass' : 'fail',
			detail:
				missing.length === 0
					? `All ${String(verifySpec.groupNames.length)} user group(s) present.`
					: `Missing group(s): ${missing.join(', ')}`,
			...(missing.length === 0
				? {}
				: { remediation: 'Re-run migration apply for missing groups.' })
		});
	}

	if (verifySpec.resourceIdentifiers.length > 0) {
		const resources = await getProtectedResourceStore().listByBucket(
			bucket._id
		);
		const presentIds = new Set(resources.map((r) => r.identifier));
		const missing = verifySpec.resourceIdentifiers.filter(
			(id) => !presentIds.has(id) && !presentIds.has(`${id}/`)
		);
		checks.push({
			id: 'resources',
			label: 'Declared APIs',
			status: missing.length === 0 ? 'pass' : 'fail',
			detail:
				missing.length === 0
					? `All ${String(verifySpec.resourceIdentifiers.length)} declared API(s) present.`
					: `Missing declared API(s): ${missing.join(', ')}`,
			...(missing.length === 0
				? {}
				: { remediation: 'Re-run migration apply for missing APIs.' })
		});
	}

	if (verifySpec.expectedClientIds.length > 0) {
		const storedClients = await adapter('Client').findByIndexed(
			'bucketId',
			bucket._id
		);
		const presentClientIds = new Set(
			storedClients.map((c) => String(c.clientId))
		);
		const missing = verifySpec.expectedClientIds.filter(
			(id) => !presentClientIds.has(id)
		);
		checks.push({
			id: 'clients',
			label: 'Applications',
			status: missing.length === 0 ? 'pass' : 'fail',
			detail:
				missing.length === 0
					? `All ${String(verifySpec.expectedClientIds.length)} expected application(s) present.`
					: `Missing application(s): ${missing.join(', ')}`,
			...(missing.length === 0
				? {}
				: {
						remediation:
							'Re-run migration apply or import the missing applications.'
					})
		});
	}

	if (
		decisions.includeCategories.users !== false &&
		verifySpec.expectedUserCount > 0
	) {
		const tally = await getUserStore(bucket._id).tally();
		const ok = tally.total >= verifySpec.expectedUserCount;
		checks.push({
			id: 'users-count',
			label: 'End-user count',
			status: ok ? 'pass' : 'fail',
			detail: `${String(tally.total)} present in target (expected at least ${String(verifySpec.expectedUserCount)}).`,
			...(ok
				? {}
				: {
						remediation:
							'Resume or complete the user import before cutting over traffic.'
					})
		});
	}

	const unacknowledgedBlockers = input.plan.steps.filter(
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

	const { plan, validation } = await planMigration({
		packageDir: input.packageDir,
		targetBucketId: input.targetBucketId,
		decisions
	});
	const initialChecks: VerifyCheck[] = [];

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
		initialChecks.push({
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

	return verifyAgainstTarget({
		targetBucketId: input.targetBucketId,
		planHash: input.planHash,
		plan,
		verifySpec: buildVerifySpec(
			validation.bundle,
			validation.userCount,
			validation.totalInvalidUsers,
			decisions
		),
		decisions,
		initialChecks
	});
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
