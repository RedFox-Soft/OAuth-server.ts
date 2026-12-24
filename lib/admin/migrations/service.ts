import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { migrationJobStore } from '../../adapters/index.js';
import type { MigrationJobRecord, UserBucket } from '../../adapters/types.js';
import nanoid from '../../helpers/nanoid.js';
import { applyMigration } from '../../migration/apply.js';
import { renderCutoverPrompt } from '../../migration/cutover_prompt.js';
import { DatabaseCheckpointStore } from '../../migration/db_checkpoint.js';
import { MigrationError } from '../../migration/errors.js';
import { planMigration } from '../../migration/plan.js';
import {
	normalizeDecisions,
	type ApplyReport,
	type MigrationDecisions,
	type MigrationPlan,
	type VerifyReport
} from '../../migration/types.js';
import {
	buildVerifySpec,
	verifyAgainstTarget
} from '../../migration/verify.js';
import { AdminError } from '../auth/rbac.js';

export const MAX_MIGRATION_UPLOAD_BYTES = 10 * 1024 * 1024;
export const MAX_MIGRATION_USER_LINES = 25_000;

interface StagedPackageEnvelope {
	bundle: Record<string, unknown>;
	usersNdjson: string;
}

export interface MigrationJobSummaryView {
	id: string;
	projectId: string;
	source: string;
	sourceIssuer: string;
	status: MigrationJobRecord['status'];
	planHash: string;
	bundleSha256: string;
	usersSha256: string;
	decisionsSha256: string;
	hasStagedPackage: boolean;
	userCount: number;
	issuerCutoverMode: MigrationPlan['issuerCutoverMode'];
	canApply: boolean;
	latestVerdict?: VerifyReport['verdict'];
	createdBy: string;
	createdAt: string;
	updatedAt: string;
	completedAt?: string;
}

export interface MigrationJobDetailView extends MigrationJobSummaryView {
	decisions: MigrationDecisions;
	plan: MigrationPlan;
	checkpoint?: Record<string, unknown>;
	lastApplyReport?: Omit<ApplyReport, 'rotatedSecrets' | 'rotatedSecretsFile'>;
	lastVerifyReport?: VerifyReport;
	cutoverPrompt: string;
}

export function presentMigrationJobSummary(
	record: MigrationJobRecord
): MigrationJobSummaryView {
	const plan = record.plan as unknown as MigrationPlan;
	const lastVerify = record.lastVerifyReport as unknown as
		VerifyReport | undefined;
	const userSummary = plan.summary.users;
	return {
		id: record._id,
		projectId: record.bucketId,
		source: record.source,
		sourceIssuer: record.sourceIssuer,
		status: record.status,
		planHash: record.planHash,
		bundleSha256: record.bundleSha256,
		usersSha256: record.usersSha256,
		decisionsSha256: record.decisionsSha256,
		hasStagedPackage:
			typeof record.stagedPackage === 'string' && record.stagedPackage !== '',
		userCount: userSummary.total,
		issuerCutoverMode: plan.issuerCutoverMode,
		canApply: plan.canApply,
		...(lastVerify ? { latestVerdict: lastVerify.verdict } : {}),
		createdBy: record.createdBy,
		createdAt: record.createdAt.toISOString(),
		updatedAt: record.updatedAt.toISOString(),
		...(record.completedAt
			? { completedAt: record.completedAt.toISOString() }
			: {})
	};
}

export function presentMigrationJobDetail(
	record: MigrationJobRecord
): MigrationJobDetailView {
	const decisions = record.decisions as unknown as MigrationDecisions;
	const plan = record.plan as unknown as MigrationPlan;
	const lastApplyReport = record.lastApplyReport as unknown as
		Omit<ApplyReport, 'rotatedSecrets' | 'rotatedSecretsFile'> | undefined;
	const lastVerifyReport = record.lastVerifyReport as unknown as
		VerifyReport | undefined;
	const cutoverPrompt = renderCutoverPrompt({
		jobId: record._id,
		source: record.source,
		targetBucketId: record.bucketId,
		targetIssuer: plan.targetIssuer,
		planHash: record.planHash,
		plan,
		acknowledgedSteps: decisions.acknowledgedSteps,
		lastVerifyReport
	});
	return {
		...presentMigrationJobSummary(record),
		decisions,
		plan,
		...(record.checkpoint ? { checkpoint: record.checkpoint } : {}),
		...(lastApplyReport ? { lastApplyReport } : {}),
		...(lastVerifyReport ? { lastVerifyReport } : {}),
		cutoverPrompt
	};
}

function mapMigrationError(error: unknown): AdminError {
	if (error instanceof AdminError) return error;
	if (error instanceof MigrationError) {
		if (
			error.code === 'confirmation_refused' ||
			error.code === 'checkpoint_mismatch' ||
			error.code === 'forbidden_target'
		) {
			return new AdminError(409, error.message);
		}
		if (error.code === 'validation_error') {
			return new AdminError(422, error.message);
		}
		return new AdminError(500, error.message);
	}
	return new AdminError(
		500,
		error instanceof Error ? error.message : 'migration operation failed'
	);
}

async function withMaterializedPackage<T>(
	staged: StagedPackageEnvelope,
	fn: (packageDir: string) => Promise<T>
): Promise<T> {
	const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'foxauth-mig-job-'));
	try {
		await fs.chmod(tempDir, 0o700).catch(() => {});
		const bundlePath = path.join(tempDir, 'bundle.json');
		const usersPath = path.join(tempDir, 'users.ndjson');
		const bundleHandle = await fs.open(bundlePath, 'w', 0o600);
		try {
			await bundleHandle.writeFile(JSON.stringify(staged.bundle), 'utf8');
		} finally {
			await bundleHandle.close();
		}
		const usersHandle = await fs.open(usersPath, 'w', 0o600);
		try {
			await usersHandle.writeFile(staged.usersNdjson, 'utf8');
		} finally {
			await usersHandle.close();
		}
		return await fn(tempDir);
	} finally {
		await fs.rm(tempDir, { recursive: true, force: true });
	}
}

export function assertUploadBounds(
	bundle: Record<string, unknown>,
	usersNdjson: string
): void {
	const bundleBytes = Buffer.byteLength(JSON.stringify(bundle), 'utf8');
	const usersBytes = Buffer.byteLength(usersNdjson, 'utf8');
	if (bundleBytes + usersBytes > MAX_MIGRATION_UPLOAD_BYTES) {
		throw new AdminError(
			413,
			`migration package exceeds maximum upload size (${String(MAX_MIGRATION_UPLOAD_BYTES)} bytes)`
		);
	}
	let lines = 0;
	for (const line of usersNdjson.split(/\r?\n/)) {
		if (line.trim() !== '') lines += 1;
		if (lines > MAX_MIGRATION_USER_LINES) {
			throw new AdminError(
				413,
				`migration package exceeds maximum user record count (${String(MAX_MIGRATION_USER_LINES)})`
			);
		}
	}
}

export async function createMigrationJob(
	bucket: UserBucket,
	input: {
		bundle: Record<string, unknown>;
		usersNdjson: string;
		decisions?: Partial<MigrationDecisions>;
	},
	actorId: string
): Promise<MigrationJobDetailView> {
	assertUploadBounds(input.bundle, input.usersNdjson);
	const staged: StagedPackageEnvelope = {
		bundle: input.bundle,
		usersNdjson: input.usersNdjson
	};
	const decisions = normalizeDecisions(input.decisions);

	let planned: Awaited<ReturnType<typeof planMigration>>;
	try {
		planned = await withMaterializedPackage(staged, (packageDir) =>
			planMigration({
				packageDir,
				targetBucketId: bucket._id,
				decisions
			})
		);
	} catch (error) {
		throw mapMigrationError(error);
	}

	const { plan, validation } = planned;
	const now = new Date();
	const record: MigrationJobRecord = {
		_id: `mig_${nanoid(16)}`,
		bucketId: bucket._id,
		source: validation.bundle.source,
		sourceIssuer: validation.bundle.sourceIssuer,
		status: 'planned',
		planHash: plan.planHash,
		bundleSha256: validation.bundleSha256,
		usersSha256: validation.usersSha256,
		decisionsSha256: validation.bundleSha256
			? (await import('../../migration/types.js')).hashApplyDecisions(decisions)
			: '',
		decisions: decisions as unknown as Record<string, unknown>,
		plan: plan as unknown as Record<string, unknown>,
		verifySpec: buildVerifySpec(
			validation.bundle,
			validation.userCount,
			validation.totalInvalidUsers,
			decisions
		),
		stagedPackage: JSON.stringify(staged),
		createdBy: actorId,
		createdAt: now,
		updatedAt: now
	};

	await migrationJobStore.create(record);
	return presentMigrationJobDetail(record);
}

export async function listMigrationJobs(
	bucket: UserBucket,
	limit?: number
): Promise<MigrationJobSummaryView[]> {
	const records = await migrationJobStore.listByBucket(bucket._id, limit ?? 50);
	return records.map(presentMigrationJobSummary);
}

export async function getMigrationJob(
	bucket: UserBucket,
	jobId: string
): Promise<MigrationJobDetailView> {
	const record = await migrationJobStore.findById(bucket._id, jobId);
	if (!record) throw new AdminError(404, 'migration job not found');
	return presentMigrationJobDetail(record);
}

export async function acknowledgeMigrationSteps(
	bucket: UserBucket,
	jobId: string,
	acknowledgedSteps: readonly string[]
): Promise<MigrationJobDetailView> {
	const record = await migrationJobStore.findById(bucket._id, jobId);
	if (!record) throw new AdminError(404, 'migration job not found');

	const currentDecisions = record.decisions as unknown as MigrationDecisions;
	const merged = normalizeDecisions({
		...currentDecisions,
		acknowledgedSteps: [
			...currentDecisions.acknowledgedSteps,
			...acknowledgedSteps
		]
	});
	const ackSet = new Set(merged.acknowledgedSteps);
	const currentPlan = record.plan as unknown as MigrationPlan;
	const updatedPlan: MigrationPlan = {
		...currentPlan,
		steps: currentPlan.steps.map((step) => ({
			...step,
			acknowledged: ackSet.has(step.id)
		}))
	};

	const updated = await migrationJobStore.update(bucket._id, jobId, {
		decisions: merged as unknown as Record<string, unknown>,
		plan: updatedPlan as unknown as Record<string, unknown>
	});
	if (!updated) throw new AdminError(404, 'migration job not found');
	return presentMigrationJobDetail(updated);
}

export async function applyMigrationJob(
	bucket: UserBucket,
	jobId: string,
	input: { confirmPlanHash: string; resume?: boolean }
): Promise<{
	job: MigrationJobDetailView;
	report: Omit<ApplyReport, 'rotatedSecrets' | 'rotatedSecretsFile'>;
	rotatedSecrets?: Record<string, string>;
}> {
	const existing = await migrationJobStore.findById(bucket._id, jobId);
	if (!existing) throw new AdminError(404, 'migration job not found');
	if (existing.status === 'completed') {
		throw new AdminError(409, 'migration job is already completed');
	}
	if (input.confirmPlanHash !== existing.planHash) {
		throw new AdminError(
			409,
			'confirmPlanHash does not match this job planHash; review the plan again'
		);
	}
	if (!existing.stagedPackage) {
		throw new AdminError(
			409,
			'staged migration package is no longer available for this job'
		);
	}

	const acquired = await migrationJobStore.tryAcquireRunLock(
		bucket._id,
		jobId,
		new Date()
	);
	if (!acquired) {
		throw new AdminError(
			409,
			'migration job is already running or cannot be started'
		);
	}

	const staged = JSON.parse(existing.stagedPackage) as StagedPackageEnvelope;
	const decisions = existing.decisions as unknown as MigrationDecisions;
	const checkpointStore = new DatabaseCheckpointStore(bucket._id, jobId);

	try {
		const report = await withMaterializedPackage(staged, (packageDir) =>
			applyMigration({
				packageDir,
				targetBucketId: bucket._id,
				confirmPlanHash: input.confirmPlanHash,
				jobId,
				decisions,
				checkpointStore,
				resume: input.resume === true,
				returnRotatedSecrets: true
			})
		);
		const {
			rotatedSecrets,
			rotatedSecretsFile: _file,
			...sanitizedReport
		} = report;
		const completed = sanitizedReport.status === 'completed';
		const updated = await migrationJobStore.update(bucket._id, jobId, {
			status: sanitizedReport.status,
			lastApplyReport: sanitizedReport,
			...(completed
				? {
						stagedPackage: undefined,
						checkpoint: undefined,
						completedAt: new Date()
					}
				: {})
		});
		if (!updated) throw new AdminError(404, 'migration job not found');
		return {
			job: presentMigrationJobDetail(updated),
			report: sanitizedReport,
			...(rotatedSecrets ? { rotatedSecrets } : {})
		};
	} catch (error) {
		const mapped = mapMigrationError(error);
		await migrationJobStore.update(bucket._id, jobId, {
			status: 'failed',
			lastApplyReport: {
				jobId,
				planHash: existing.planHash,
				targetBucketId: bucket._id,
				targetIssuer: (existing.plan as unknown as MigrationPlan).targetIssuer,
				status: 'failed',
				counters: {},
				rotatedSecretsCount: 0,
				steps: (existing.plan as unknown as MigrationPlan).steps,
				failures: [{ stage: 'users', id: jobId, reason: mapped.message }]
			}
		});
		throw mapped;
	}
}

export async function verifyMigrationJob(
	bucket: UserBucket,
	jobId: string
): Promise<VerifyReport> {
	const record = await migrationJobStore.findById(bucket._id, jobId);
	if (!record) throw new AdminError(404, 'migration job not found');
	const decisions = record.decisions as unknown as MigrationDecisions;
	const plan = record.plan as unknown as MigrationPlan;

	let report: VerifyReport;
	try {
		report = await verifyAgainstTarget({
			targetBucketId: bucket._id,
			planHash: record.planHash,
			plan,
			verifySpec: record.verifySpec,
			decisions,
			acknowledgedSteps: decisions.acknowledgedSteps
		});
	} catch (error) {
		throw mapMigrationError(error);
	}

	await migrationJobStore.update(bucket._id, jobId, {
		lastVerifyReport: report as unknown as Record<string, unknown>
	});
	return report;
}

export async function deleteMigrationJob(
	bucket: UserBucket,
	jobId: string
): Promise<void> {
	const record = await migrationJobStore.findById(bucket._id, jobId);
	if (!record) throw new AdminError(404, 'migration job not found');
	if (record.status === 'running') {
		throw new AdminError(
			409,
			'cannot delete a migration job while it is running'
		);
	}
	await migrationJobStore.delete(bucket._id, jobId);
}
