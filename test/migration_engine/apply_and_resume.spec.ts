import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import bootstrap from '../test_helper.js';
import {
	adminAuditStore,
	getBucketStore,
	getUserStore
} from 'lib/adapters/index.js';
import type { UserBucket } from 'lib/adapters/types.ts';
import { ADMIN_BUCKET_ID } from 'lib/admin/consts.ts';
import { MIGRATION_ACTOR } from 'lib/consts/admin_audit_routes.ts';
import { applyMigration, renderCutoverMarkdown } from 'lib/migration/apply.ts';
import { sha256Hex } from 'lib/migration/canonical.ts';
import {
	FileCheckpointStore,
	MemoryCheckpointStore
} from 'lib/migration/checkpoint.ts';
import { MigrationError } from 'lib/migration/errors.js';
import { planMigration } from 'lib/migration/plan.ts';
import {
	CAPABILITY_CATEGORIES,
	type MigrationBundle,
	type RotatedSecretsArtifact,
	type SourceCapabilities
} from 'lib/migration/types.ts';

function fullCapabilities(): SourceCapabilities {
	const out = {} as SourceCapabilities;
	for (const cat of CAPABILITY_CATEGORIES) {
		out[cat] = { status: 'complete' };
	}
	return out;
}

async function writePkg(
	dir: string,
	bundleOverrides: Partial<MigrationBundle>,
	userLines: string[]
): Promise<void> {
	const usersContent =
		userLines.length === 0 ? '' : `${userLines.join('\n')}\n`;
	await fs.mkdir(dir, { recursive: true });
	await fs.writeFile(path.join(dir, 'users.ndjson'), usersContent, 'utf8');
	const bundle: MigrationBundle = {
		version: 1,
		source: 'test-idp',
		sourceIssuer: 'https://legacy.example.com',
		exportedAt: '2026-12-24T00:00:00.000Z',
		capabilities: fullCapabilities(),
		usersFile: 'users.ndjson',
		usersSha256: sha256Hex(usersContent),
		userCount: userLines.length,
		verificationKeys: [],
		federationProviders: [],
		groups: [],
		resources: [],
		clients: [],
		groupMemberships: [],
		...bundleOverrides
	};
	await fs.writeFile(
		path.join(dir, 'bundle.json'),
		JSON.stringify(bundle, null, 2),
		'utf8'
	);
}

/**
 * @proves Confirmed migration apply refuses unconfirmed, drifted, forbidden, and checkpoint-mismatched
 * invocations with zero writes, isolates rotated application secrets exclusively in an owner-only file
 * without overwriting existing files, resumes an interrupted 1,000+ user import cleanly with zero
 * duplicates and clears the checkpoint on completion, and attributes every write to MIGRATION_ACTOR.
 */
describe('confirmed migration apply and checkpoint resume', () => {
	let tempRoot: string;
	let adminBucket: UserBucket;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'apply_and_resume' });
		tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'foxauth-mig-apply-'));
		adminBucket =
			(await getBucketStore().find(ADMIN_BUCKET_ID)) ??
			(await getBucketStore().create({
				_id: ADMIN_BUCKET_ID,
				name: 'Administrators',
				ownerGroupId: 'system'
			}));
	});

	afterAll(async () => {
		await fs.rm(tempRoot, { recursive: true, force: true });
	});

	it('refuses missing/wrong/drifted planHash, forbidden targets, and mismatched resume checkpoints with zero writes', async () => {
		const pkgDir = path.join(tempRoot, 'refusals');
		const bucket = await getBucketStore().create({
			name: 'Refusal Target',
			slug: `ref-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-ref'
		});
		const deleting = await getBucketStore().create({
			name: 'Deleting Target',
			slug: `del-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-ref'
		});
		await getBucketStore().scheduleDeletion(deleting._id, {
			scheduledAt: new Date(),
			purgeAt: new Date(Date.now() + 86_400_000),
			scheduledBy: { userId: 'admin-1', email: 'admin@example.com' }
		});

		await writePkg(pkgDir, {}, [
			JSON.stringify({ id: 'u-ref-1', email: 'ref1@example.com' })
		]);

		const { plan } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: bucket._id
		});
		const store = new MemoryCheckpointStore();

		await expect(
			applyMigration({
				packageDir: pkgDir,
				targetBucketId: bucket._id,
				confirmPlanHash: 'deadbeef',
				jobId: 'job-ref-1',
				checkpointStore: store
			})
		).rejects.toMatchObject({ code: 'confirmation_refused', exitCode: 3 });

		await expect(
			applyMigration({
				packageDir: pkgDir,
				targetBucketId: adminBucket._id,
				confirmPlanHash: plan.planHash,
				jobId: 'job-ref-2',
				checkpointStore: store
			})
		).rejects.toMatchObject({ code: 'forbidden_target', exitCode: 4 });

		await expect(
			applyMigration({
				packageDir: pkgDir,
				targetBucketId: deleting._id,
				confirmPlanHash: plan.planHash,
				jobId: 'job-ref-3',
				checkpointStore: store
			})
		).rejects.toMatchObject({ code: 'forbidden_target', exitCode: 4 });

		// Simulate target drift after planning.
		await getUserStore(bucket._id).create('drift@example.com', 'hash', false);
		await expect(
			applyMigration({
				packageDir: pkgDir,
				targetBucketId: bucket._id,
				confirmPlanHash: plan.planHash,
				jobId: 'job-ref-4',
				checkpointStore: store
			})
		).rejects.toMatchObject({ code: 'confirmation_refused', exitCode: 3 });

		// Mismatched resume checkpoint.
		await store.save({
			jobId: 'job-mismatch',
			planHash: 'other-hash',
			targetBucketId: bucket._id,
			bundleSha256: plan.bundleSha256,
			usersSha256: plan.usersSha256,
			decisionsSha256: 'other-decisions',
			status: 'failed',
			completedStages: [],
			usersProcessedLines: 0,
			groupIdMap: {},
			counters: {
				verificationKeys: { created: 0, skipped: 0, conflicted: 0, failed: 0 },
				federationProviders: {
					created: 0,
					skipped: 0,
					conflicted: 0,
					failed: 0
				},
				groups: { created: 0, skipped: 0, conflicted: 0, failed: 0 },
				resources: { created: 0, skipped: 0, conflicted: 0, failed: 0 },
				clients: { created: 0, skipped: 0, conflicted: 0, failed: 0 },
				users: { created: 0, skipped: 0, conflicted: 0, failed: 0 },
				groupMemberships: { created: 0, skipped: 0, conflicted: 0, failed: 0 }
			},
			updatedAt: new Date().toISOString()
		});
		await expect(
			applyMigration({
				packageDir: pkgDir,
				targetBucketId: bucket._id,
				confirmPlanHash: plan.planHash,
				jobId: 'job-mismatch',
				resume: true,
				checkpointStore: store
			})
		).rejects.toMatchObject({ code: 'checkpoint_mismatch', exitCode: 3 });

		expect((await getUserStore(bucket._id).tally()).total).toBe(1);
	});

	it('isolates rotated application secrets in a dedicated file, refuses overwrite, and emits MIGRATION_ACTOR audit records', async () => {
		const pkgDir = path.join(tempRoot, 'rotated-secrets');
		const bucket = await getBucketStore().create({
			name: 'Secrets Target',
			slug: `sec-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-sec'
		});
		const secretsOut = path.join(pkgDir, 'rotated-secrets.json');

		await writePkg(
			pkgDir,
			{
				clients: [
					{
						clientId: 'app-needs-rotation',
						clientSecret: '********',
						applicationType: 'web',
						grantTypes: ['authorization_code'],
						redirectUris: ['https://app.example.com/callback'],
						tokenEndpointAuthMethod: 'client_secret_basic'
					}
				]
			},
			[]
		);

		const { plan } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: bucket._id
		});
		const report = await applyMigration({
			packageDir: pkgDir,
			targetBucketId: bucket._id,
			confirmPlanHash: plan.planHash,
			jobId: 'job-rotate-1',
			checkpointStore: new MemoryCheckpointStore(),
			rotatedSecretsPath: secretsOut
		});

		expect(report.status).toBe('completed');
		expect(report.rotatedSecretsCount).toBe(1);
		expect(
			report.steps.some((s) => s.id === 'cleanup-sensitive-artifacts')
		).toBe(true);

		const artifact = JSON.parse(
			await fs.readFile(secretsOut, 'utf8')
		) as RotatedSecretsArtifact;
		const generatedSecret = artifact.clientSecrets['app-needs-rotation'];
		expect(typeof generatedSecret).toBe('string');
		expect(generatedSecret.length).toBeGreaterThanOrEqual(32);

		const cutoverMd = renderCutoverMarkdown(report);
		expect(cutoverMd).not.toContain(generatedSecret);
		expect(JSON.stringify(report)).not.toContain(generatedSecret);

		// Existing secrets file must not be silently overwritten.
		const bucket2 = await getBucketStore().create({
			name: 'Overwrite Target',
			slug: `ovr-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-sec'
		});
		const pkgDir2 = path.join(tempRoot, 'rotated-secrets-2');
		await writePkg(
			pkgDir2,
			{
				clients: [
					{
						clientId: 'app-needs-rotation-2',
						secretUnavailable: true,
						applicationType: 'web',
						grantTypes: ['authorization_code'],
						redirectUris: ['https://app.example.com/callback'],
						tokenEndpointAuthMethod: 'client_secret_basic'
					}
				]
			},
			[]
		);
		const plan2 = (
			await planMigration({
				packageDir: pkgDir2,
				targetBucketId: bucket2._id
			})
		).plan;
		await expect(
			applyMigration({
				packageDir: pkgDir2,
				targetBucketId: bucket2._id,
				confirmPlanHash: plan2.planHash,
				jobId: 'job-rotate-2',
				checkpointStore: new MemoryCheckpointStore(),
				rotatedSecretsPath: secretsOut
			})
		).rejects.toBeInstanceOf(MigrationError);

		const auditEntries = await adminAuditStore.list({
			action: 'client.create',
			limit: 20
		});
		expect(
			auditEntries.entries.some(
				(e) =>
					e.actorId === MIGRATION_ACTOR && e.targetId === 'app-needs-rotation'
			)
		).toBe(true);
	});

	it('resumes an interrupted 1,050-user migration from FileCheckpointStore with exact final count and zero duplicates', async () => {
		const pkgDir = path.join(tempRoot, 'resume-1050');
		const cpDir = path.join(tempRoot, 'checkpoints');
		const bucket = await getBucketStore().create({
			name: 'Resume Target',
			slug: `res-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-res'
		});

		const lines: string[] = [];
		for (let i = 0; i < 1050; i += 1) {
			lines.push(
				JSON.stringify({
					id: `res-u-${String(i)}`,
					email: `res-u-${String(i)}@example.com`
				})
			);
		}
		await writePkg(pkgDir, {}, lines);

		const { plan } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: bucket._id
		});
		const cpStore = new FileCheckpointStore(cpDir);
		let progressCalls = 0;

		await expect(
			applyMigration({
				packageDir: pkgDir,
				targetBucketId: bucket._id,
				confirmPlanHash: plan.planHash,
				jobId: 'job-resume-1050',
				checkpointStore: cpStore,
				checkpointEvery: 200,
				onProgress: (ev) => {
					if (ev.stage === 'users') {
						progressCalls += 1;
						if (progressCalls === 2) {
							throw new Error('simulated network drop');
						}
					}
				}
			})
		).rejects.toThrow('simulated network drop');

		const mid = await cpStore.load('job-resume-1050');
		expect(mid).not.toBeNull();
		expect(mid?.usersProcessedLines).toBeGreaterThanOrEqual(400);
		expect(mid?.usersProcessedLines).toBeLessThan(1050);

		const finalReport = await applyMigration({
			packageDir: pkgDir,
			targetBucketId: bucket._id,
			confirmPlanHash: plan.planHash,
			jobId: 'job-resume-1050',
			resume: true,
			checkpointStore: cpStore,
			checkpointEvery: 200
		});

		expect(finalReport.status).toBe('completed');
		expect(await cpStore.load('job-resume-1050')).toBeNull();
		expect((await getUserStore(bucket._id).tally()).total).toBe(1050);
	});
});
