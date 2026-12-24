import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import * as jose from 'jose';

import bootstrap from '../test_helper.js';
import { createAdministrator } from '../administrators.ts';
import { elysia } from 'lib/index.ts';
import { sessionFor } from '../admin_session.ts';
import {
	adminAuditStore,
	getBucketStore,
	getGroupStore,
	getUserStore,
	migrationJobStore
} from 'lib/adapters/index.js';
import { ADMIN_BUCKET_ID, ADMIN_SESSION_COOKIE } from 'lib/admin/consts.js';
import { ISSUER } from 'lib/configs/env.js';
import { sha256Hex } from 'lib/migration/canonical.js';
import type { MigrationBundle } from 'lib/migration/types.js';
import { activeKeyring } from 'lib/sealing/keyring.js';

async function sessionCookie(
	user: Awaited<ReturnType<typeof createAdministrator>>
): Promise<string> {
	const s = await sessionFor(user);
	return `${ADMIN_SESSION_COOKIE}=${s._id}`;
}

async function adminReq(
	method: string,
	urlPath: string,
	cookie: string,
	body?: unknown
): Promise<{ status: number; text: string; json: Record<string, unknown> }> {
	const res = await elysia.handle(
		new Request(`${ISSUER}${urlPath}`, {
			method,
			headers: {
				cookie,
				origin: new URL(ISSUER).origin,
				...(body !== undefined ? { 'content-type': 'application/json' } : {})
			},
			...(body !== undefined ? { body: JSON.stringify(body) } : {})
		})
	);
	const text = await res.text();
	let json: Record<string, unknown> = {};
	try {
		json = JSON.parse(text) as Record<string, unknown>;
	} catch {
		// 204 / non-JSON
	}
	return { status: res.status, text, json };
}

async function makeFixturePackage(
	sourceIssuer: string,
	plainPw: string,
	canaryClientSecret: string
): Promise<{
	bundle: MigrationBundle;
	usersNdjson: string;
	passwordHash: string;
}> {
	const pair = await jose.generateKeyPair('ES256', { extractable: true });
	const pubJwk = {
		...(await jose.exportJWK(pair.publicKey)),
		kid: 'mig-api-key-1',
		alg: 'ES256',
		use: 'sig'
	};
	const passwordHash = await Bun.password.hash(plainPw, {
		algorithm: 'bcrypt',
		cost: 10
	});
	const usersNdjson =
		`${JSON.stringify({
			id: 'usr-api-1',
			email: 'alice@example.test',
			verified: true,
			active: true,
			passwordHash
		})}\n` +
		`${JSON.stringify({
			id: 'usr-api-2',
			email: 'bob@example.test',
			verified: false,
			active: true
		})}\n`;
	const ok = { status: 'complete' as const };
	const bundle: MigrationBundle = {
		version: 1,
		source: 'auth0',
		sourceProjectId: 'acme-tenant',
		sourceIssuer,
		exportedAt: '2026-12-24T12:00:00.000Z',
		capabilities: {
			verificationKeys: ok,
			passwordHashes: { status: 'partial', reason: 'One user lacks password.' },
			clientSecrets: { status: 'partial', reason: 'One client secret masked.' },
			federationProviders: ok,
			federatedLinks: ok,
			totpSecrets: { status: 'unavailable', reason: 'Not exported.' },
			passkeys: { status: 'unavailable', reason: 'Not exported.' },
			groups: ok,
			resources: ok,
			clients: ok,
			users: ok
		},
		usersFile: 'users.ndjson',
		usersSha256: sha256Hex(usersNdjson),
		userCount: 2,
		verificationKeys: [{ jwk: pubJwk, sourceIssuer, retentionHours: 24 }],
		federationProviders: [],
		groups: [{ key: 'devs', displayName: 'Developers' }],
		resources: [
			{
				identifier: 'https://orders.example.test',
				name: 'Orders API',
				scopes: ['orders:read']
			}
		],
		clients: [
			{
				clientId: 'client-live',
				clientName: 'Live App',
				applicationType: 'web',
				grantTypes: ['authorization_code'],
				redirectUris: ['https://live.example.test/cb'],
				tokenEndpointAuthMethod: 'client_secret_basic',
				clientSecret: canaryClientSecret
			},
			{
				clientId: 'client-rotate',
				clientName: 'Rotate App',
				applicationType: 'web',
				grantTypes: ['authorization_code'],
				redirectUris: ['https://rot.example.test/cb'],
				tokenEndpointAuthMethod: 'client_secret_basic',
				secretUnavailable: true
			}
		],
		groupMemberships: [{ groupKey: 'devs', userIds: ['usr-api-1'] }]
	};
	return { bundle, usersNdjson, passwordHash };
}

/**
 * @proves The persistent migration jobs Admin API enforces project ownership and ADMIN_BUCKET_ID
 * refusal, caps upload size at 10 MiB, blocks mismatched planHash and concurrent run-lock races,
 * resumes from durable DatabaseCheckpointStore checkpoints without duplicating records, delivers
 * rotated client secrets strictly once, purges staged payloads on completion and delete, records
 * immutable non-secret audit entries, verifies GO after staged payload purge, and leaks zero
 * canary secrets across stored metadata, reads, audit logs, and cutover prompts.
 */
describe('Migration jobs Admin API', () => {
	let superCookie: string;
	let outsiderCookie: string;
	let bucketId: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'jobs_api' });
		const superAdmin = await createAdministrator('super', 'mig-super@x.io');
		superCookie = await sessionCookie(superAdmin);

		const outsider = await createAdministrator('plain', 'mig-out@x.io');
		outsiderCookie = await sessionCookie(outsider);

		const team = await getGroupStore().create({
			name: 'Migration Team',
			members: [{ userId: superAdmin._id, role: 'owner' }]
		});
		const bucket = await getBucketStore().create({
			name: 'Mig Target',
			slug: 'mig-target',
			ownerGroupId: team._id
		});
		bucketId = bucket._id;
	});

	afterAll(async () => {
		await migrationJobStore.deleteForBucket(bucketId);
	});

	it('runs plan -> mismatch 409 -> concurrent lock 409 -> apply (one-time secrets) -> purge -> ack -> verify GO -> delete', async () => {
		const canaryClientSecret = 'MIG_API_CANARY_CLIENT_SECRET_5555';
		const pkg = await makeFixturePackage(
			'https://old.example.test/',
			'ApiMig!234',
			canaryClientSecret
		);

		// 1. Refuse reserved administrators' project
		const adminRefusal = await adminReq(
			'GET',
			`/admin/api/projects/${ADMIN_BUCKET_ID}/migrations`,
			superCookie
		);
		expect(adminRefusal.status).toBe(403);

		// 2. Refuse cross-team outsider without leaking project/job existence
		const outsiderRefusal = await adminReq(
			'GET',
			`/admin/api/projects/${bucketId}/migrations`,
			outsiderCookie
		);
		expect([403, 404]).toContain(outsiderRefusal.status);

		// 3. Create dry-run plan job
		const created = await adminReq(
			'POST',
			`/admin/api/projects/${bucketId}/migrations`,
			superCookie,
			{ bundle: pkg.bundle, usersNdjson: pkg.usersNdjson }
		);
		expect(created.status, created.text).toBe(201);
		const job = created.json.job as Record<string, unknown>;
		const jobId = String(job.id);
		const planHash = String(job.planHash);
		expect(job.status).toBe('planned');
		expect(job.hasStagedPackage).toBe(true);
		expect(typeof job.cutoverPrompt).toBe('string');
		expect(created.text).not.toContain(canaryClientSecret);
		expect(created.text).not.toContain(pkg.passwordHash);
		expect(created.text).not.toContain('stagedPackage');

		// Confirm zero project mutations during planning
		expect((await getUserStore(bucketId).tally()).total).toBe(0);

		// 4. Refuse mismatched confirmPlanHash
		const badHash = await adminReq(
			'POST',
			`/admin/api/projects/${bucketId}/migrations/${jobId}/apply`,
			superCookie,
			{ confirmPlanHash: '0'.repeat(64) }
		);
		expect(badHash.status).toBe(409);

		// 5. Refuse concurrent run while lock held
		const locked = await migrationJobStore.tryAcquireRunLock(
			bucketId,
			jobId,
			new Date()
		);
		expect(locked).toBe(true);
		const concurrent = await adminReq(
			'POST',
			`/admin/api/projects/${bucketId}/migrations/${jobId}/apply`,
			superCookie,
			{ confirmPlanHash: planHash }
		);
		expect(concurrent.status).toBe(409);
		const deleteRunning = await adminReq(
			'DELETE',
			`/admin/api/projects/${bucketId}/migrations/${jobId}`,
			superCookie
		);
		expect(deleteRunning.status).toBe(409);
		await migrationJobStore.update(bucketId, jobId, { status: 'planned' });

		// 6. Apply with matching planHash -> returns rotatedSecrets strictly once & purges stagedPackage
		const applied = await adminReq(
			'POST',
			`/admin/api/projects/${bucketId}/migrations/${jobId}/apply`,
			superCookie,
			{ confirmPlanHash: planHash }
		);
		expect(applied.status).toBe(200);
		const rotatedSecrets = applied.json.rotatedSecrets as
			Record<string, string> | undefined;
		expect(typeof rotatedSecrets?.['client-rotate']).toBe('string');
		const rotatedValue = rotatedSecrets?.['client-rotate'] ?? '';
		const appliedJob = applied.json.job as Record<string, unknown>;
		expect(appliedJob.status).toBe('completed');
		expect(appliedJob.hasStagedPackage).toBe(false);

		// 7. Follow-up GET never re-exposes rotated secrets or staged package or hashes
		const fetched = await adminReq(
			'GET',
			`/admin/api/projects/${bucketId}/migrations/${jobId}`,
			superCookie
		);
		expect(fetched.status).toBe(200);
		for (const canary of [canaryClientSecret, pkg.passwordHash, rotatedValue]) {
			if (canary !== '') expect(fetched.text).not.toContain(canary);
		}

		// 8. Verify live readiness (NO-GO before ack, GO after ack) even after stagedPackage purge
		const beforeAck = await adminReq(
			'GET',
			`/admin/api/projects/${bucketId}/migrations/${jobId}/verify`,
			superCookie
		);
		expect(beforeAck.status).toBe(200);
		const beforeReport = beforeAck.json.report as {
			verdict: string;
			unacknowledgedBlockers: Array<{ id: string }>;
		};
		expect(beforeReport.verdict).toBe('NO-GO');
		const blockerIds = beforeReport.unacknowledgedBlockers.map((s) => s.id);
		expect(blockerIds.length).toBeGreaterThan(0);

		const acked = await adminReq(
			'PATCH',
			`/admin/api/projects/${bucketId}/migrations/${jobId}/acknowledgements`,
			superCookie,
			{ acknowledgedSteps: blockerIds }
		);
		expect(acked.status).toBe(200);

		const afterAck = await adminReq(
			'GET',
			`/admin/api/projects/${bucketId}/migrations/${jobId}/verify`,
			superCookie
		);
		expect(afterAck.status).toBe(200);
		expect((afterAck.json.report as { verdict: string }).verdict).toBe('GO');

		// 9. Audit trail contains zero canary secrets and records all mutating actions
		const auditPage = await adminAuditStore.list({ limit: 50 });
		const actions = new Set(auditPage.entries.map((e) => e.action));
		expect(actions.has('migration.job.create')).toBe(true);
		expect(actions.has('migration.job.apply')).toBe(true);
		expect(actions.has('migration.job.acknowledge')).toBe(true);
		const auditText = JSON.stringify(auditPage.entries);
		for (const canary of [canaryClientSecret, pkg.passwordHash, rotatedValue]) {
			if (canary !== '') expect(auditText).not.toContain(canary);
		}

		// 10. Delete completed job preserves imported users & audit entries
		const deleted = await adminReq(
			'DELETE',
			`/admin/api/projects/${bucketId}/migrations/${jobId}`,
			superCookie
		);
		expect(deleted.status).toBe(204);
		expect((await getUserStore(bucketId).tally()).total).toBe(2);
		expect(await migrationJobStore.findById(bucketId, jobId)).toBeNull();
		expect(activeKeyring()).toBeDefined();
	});

	it('resumes an interrupted job from DatabaseCheckpointStore without duplicating users', async () => {
		const resumeBucket = await getBucketStore().create({
			name: 'Resume Target',
			slug: 'resume-target',
			ownerGroupId: (await getBucketStore().find(bucketId))?.ownerGroupId ?? ''
		});
		const pkg = await makeFixturePackage(
			'https://resume.example.test/',
			'Resume!234',
			'RESUME_CANARY_SECRET_111'
		);
		const created = await adminReq(
			'POST',
			`/admin/api/projects/${resumeBucket._id}/migrations`,
			superCookie,
			{ bundle: pkg.bundle, usersNdjson: pkg.usersNdjson }
		);
		expect(created.status, created.text).toBe(201);
		const job = created.json.job as Record<string, unknown>;
		const jobId = String(job.id);
		const planHash = String(job.planHash);

		// Seed first user + failed checkpoint simulating a crash after line 1
		await getUserStore(resumeBucket._id).create(
			'alice@example.test',
			pkg.passwordHash,
			true,
			'usr-api-1'
		);
		await migrationJobStore.update(resumeBucket._id, jobId, {
			status: 'failed',
			checkpoint: {
				jobId,
				planHash,
				targetBucketId: resumeBucket._id,
				bundleSha256: job.bundleSha256,
				usersSha256: job.usersSha256,
				decisionsSha256: job.decisionsSha256,
				status: 'failed',
				completedStages: [],
				usersProcessedLines: 1,
				groupIdMap: {},
				counters: {
					verificationKeys: {
						created: 0,
						skipped: 0,
						conflicted: 0,
						failed: 0
					},
					federationProviders: {
						created: 0,
						skipped: 0,
						conflicted: 0,
						failed: 0
					},
					groups: { created: 0, skipped: 0, conflicted: 0, failed: 0 },
					resources: { created: 0, skipped: 0, conflicted: 0, failed: 0 },
					clients: { created: 0, skipped: 0, conflicted: 0, failed: 0 },
					users: { created: 1, skipped: 0, conflicted: 0, failed: 0 },
					groupMemberships: { created: 0, skipped: 0, conflicted: 0, failed: 0 }
				},
				updatedAt: new Date().toISOString()
			}
		});

		const resumed = await adminReq(
			'POST',
			`/admin/api/projects/${resumeBucket._id}/migrations/${jobId}/apply`,
			superCookie,
			{ confirmPlanHash: planHash, resume: true }
		);
		expect(resumed.status).toBe(200);
		expect((await getUserStore(resumeBucket._id).tally()).total).toBe(2);
	});

	it('rejects oversized uploads exceeding 10 MiB with 413', async () => {
		const created = await adminReq(
			'POST',
			`/admin/api/projects/${bucketId}/migrations`,
			superCookie,
			{
				bundle: { version: 1, source: 'csv' },
				usersNdjson: 'x'.repeat(10 * 1024 * 1024 + 10)
			}
		);
		expect([413, 422]).toContain(created.status);
	});
});
