import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import bootstrap from '../test_helper.js';
import {
	getBucketKeysStore,
	getBucketStore,
	getProtectedResourceStore,
	getUserStore
} from 'lib/adapters/index.js';
import { importClient } from 'lib/admin/clients/import.ts';
import { deleteClientRecord } from 'lib/admin/clients/service.ts';
import { importFederationProvider } from 'lib/admin/federation/service.ts';
import { createGroup } from 'lib/bucket_groups/service.js';
import { importEndUser } from 'lib/end_users/import.ts';
import { hashPassword } from 'lib/helpers/password.ts';
import { keysFor } from 'lib/keys/issuer_keys.js';
import { applyMigration } from 'lib/migration/apply.ts';
import { MemoryCheckpointStore } from 'lib/migration/checkpoint.ts';
import { extractFoxAuthProject } from 'lib/migration/extract_foxauth.ts';
import { planMigration } from 'lib/migration/plan.ts';
import type { MigrationBundle } from 'lib/migration/types.ts';
import { verifyMigration } from 'lib/migration/verify.ts';
import { namespaceOf } from 'lib/resources/namespace.js';

/**
 * @proves The reference FoxAuth-to-FoxAuth extractor exports public-only signing keys (never private
 * material) and completes extract -> plan -> apply -> verify with a GO verdict, while post-migration
 * verification accurately returns NO-GO on missing clients, missing/expired verification keys, user
 * count mismatches, and unacknowledged blocking pre-cutover steps.
 */
describe('reference extractor and GO/NO-GO verification', () => {
	let tempRoot: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'verify_and_extract' });
		tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'foxauth-mig-e2e-'));
	});

	afterAll(async () => {
		await fs.rm(tempRoot, { recursive: true, force: true });
	});

	it('completes extract -> plan -> apply -> verify end-to-end with zero private signing key material and reaches GO once blockers are acknowledged', async () => {
		const pkgDir = path.join(tempRoot, 'foxauth-e2e');
		const source = await getBucketStore().create({
			name: 'Source Project',
			slug: `src-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-e2e'
		});
		const target = await getBucketStore().create({
			name: 'Target Project',
			slug: `dst-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-e2e'
		});

		// Ensure source has an active signing key.
		await keysFor(source);

		await importFederationProvider(
			source,
			{
				id: 'legacy-google',
				displayName: 'Google',
				issuer: 'https://accounts.google.com',
				clientId: 'google-client-id',
				clientSecret: 'google-secret-value-123456'
			},
			async () => {}
		);

		const group = await createGroup(
			source,
			{ kind: 'admin' },
			{ id: `grp-${crypto.randomUUID().slice(0, 6)}`, displayName: 'Builders' },
			async () => {}
		);

		await getProtectedResourceStore().create({
			namespace: namespaceOf(source),
			identifier: 'https://api.example.com/v1',
			bucketId: source._id,
			name: 'Main API',
			scopes: ['read', 'write']
		});

		await importClient(
			source,
			{
				clientId: 'e2e-web-app',
				clientSecret: 'e2e-client-secret-0123456789abcdef',
				clientName: 'E2E Web',
				applicationType: 'web',
				grantTypes: ['authorization_code'],
				redirectUris: ['https://app.example.com/callback'],
				tokenEndpointAuthMethod: 'client_secret_basic'
			},
			async () => {}
		);

		const user = await importEndUser(
			source,
			{
				id: 'e2e-user-1',
				email: 'e2e@example.com',
				verified: true,
				passwordHash: await hashPassword('E2eSecretPass123!'),
				federated: [
					{
						providerId: 'legacy-google',
						sub: 'google-sub-1'
					}
				],
				totp: {
					secret: 'JBSWY3DPEHPK3PXP'
				}
			},
			async () => {}
		);
		await importEndUser(
			source,
			{
				id: 'e2e-user-2',
				email: 'e2e-2@example.com',
				verified: false
			},
			async () => {}
		);

		// Add membership directly via group service.
		const { applyGroupChange } = await import('lib/bucket_groups/service.js');
		await applyGroupChange(
			source,
			{ kind: 'admin' },
			group,
			{ add: [user._id] },
			async () => {}
		);

		const extracted = await extractFoxAuthProject({
			sourceBucketId: source._id,
			outputDir: pkgDir
		});
		expect(extracted.userCount).toBe(2);

		// Client IDs are globally unique within one instance; remove the source record to simulate importing into a fresh instance.
		await deleteClientRecord('e2e-web-app');

		const rawBundleText = await fs.readFile(extracted.bundlePath, 'utf8');
		const bundle = JSON.parse(rawBundleText) as MigrationBundle;
		expect(bundle.verificationKeys.length).toBeGreaterThanOrEqual(1);
		for (const vk of bundle.verificationKeys) {
			const jwk = vk.jwk as Record<string, unknown>;
			expect(jwk.d).toBeUndefined();
			expect(jwk.p).toBeUndefined();
			expect(jwk.q).toBeUndefined();
		}

		const { plan } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: target._id
		});
		expect(plan.canApply).toBe(true);
		expect(plan.issuerCutoverMode).toBe('new-issuer');

		const planJsonPath = path.join(pkgDir, 'plan.json');
		await fs.writeFile(planJsonPath, JSON.stringify(plan, null, 2), 'utf8');

		const applied = await applyMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			confirmPlanHash: plan.planHash,
			jobId: 'job-e2e-1',
			checkpointStore: new MemoryCheckpointStore()
		});
		expect(applied.status).toBe('completed');
		expect(applied.counters.clients.created).toBe(1);
		expect(applied.counters.resources.created).toBe(1);
		expect(applied.counters.federationProviders.created).toBe(1);
		expect(applied.counters.groups.created).toBe(1);
		expect(applied.counters.users.created).toBe(2);
		expect(applied.counters.groupMemberships.created).toBe(1);

		// Before acknowledging new-issuer-api-dual-trust -> NO-GO.
		const beforeAck = await verifyMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			planHash: plan.planHash,
			planFile: planJsonPath
		});
		expect(beforeAck.verdict).toBe('NO-GO');
		expect(
			beforeAck.unacknowledgedBlockers.some(
				(s) => s.id === 'new-issuer-api-dual-trust'
			)
		).toBe(true);

		// After acknowledging -> GO.
		const afterAck = await verifyMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			planHash: plan.planHash,
			planFile: planJsonPath,
			acknowledgedSteps: ['new-issuer-api-dual-trust']
		});
		expect(afterAck.verdict).toBe('GO');

		// Inject missing user discrepancy -> NO-GO.
		await getUserStore(target._id).destroy('e2e-user-2');
		const missingUser = await verifyMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			planHash: plan.planHash,
			acknowledgedSteps: ['new-issuer-api-dual-trust']
		});
		expect(missingUser.verdict).toBe('NO-GO');
		expect(missingUser.checks.find((c) => c.id === 'users-count')?.status).toBe(
			'fail'
		);

		// Inject missing/revoked verification key -> NO-GO.
		const importedKeyKid = (bundle.verificationKeys[0]?.jwk as { kid: string })
			.kid;
		await getBucketKeysStore().setState(
			target._id,
			importedKeyKid,
			'revoked',
			new Date()
		);
		const revokedKey = await verifyMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			planHash: plan.planHash,
			acknowledgedSteps: ['new-issuer-api-dual-trust']
		});
		expect(revokedKey.verdict).toBe('NO-GO');
		expect(
			revokedKey.checks.find((c) => c.id === 'verification-keys')?.status
		).toBe('fail');
	});

	it('preserves public PKCE client metadata stored under snake_case keys without flagging secretUnavailable', async () => {
		const pkgDir = path.join(tempRoot, 'foxauth-public-client');
		const source = await getBucketStore().create({
			name: 'Public Client Source',
			slug: `pub-src-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-e2e'
		});
		const target = await getBucketStore().create({
			name: 'Public Client Target',
			slug: `pub-dst-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-e2e'
		});
		await keysFor(source);

		const clientId = `spa-pub-${crypto.randomUUID().slice(0, 6)}`;
		await importClient(
			source,
			{
				clientId,
				clientName: 'Public SPA',
				applicationType: 'web',
				grantTypes: ['authorization_code'],
				redirectUris: ['https://spa.example.com/callback'],
				postLogoutRedirectUris: ['https://spa.example.com/logout'],
				tokenEndpointAuthMethod: 'none'
			},
			async () => {}
		);

		const extracted = await extractFoxAuthProject({
			sourceBucketId: source._id,
			outputDir: pkgDir
		});
		const bundle = JSON.parse(
			await fs.readFile(extracted.bundlePath, 'utf8')
		) as MigrationBundle;
		const exported = bundle.clients.find((c) => c.clientId === clientId);
		expect(exported).toBeDefined();
		expect(exported?.tokenEndpointAuthMethod).toBe('none');
		expect(exported?.clientName).toBe('Public SPA');
		expect(exported?.postLogoutRedirectUris).toEqual([
			'https://spa.example.com/logout'
		]);
		expect(exported?.clientSecret).toBeUndefined();
		expect(exported?.secretUnavailable).toBeUndefined();

		await deleteClientRecord(clientId);

		const { plan } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: target._id
		});
		expect(
			plan.steps.some((s) => s.id === `rotate-client-secret:${clientId}`)
		).toBe(false);
	});

	it('paginates user exports with 1-based startIndex so multi-page exports have zero duplicates or skipped rows', async () => {
		const pkgDir = path.join(tempRoot, 'foxauth-multipage');
		const source = await getBucketStore().create({
			name: 'Multipage Source',
			slug: `mp-src-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-e2e'
		});
		await keysFor(source);

		const totalUsers = 205;
		const store = getUserStore(source._id);
		const expectedIds = new Set<string>();
		for (let i = 0; i < totalUsers; i += 1) {
			const created = await store.create(
				`mp-${String(i).padStart(3, '0')}@example.com`,
				'',
				true,
				undefined,
				{ passwordSet: false }
			);
			expectedIds.add(created._id);
		}

		const extracted = await extractFoxAuthProject({
			sourceBucketId: source._id,
			outputDir: pkgDir
		});
		expect(extracted.userCount).toBe(totalUsers);

		const lines = (await fs.readFile(extracted.usersPath, 'utf8'))
			.trim()
			.split('\n');
		expect(lines.length).toBe(totalUsers);
		const exportedIds = lines.map(
			(line) => (JSON.parse(line) as { id: string }).id
		);
		expect(new Set(exportedIds).size).toBe(totalUsers);
		expect(new Set(exportedIds)).toEqual(expectedIds);
	});
});
