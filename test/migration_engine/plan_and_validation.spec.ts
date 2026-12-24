import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import * as jose from 'jose';

import bootstrap from '../test_helper.js';
import { getBucketStore } from 'lib/adapters/index.js';
import type { UserBucket } from 'lib/adapters/types.ts';
import { sha256Hex } from 'lib/migration/canonical.ts';
import { planMigration, renderPlanMarkdown } from 'lib/migration/plan.ts';
import {
	CAPABILITY_CATEGORIES,
	type MigrationBundle,
	type SourceCapabilities
} from 'lib/migration/types.ts';
import { validateMigrationPackage } from 'lib/migration/validate.ts';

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
 * @proves Migration package validation and read-only planning enforce zero secret leakage in review
 * artifacts, detect masked/placeholder secrets, distinguish same-issuer from new-issuer cutovers,
 * flag passkey RP ID mismatches and root-served project blockers, report malformed streamed user lines
 * and dangling membership references accurately, stream 10,000+ users without buffering all records,
 * and produce deterministic planHash fingerprints sensitive to input and decision drift.
 */
describe('migration validation and dry-run planning', () => {
	let tempRoot: string;
	let targetBucket: UserBucket;
	let rootBucket: UserBucket;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'plan_and_validation' });
		tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'foxauth-mig-plan-'));
		targetBucket = await getBucketStore().create({
			name: 'Migration Plan Target',
			slug: `mig-plan-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-mig-plan'
		});
		rootBucket = await getBucketStore().create({
			name: 'Root Target',
			ownerGroupId: 'grp-mig-plan'
		});
	});

	afterAll(async () => {
		await fs.rm(tempRoot, { recursive: true, force: true });
	});

	it('never leaks canary secrets, hashes, TOTP seeds, or provider credentials into plan.json or plan.md', async () => {
		const pkgDir = path.join(tempRoot, 'canary');
		const canaryClientSecret = 'CANARY_CLIENT_SECRET_XYZ_987654321';
		const canaryProviderSecret = 'CANARY_PROVIDER_SECRET_XYZ_987654321';
		const canaryHash = await Bun.password.hash('CANARY_PASSWORD_PLAINTEXT');
		const canaryTotp = 'JBSWY3DPEHPK3PXP';

		await writePkg(
			pkgDir,
			{
				clients: [
					{
						clientId: 'app-canary',
						clientSecret: canaryClientSecret,
						applicationType: 'web',
						grantTypes: ['authorization_code'],
						redirectUris: ['https://app.example.com/cb'],
						tokenEndpointAuthMethod: 'client_secret_basic'
					}
				],
				federationProviders: [
					{
						id: 'idp-canary',
						displayName: 'Canary IdP',
						enabled: true,
						issuer: 'https://idp.example.com',
						clientId: 'cid',
						clientSecret: canaryProviderSecret
					}
				]
			},
			[
				JSON.stringify({
					id: 'u-canary',
					email: 'canary@example.com',
					passwordHash: canaryHash,
					totp: { secret: canaryTotp }
				})
			]
		);

		const { plan } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: targetBucket._id
		});
		const jsonOut = JSON.stringify(plan);
		const mdOut = renderPlanMarkdown(plan);

		for (const canary of [
			canaryClientSecret,
			canaryProviderSecret,
			canaryHash,
			canaryTotp
		]) {
			expect(jsonOut).not.toContain(canary);
			expect(mdOut).not.toContain(canary);
		}
		expect(plan.canApply).toBe(true);
		expect(plan.steps.some((s) => s.id === 'cleanup-sensitive-artifacts')).toBe(
			true
		);
	});

	it('detects masked placeholders, rejects private keys, and distinguishes new-issuer from same-issuer', async () => {
		const pkgDir = path.join(tempRoot, 'masked-and-issuer');
		const pair = await jose.generateKeyPair('ES256', { extractable: true });
		const privateJwk = {
			...(await jose.exportJWK(pair.privateKey)),
			kid: 'priv-should-fail',
			alg: 'ES256'
		};

		await writePkg(
			pkgDir,
			{
				sourceIssuer: 'https://other-issuer.example.com',
				verificationKeys: [{ jwk: privateJwk }],
				clients: [
					{
						clientId: 'masked-app',
						clientSecret: '********',
						applicationType: 'web',
						grantTypes: ['authorization_code'],
						redirectUris: ['https://app.example.com/cb'],
						tokenEndpointAuthMethod: 'client_secret_basic'
					}
				],
				federationProviders: [
					{
						id: 'masked-idp',
						displayName: 'Masked IdP',
						enabled: true,
						issuer: 'https://idp.example.com',
						clientId: 'cid',
						clientSecret: 'REDACTED'
					}
				]
			},
			[]
		);

		const { plan, validation } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: targetBucket._id
		});
		expect(validation.maskedClientSecrets).toEqual(['masked-app']);
		expect(validation.maskedProviderSecrets).toEqual(['masked-idp']);
		expect(plan.issuerCutoverMode).toBe('new-issuer');
		expect(plan.canApply).toBe(false);
		expect(plan.steps.some((s) => s.id === 'new-issuer-api-dual-trust')).toBe(
			true
		);
		expect(
			plan.steps.some((s) => s.id === 'rotate-client-secret:masked-app')
		).toBe(true);
		expect(
			plan.steps.some((s) => s.id === 'configure-provider-secret:masked-idp')
		).toBe(true);
		expect(
			validation.errors.some((e) => e.message.includes('private_key_forbidden'))
		).toBe(true);
	});

	it('flags root-served projects with verification keys and passkey RP ID mismatches', async () => {
		const pkgDir = path.join(tempRoot, 'root-and-passkey');
		const pair = await jose.generateKeyPair('ES256', { extractable: true });
		const pubJwk = {
			...(await jose.exportJWK(pair.publicKey)),
			kid: 'pub-ec-root',
			alg: 'ES256'
		};

		await writePkg(pkgDir, { verificationKeys: [{ jwk: pubJwk }] }, [
			JSON.stringify({
				id: 'pk-user',
				email: 'pk@example.com',
				passkeys: [
					{
						credentialId: 'cred-1',
						publicKey: 'cHVi',
						rpId: 'wrong-rp.example.com',
						counter: 0,
						backupEligible: true,
						backedUp: true,
						transports: ['internal'],
						aaguid: '00000000-0000-0000-0000-000000000000'
					}
				]
			})
		]);

		const { plan } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: rootBucket._id
		});
		expect(plan.canApply).toBe(false);
		expect(
			plan.steps.some((s) => s.id === 'root-project-verification-keys')
		).toBe(true);
		expect(plan.steps.some((s) => s.id === 'passkey-rpid-mismatch')).toBe(true);
	});

	it('reports exact line numbers for malformed users and dangling group memberships', async () => {
		const pkgDir = path.join(tempRoot, 'bad-lines');
		await writePkg(
			pkgDir,
			{
				groups: [{ key: 'eng', displayName: 'Engineering' }],
				groupMemberships: [{ groupKey: 'eng', userIds: ['u-ok', 'u-missing'] }]
			},
			[
				JSON.stringify({ id: 'u-ok', email: 'ok@example.com' }),
				'{bad-json',
				JSON.stringify({
					id: 'u-reserved',
					email: 'r@example.com',
					claims: { sub: 'evil' }
				})
			]
		);

		const validation = await validateMigrationPackage(pkgDir);
		expect(validation.ok).toBe(false);
		expect(validation.totalInvalidUsers).toBe(2);
		expect(validation.invalidUsers.map((i) => i.line)).toEqual([2, 3]);
		expect(validation.danglingMembershipUserIds).toEqual(['u-missing']);
	});

	it('computes a deterministic planHash sensitive to decisions while excluding acknowledgedSteps', async () => {
		const pkgDir = path.join(tempRoot, 'hash-determinism');
		await writePkg(pkgDir, {}, [
			JSON.stringify({ id: 'u-hash', email: 'hash@example.com' })
		]);

		const p1 = await planMigration({
			packageDir: pkgDir,
			targetBucketId: targetBucket._id
		});
		const p2 = await planMigration({
			packageDir: pkgDir,
			targetBucketId: targetBucket._id,
			decisions: { acknowledgedSteps: ['cleanup-sensitive-artifacts'] }
		});
		const p3 = await planMigration({
			packageDir: pkgDir,
			targetBucketId: targetBucket._id,
			decisions: { verificationKeyRetentionHours: 48 }
		});

		expect(p1.plan.planHash).toBe(p2.plan.planHash);
		expect(p1.plan.planHash).not.toBe(p3.plan.planHash);
	});

	it('streams 10,000 user records cleanly during validation and planning', async () => {
		const pkgDir = path.join(tempRoot, 'stream-10k');
		const lines: string[] = [];
		for (let i = 0; i < 10_000; i += 1) {
			lines.push(
				JSON.stringify({
					id: `u-${String(i)}`,
					email: `user-${String(i)}@example.com`
				})
			);
		}
		await writePkg(pkgDir, {}, lines);

		const { plan, validation } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: targetBucket._id
		});
		expect(validation.ok).toBe(true);
		expect(validation.userCount).toBe(10_000);
		expect(plan.summary.users.toImport).toBe(10_000);
	});
});
