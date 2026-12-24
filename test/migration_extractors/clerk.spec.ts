import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import * as jose from 'jose';

import bootstrap from '../test_helper.js';
import { fetchAnswering } from '../fetch_mock.js';
import { getBucketStore, getUserStore } from 'lib/adapters/index.js';
import { verifyPassword } from 'lib/helpers/password.ts';
import { applyMigration } from 'lib/migration/apply.ts';
import { MemoryCheckpointStore } from 'lib/migration/checkpoint.ts';
import { extractClerkInstance } from 'lib/migration/extractors/clerk.ts';
import { planMigration } from 'lib/migration/plan.ts';
import type {
	MigrationBundle,
	MigrationUserRecord
} from 'lib/migration/types.ts';
import { verifyMigration } from 'lib/migration/verify.ts';

function readHeader(
	init: RequestInit | undefined,
	name: string
): string | undefined {
	if (!init?.headers) return undefined;
	return new Headers(init.headers).get(name) ?? undefined;
}

/**
 * @proves The read-only Clerk Backend API extractor fetches public JWKS without Authorization
 * headers, strips private JWK members, flags unavailable OAuth app secrets honestly, maps
 * organizations/memberships, resolves primary email verification strictly, maps banned/locked to
 * inactive, preserves external federated accounts, validates supported password_digest values while
 * omitting weak hashes, retries 429 pagination cleanly, leaks zero Clerk secrets, refuses missing
 * CLI credentials with exit code 2, and achieves Spec 149 GO.
 */
describe('Clerk SaaS extractor', () => {
	let tempRoot: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'clerk' });
		tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'foxauth-mig-clerk-'));
	});

	afterAll(async () => {
		await fs.rm(tempRoot, { recursive: true, force: true });
	});

	it('extracts a Clerk instance with digests, 429 retry, banned/unverified users, and reaches GO', async () => {
		const pair = await jose.generateKeyPair('ES256', { extractable: true });
		const privateJwk = {
			...(await jose.exportJWK(pair.privateKey)),
			kid: 'clerk-key-1',
			alg: 'ES256'
		};

		const canarySecretKey = 'sk_test_CLERK_CANARY_KEY_7777';
		const plainPw = 'ClerkPass!234';
		const bcryptHash = await Bun.password.hash(plainPw, {
			algorithm: 'bcrypt',
			cost: 10
		});
		const argon2Hash = await Bun.password.hash(plainPw, {
			algorithm: 'argon2id'
		});
		let jwksSawAuth = false;
		let usersOffset0Attempts = 0;

		const fetchImpl = fetchAnswering(async (input, init) => {
			const url = new URL(
				typeof input === 'string'
					? input
					: input instanceof URL
						? input.href
						: input.url
			);
			if (url.pathname === '/.well-known/jwks.json') {
				if (readHeader(init, 'authorization')) jwksSawAuth = true;
				return new Response(JSON.stringify({ keys: [privateJwk] }), {
					status: 200
				});
			}
			expect(readHeader(init, 'authorization')).toBe(
				`Bearer ${canarySecretKey}`
			);

			if (url.pathname === '/v1/oauth_applications') {
				return new Response(
					JSON.stringify({
						data: [
							{
								id: 'oapp_1',
								client_id: 'clerk-web-1',
								name: 'Clerk Web',
								callback_url: 'https://clerk-app.example.test/cb',
								public: false
							}
						]
					}),
					{ status: 200 }
				);
			}
			if (url.pathname === '/v1/organizations') {
				return new Response(
					JSON.stringify({
						data: [{ id: 'org_1', slug: 'product', name: 'Product Team' }]
					}),
					{ status: 200 }
				);
			}
			if (url.pathname === '/v1/organizations/org_1/memberships') {
				if (url.searchParams.get('offset') !== '0') {
					return new Response(JSON.stringify({ data: [] }), { status: 200 });
				}
				return new Response(
					JSON.stringify({
						data: [
							{ public_user_data: { user_id: 'user_1' } },
							{ public_user_data: { user_id: 'user_no_email' } }
						]
					}),
					{ status: 200 }
				);
			}
			if (url.pathname === '/v1/users') {
				const offset = url.searchParams.get('offset');
				if (offset === '0') {
					usersOffset0Attempts += 1;
					if (usersOffset0Attempts === 1) {
						return new Response('rate limit', {
							status: 429,
							headers: { 'retry-after': '0' }
						});
					}
					return new Response(
						JSON.stringify([
							{
								id: 'user_1',
								primary_email_address_id: 'em_primary',
								email_addresses: [
									{
										id: 'em_other',
										email_address: 'other@example.test',
										verification: { status: 'unverified' }
									},
									{
										id: 'em_primary',
										email_address: 'alice@example.test',
										verification: { status: 'verified' }
									}
								],
								first_name: 'Alice',
								last_name: 'Lee',
								username: 'alicelee',
								image_url: 'https://cdn.example.test/alice-clerk.png',
								banned: false,
								locked: false,
								password_digest: bcryptHash,
								external_accounts: [
									{ provider: 'oauth_google', provider_user_id: 'g-456' }
								]
							},
							{
								id: 'user_2',
								primary_email_address_id: 'em_2',
								email_addresses: [
									{
										id: 'em_2',
										email_address: 'bob@example.test',
										verification: { status: 'unverified' }
									}
								],
								banned: true,
								locked: false,
								password_digest: argon2Hash
							}
						]),
						{ status: 200 }
					);
				}
				if (offset === '2') {
					return new Response(
						JSON.stringify([
							{
								id: 'user_3',
								primary_email_address_id: 'em_3',
								email_addresses: [
									{
										id: 'em_3',
										email_address: 'carol@example.test',
										verification: { status: 'verified' }
									}
								],
								banned: false,
								locked: true,
								password_digest: 'sha1$weak$digest'
							},
							{ id: 'user_no_email', email_addresses: [] }
						]),
						{ status: 200 }
					);
				}
				return new Response(JSON.stringify([]), { status: 200 });
			}
			return new Response('not found', { status: 404 });
		});

		const outDir = path.join(tempRoot, 'clerk-pkg');
		const summary = await extractClerkInstance({
			sourceIssuer: 'https://acme.clerk.accounts.dev',
			secretKey: canarySecretKey,
			outputDir: outDir,
			pageSize: 2,
			http: { fetchImpl, retryBaseDelayMs: 0 }
		});

		expect(jwksSawAuth).toBe(false);
		expect(usersOffset0Attempts).toBe(2);
		expect(summary.source).toBe('clerk');
		expect(summary.userCount).toBe(3);
		expect(summary.skipped.missingEmail).toBe(1);
		expect(summary.skipped.unsupportedPasswordHashes).toBe(1);
		expect(summary.skipped.privateKeysStripped).toBe(1);

		const summaryJson = JSON.stringify(summary);
		for (const canary of [
			canarySecretKey,
			bcryptHash,
			argon2Hash,
			privateJwk.d ?? ''
		]) {
			if (canary !== '') expect(summaryJson).not.toContain(canary);
		}

		const bundle = JSON.parse(
			await fs.readFile(summary.bundlePath, 'utf8')
		) as MigrationBundle;
		expect(bundle.capabilities.passwordHashes.status).toBe('partial');
		expect(bundle.capabilities.clientSecrets.status).toBe('unavailable');
		expect(bundle.capabilities.resources.status).toBe('unavailable');
		expect(bundle.capabilities.users.status).toBe('partial');
		expect(bundle.groupMemberships).toEqual([
			{ groupKey: 'product', userIds: ['user_1'] }
		]);

		const users = (await fs.readFile(summary.usersPath, 'utf8'))
			.trim()
			.split('\n')
			.map((line) => JSON.parse(line) as MigrationUserRecord);
		const alice = users.find((u) => u.id === 'user_1');
		const bob = users.find((u) => u.id === 'user_2');
		const carol = users.find((u) => u.id === 'user_3');
		expect(alice?.email).toBe('alice@example.test');
		expect(alice?.verified).toBe(true);
		expect(alice?.userName).toBe('alicelee');
		expect(alice?.claims?.picture).toBe(
			'https://cdn.example.test/alice-clerk.png'
		);
		expect(alice?.federated).toEqual([{ providerId: 'google', sub: 'g-456' }]);
		expect(bob?.verified).toBe(false);
		expect(bob?.active).toBe(false);
		expect(carol?.active).toBe(false);
		expect(carol?.passwordHash).toBeUndefined();
		expect(
			(await verifyPassword(plainPw, alice?.passwordHash ?? '')).valid
		).toBe(true);
		expect((await verifyPassword(plainPw, bob?.passwordHash ?? '')).valid).toBe(
			true
		);

		const target = await getBucketStore().create({
			name: 'Clerk Imported',
			slug: 'clerk-imported',
			ownerGroupId: 'grp-clerk'
		});
		const { plan } = await planMigration({
			packageDir: outDir,
			targetBucketId: target._id
		});
		expect(plan.canApply).toBe(true);

		const apply = await applyMigration({
			packageDir: outDir,
			targetBucketId: target._id,
			confirmPlanHash: plan.planHash,
			jobId: 'job-clerk-e2e',
			checkpointStore: new MemoryCheckpointStore(),
			rotatedSecretsPath: path.join(tempRoot, 'clerk-rotated-secrets.json')
		});
		expect(apply.status).toBe('completed');
		expect(apply.rotatedSecretsCount).toBe(1);
		expect(
			(await getUserStore(target._id).findByEmail('alice@example.test'))?.email
		).toBe('alice@example.test');

		const blockerIds = plan.steps
			.filter((s) => s.phase === 'before_cutover' && s.severity === 'blocking')
			.map((s) => s.id);
		const verify = await verifyMigration({
			packageDir: outDir,
			targetBucketId: target._id,
			planHash: plan.planHash,
			acknowledgedSteps: blockerIds
		});
		expect(verify.verdict).toBe('GO');
	});

	it('marks passwordHashes unavailable when Clerk omits password_digest', async () => {
		const fetchImpl = fetchAnswering(async (input) => {
			const url = new URL(
				typeof input === 'string'
					? input
					: input instanceof URL
						? input.href
						: input.url
			);
			if (url.pathname === '/.well-known/jwks.json') {
				return new Response(JSON.stringify({ keys: [] }), { status: 200 });
			}
			return new Response(JSON.stringify({ data: [] }), { status: 200 });
		});
		const outDir = path.join(tempRoot, 'clerk-no-pw');
		const summary = await extractClerkInstance({
			sourceIssuer: 'https://nopw.clerk.accounts.dev',
			secretKey: 'sk_nopw',
			outputDir: outDir,
			http: { fetchImpl, retryBaseDelayMs: 0 }
		});
		const bundle = JSON.parse(
			await fs.readFile(summary.bundlePath, 'utf8')
		) as MigrationBundle;
		expect(bundle.capabilities.passwordHashes.status).toBe('unavailable');
	});

	it('exits with code 2 when CLERK_SECRET_KEY is missing from environment', async () => {
		const env = { ...process.env };
		delete env.CLERK_SECRET_KEY;
		const proc = Bun.spawn(
			[
				'bun',
				'scripts/migration/extract_clerk.ts',
				'--source-issuer',
				'https://missing.clerk.accounts.dev',
				'--out',
				path.join(tempRoot, 'cli-out')
			],
			{ env, stdout: 'pipe', stderr: 'pipe' }
		);
		const [exitCode, stderr] = await Promise.all([
			proc.exited,
			new Response(proc.stderr).text()
		]);
		expect(exitCode).toBe(2);
		expect(stderr).toContain('CLERK_SECRET_KEY');
	});
});
