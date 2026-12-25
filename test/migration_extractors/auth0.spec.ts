import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import * as jose from 'jose';

import bootstrap from '../test_helper.js';
import { fetchAnswering } from '../fetch_mock.js';
import { getBucketStore, getUserStore } from 'lib/adapters/index.js';
import { verifyPassword } from 'lib/helpers/password.ts';
import { ensureBucketKey } from 'lib/keys/issuer_keys.js';
import { applyMigration } from 'lib/migration/apply.ts';
import { MemoryCheckpointStore } from 'lib/migration/checkpoint.ts';
import { extractAuth0Tenant } from 'lib/migration/extractors/auth0.ts';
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
 * @proves The read-only Auth0 tenant extractor skips global/system clients and the Management API,
 * flags masked secrets so planning emits blocking pre-cutover steps, skips SAML connections
 * honestly, preserves sole social identities, strips private signing key members, recovers from
 * 429 Retry-After pagination throttling, merges optional supported password-hash exports while
 * omitting weak hashes, leaks zero canary secrets, refuses missing CLI credentials with exit code 2,
 * and completes Spec 149 plan -> apply -> verify with verdict GO.
 */
describe('Auth0 SaaS extractor', () => {
	let tempRoot: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'auth0' });
		tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'foxauth-mig-auth0-'));
	});

	afterAll(async () => {
		await fs.rm(tempRoot, { recursive: true, force: true });
	});

	it('extracts a tenant with masked secrets, 429 retry, optional hash merge, and reaches GO', async () => {
		const pair = await jose.generateKeyPair('ES256', { extractable: true });
		const privateJwk = {
			...(await jose.exportJWK(pair.privateKey)),
			kid: 'auth0-key-1',
			alg: 'ES256'
		};

		const canaryMgmtToken = 'AUTH0_CANARY_MGMT_TOKEN_9999';
		const canaryClientSecret = 'AUTH0_CANARY_CLIENT_SECRET_8888';
		const canaryConnSecret = 'AUTH0_CANARY_CONN_SECRET_7777';
		const plainPw = 'Auth0Pass!234';
		const bcryptHash = await Bun.password.hash(plainPw, {
			algorithm: 'bcrypt',
			cost: 10
		});
		const argon2Hash = await Bun.password.hash(plainPw, {
			algorithm: 'argon2id'
		});
		const pwFile = path.join(tempRoot, 'auth0-passwords.json');
		await fs.writeFile(
			pwFile,
			JSON.stringify([
				{ user_id: 'auth0|u1', passwordHash: bcryptHash },
				{ email: 'bob@example.test', password_hash: argon2Hash },
				{ user_id: 'auth0|u3', passwordHash: 'md5$weak$hash' }
			]),
			'utf8'
		);

		let jwksSawAuth = false;
		let userPage0Attempts = 0;
		const seenMethods: string[] = [];
		const domain = 'acme.us.auth0.com';

		const fetchImpl = fetchAnswering(async (input, init) => {
			seenMethods.push((init?.method ?? 'GET').toUpperCase());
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
			if (url.pathname === '/api/v2/clients') {
				if (url.searchParams.get('page') !== '0') {
					return new Response(JSON.stringify([]), { status: 200 });
				}
				return new Response(
					JSON.stringify([
						{
							client_id: 'global-all',
							name: 'All Applications',
							global: true
						},
						{
							client_id: 'web-live',
							name: 'Web App',
							app_type: 'regular_web',
							callbacks: [
								'https://app.example.test/cb',
								'https://*.bad.test/cb'
							],
							allowed_logout_urls: ['https://app.example.test/logout'],
							web_origins: ['https://app.example.test'],
							grant_types: ['authorization_code', 'refresh_token'],
							token_endpoint_auth_method: 'client_secret_basic',
							client_secret: canaryClientSecret
						},
						{
							client_id: 'web-masked',
							name: 'Masked App',
							app_type: 'regular_web',
							callbacks: ['https://masked.example.test/cb'],
							grant_types: ['authorization_code'],
							client_secret: '****'
						}
					]),
					{ status: 200 }
				);
			}
			if (url.pathname === '/api/v2/resource-servers') {
				if (url.searchParams.get('page') !== '0') {
					return new Response(JSON.stringify([]), { status: 200 });
				}
				return new Response(
					JSON.stringify([
						{
							identifier: `https://${domain}/api/v2/`,
							name: 'Auth0 Management API',
							is_system: true
						},
						{
							identifier: 'https://api.example.test',
							name: 'Orders API',
							scopes: [{ value: 'orders:read', description: 'Read orders' }],
							token_lifetime: 3600
						}
					]),
					{ status: 200 }
				);
			}
			if (url.pathname === '/api/v2/connections') {
				if (url.searchParams.get('page') !== '0') {
					return new Response(JSON.stringify([]), { status: 200 });
				}
				return new Response(
					JSON.stringify([
						{ name: 'Username-Password-Authentication', strategy: 'auth0' },
						{
							name: 'enterprise-saml',
							strategy: 'samlp',
							options: { signInEndpoint: 'https://idp.example.test/sso' }
						},
						{
							name: 'google-oauth2',
							strategy: 'google-oauth2',
							options: {
								client_id: 'google-client-1',
								client_secret: canaryConnSecret,
								scope: 'openid email profile'
							}
						},
						{
							name: 'corp-oidc',
							strategy: 'oidc',
							options: {
								issuer: 'https://corp.example.test',
								client_id: 'corp-client-1',
								client_secret: 'REDACTED'
							}
						}
					]),
					{ status: 200 }
				);
			}
			if (url.pathname === '/api/v2/roles') {
				return new Response(
					JSON.stringify([{ id: 'rol_1', name: 'Engineering' }]),
					{ status: 200 }
				);
			}
			if (url.pathname === '/api/v2/roles/rol_1/users') {
				if (url.searchParams.get('page') !== '0') {
					return new Response(JSON.stringify([]), { status: 200 });
				}
				return new Response(
					JSON.stringify([
						{ user_id: 'auth0|u1' },
						{ user_id: 'auth0|no-email' }
					]),
					{ status: 200 }
				);
			}
			if (url.pathname === '/api/v2/users') {
				const page = url.searchParams.get('page');
				if (page === '0') {
					userPage0Attempts += 1;
					if (userPage0Attempts === 1) {
						return new Response('rate limit', {
							status: 429,
							headers: { 'retry-after': '0' }
						});
					}
					return new Response(
						JSON.stringify([
							{
								user_id: 'auth0|u1',
								email: 'alice@example.test',
								email_verified: true,
								blocked: false,
								given_name: 'Alice',
								family_name: 'Smith',
								picture: 'https://cdn.example.test/alice.png'
							},
							{
								user_id: 'google-oauth2|soc1',
								email: 'bob@example.test',
								email_verified: false,
								blocked: false,
								identities: [
									{
										provider: 'google-oauth2',
										connection: 'google-oauth2',
										user_id: 'soc1'
									}
								]
							}
						]),
						{ status: 200 }
					);
				}
				if (page === '1') {
					return new Response(
						JSON.stringify([
							{
								user_id: 'auth0|u3',
								email: 'carol@example.test',
								email_verified: true,
								blocked: true
							},
							{ user_id: 'auth0|no-email', email_verified: false }
						]),
						{ status: 200 }
					);
				}
				return new Response(JSON.stringify([]), { status: 200 });
			}
			return new Response('not found', { status: 404 });
		});

		const outDir = path.join(tempRoot, 'auth0-pkg');
		const summary = await extractAuth0Tenant({
			domain,
			managementToken: canaryMgmtToken,
			outputDir: outDir,
			passwordExportPath: pwFile,
			pageSize: 2,
			http: { fetchImpl, retryBaseDelayMs: 0 }
		});

		expect(jwksSawAuth).toBe(false);
		expect(userPage0Attempts).toBe(2);
		expect(seenMethods.every((m) => m === 'GET')).toBe(true);
		expect(summary.source).toBe('auth0');
		expect(summary.userCount).toBe(3);
		expect(summary.skipped.systemClients).toBe(1);
		expect(summary.skipped.systemApis).toBe(1);
		expect(summary.skipped.samlConnections).toBe(1);
		expect(summary.skipped.missingEmail).toBe(1);
		expect(summary.skipped.unsupportedPasswordHashes).toBe(1);
		expect(summary.skipped.privateKeysStripped).toBe(1);

		const summaryJson = JSON.stringify(summary);
		for (const canary of [
			canaryMgmtToken,
			canaryClientSecret,
			canaryConnSecret,
			bcryptHash,
			argon2Hash,
			privateJwk.d ?? ''
		]) {
			if (canary !== '') expect(summaryJson).not.toContain(canary);
		}

		const bundle = JSON.parse(
			await fs.readFile(summary.bundlePath, 'utf8')
		) as MigrationBundle;
		expect(JSON.stringify(bundle.verificationKeys)).not.toContain('"d":');
		expect(bundle.clients.map((c) => c.clientId)).toEqual([
			'web-live',
			'web-masked'
		]);
		expect(
			bundle.clients.find((c) => c.clientId === 'web-masked')?.secretUnavailable
		).toBe(true);
		expect(bundle.resources.map((r) => r.identifier)).toEqual([
			'https://api.example.test'
		]);
		expect(bundle.federationProviders.map((p) => p.id)).toEqual([
			'google-oauth2',
			'corp-oidc'
		]);
		expect(
			bundle.federationProviders.find((p) => p.id === 'corp-oidc')
				?.secretUnavailable
		).toBe(true);
		expect(bundle.groupMemberships).toEqual([
			{ groupKey: 'engineering', userIds: ['auth0|u1'] }
		]);
		expect(bundle.capabilities.passwordHashes.status).toBe('partial');
		expect(bundle.capabilities.clientSecrets.status).toBe('partial');
		expect(bundle.capabilities.federationProviders.status).toBe('partial');
		expect(bundle.capabilities.users.status).toBe('partial');

		const users = (await fs.readFile(summary.usersPath, 'utf8'))
			.trim()
			.split('\n')
			.map((line) => JSON.parse(line) as MigrationUserRecord);
		const alice = users.find((u) => u.id === 'auth0|u1');
		const bob = users.find((u) => u.id === 'google-oauth2|soc1');
		const carol = users.find((u) => u.id === 'auth0|u3');
		expect(alice?.claims?.picture).toBe('https://cdn.example.test/alice.png');
		expect(alice?.profile?.name?.givenName).toBe('Alice');
		expect(bob?.federated).toEqual([
			{ providerId: 'google-oauth2', sub: 'soc1' }
		]);
		expect(carol?.active).toBe(false);
		expect(carol?.passwordHash).toBeUndefined();

		expect(
			(await verifyPassword(plainPw, alice?.passwordHash ?? '')).valid
		).toBe(true);
		expect((await verifyPassword(plainPw, bob?.passwordHash ?? '')).valid).toBe(
			true
		);

		const target = await getBucketStore().create({
			name: 'Auth0 Imported',
			slug: 'auth0-imported',
			ownerGroupId: 'grp-auth0'
		});
		const { plan } = await planMigration({
			packageDir: outDir,
			targetBucketId: target._id
		});
		expect(plan.canApply).toBe(true);
		const blockerIds = plan.steps
			.filter((s) => s.phase === 'before_cutover' && s.severity === 'blocking')
			.map((s) => s.id);
		expect(blockerIds.length).toBeGreaterThan(0);

		const apply = await applyMigration({
			packageDir: outDir,
			targetBucketId: target._id,
			confirmPlanHash: plan.planHash,
			jobId: 'job-auth0-e2e',
			checkpointStore: new MemoryCheckpointStore(),
			rotatedSecretsPath: path.join(tempRoot, 'auth0-rotated-secrets.json')
		});
		expect(apply.status).toBe('completed');
		expect(apply.rotatedSecretsCount).toBe(1);

		const importedAlice = await getUserStore(target._id).findByEmail(
			'alice@example.test'
		);
		expect(importedAlice?.verified).toBe(true);

		const verify = await verifyMigration({
			packageDir: outDir,
			targetBucketId: target._id,
			planHash: plan.planHash,
			acknowledgedSteps: blockerIds
		});
		expect(verify.verdict).toBe('GO');
	});

	it('marks passwordHashes unavailable when no password export file is supplied', async () => {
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
			return new Response(JSON.stringify([]), { status: 200 });
		});
		const outDir = path.join(tempRoot, 'auth0-no-pw');
		const summary = await extractAuth0Tenant({
			domain: 'nopw.auth0.com',
			managementToken: 'tok-nopw',
			outputDir: outDir,
			http: { fetchImpl, retryBaseDelayMs: 0 }
		});
		const bundle = JSON.parse(
			await fs.readFile(summary.bundlePath, 'utf8')
		) as MigrationBundle;
		expect(bundle.capabilities.passwordHashes.status).toBe('unavailable');
	});

	it('exits with code 2 when AUTH0_MGMT_TOKEN is missing from environment', async () => {
		const env = { ...process.env };
		delete env.AUTH0_MGMT_TOKEN;
		const proc = Bun.spawn(
			[
				'bun',
				'scripts/migration/extract_auth0.ts',
				'--domain',
				'missing.auth0.com',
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
		expect(stderr).toContain('AUTH0_MGMT_TOKEN');
	});

	it('strips authorization_code from callback-less clients with client_credentials and skips pure callback-less clients', async () => {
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
			if (url.pathname === '/api/v2/clients') {
				if (url.searchParams.get('page') !== '0') {
					return new Response(JSON.stringify([]), { status: 200 });
				}
				return new Response(
					JSON.stringify([
						{
							client_id: 'default-app-id',
							name: 'Default App',
							app_type: 'regular_web',
							grant_types: [
								'authorization_code',
								'refresh_token',
								'client_credentials'
							],
							token_endpoint_auth_method: 'client_secret_basic',
							client_secret: 'AUTH0_DEFAULT_APP_SECRET_0123456789'
						},
						{
							client_id: 'spa-no-callbacks',
							name: 'SPA Wildcard Only',
							app_type: 'spa',
							callbacks: ['https://*.example.test/cb'],
							grant_types: ['authorization_code'],
							token_endpoint_auth_method: 'none'
						}
					]),
					{ status: 200 }
				);
			}
			return new Response(JSON.stringify([]), { status: 200 });
		});

		const outDir = path.join(tempRoot, 'auth0-no-redirects');
		const summary = await extractAuth0Tenant({
			domain: 'callbacks.us.auth0.com',
			managementToken: 'tok-callbacks',
			outputDir: outDir,
			http: { fetchImpl, retryBaseDelayMs: 0 }
		});
		expect(summary.skipped.clientsWithoutRedirectUris).toBe(1);
		expect(
			summary.warnings.some((w) =>
				w.includes(
					'stripped authorization_code from Auth0 client default-app-id'
				)
			)
		).toBe(true);
		expect(
			summary.warnings.some((w) =>
				w.includes('skipped Auth0 client spa-no-callbacks')
			)
		).toBe(true);

		const bundle = JSON.parse(
			await fs.readFile(summary.bundlePath, 'utf8')
		) as MigrationBundle;
		expect(bundle.clients.map((c) => c.clientId)).toEqual(['default-app-id']);
		expect(bundle.clients[0]?.grantTypes).toEqual(['client_credentials']);

		const target = await getBucketStore().create({
			name: 'Auth0 Callbackless Target',
			slug: `auth0-cb-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-auth0'
		});
		await ensureBucketKey(target._id);
		const { plan } = await planMigration({
			packageDir: outDir,
			targetBucketId: target._id
		});
		expect(plan.canApply).toBe(true);
		const planFile = path.join(outDir, 'plan.json');
		await fs.writeFile(planFile, JSON.stringify(plan, null, 2), 'utf8');
		const applied = await applyMigration({
			packageDir: outDir,
			targetBucketId: target._id,
			confirmPlanHash: plan.planHash,
			jobId: 'job-auth0-cb',
			checkpointStore: new MemoryCheckpointStore()
		});
		expect(applied.status).toBe('completed');
		expect(applied.counters.clients.created).toBe(1);

		const verified = await verifyMigration({
			packageDir: outDir,
			targetBucketId: target._id,
			planHash: plan.planHash,
			planFile,
			acknowledgedSteps: plan.steps
				.filter(
					(s) => s.phase === 'before_cutover' && s.severity === 'blocking'
				)
				.map((s) => s.id)
		});
		expect(verified.verdict).toBe('GO');
	});
});
