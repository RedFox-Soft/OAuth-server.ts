import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import * as jose from 'jose';

import bootstrap from '../test_helper.js';
import { getBucketStore, getUserStore } from 'lib/adapters/index.js';
import { verifyPassword } from 'lib/helpers/password.ts';
import { applyMigration } from 'lib/migration/apply.ts';
import { MemoryCheckpointStore } from 'lib/migration/checkpoint.ts';
import { extractKeycloakRealm } from 'lib/migration/extractors/keycloak.ts';
import { planMigration } from 'lib/migration/plan.ts';
import type {
	MigrationBundle,
	MigrationUserRecord
} from 'lib/migration/types.ts';
import { verifyMigration } from 'lib/migration/verify.ts';

function kcPbkdf2(
	plain: string,
	algorithm: 'pbkdf2-sha256' | 'pbkdf2-sha512',
	iterations = 20_000
): Record<string, unknown> {
	const digest = algorithm === 'pbkdf2-sha256' ? 'sha256' : 'sha512';
	const salt = crypto.randomBytes(16);
	const key = crypto.pbkdf2Sync(plain, salt, iterations, 32, digest);
	return {
		type: 'password',
		secretData: JSON.stringify({
			value: key.toString('base64'),
			salt: salt.toString('base64')
		}),
		credentialData: JSON.stringify({
			algorithm,
			hashIterations: iterations
		})
	};
}

/**
 * @proves The Keycloak realm extractor handles single-file and split-directory exports, detects
 * partial UI exports with masked secrets, skips built-in system/SAML/bearerOnly clients and SAML
 * providers, filters wildcard redirect URIs, strips every private signing key member, normalizes
 * Argon2/PBKDF2/bcrypt password hashes and standard TOTP seeds, leaks zero secrets in summaries, and
 * feeds directly into Spec 149 plan -> apply -> verify to achieve GO.
 */
describe('Keycloak realm extractor', () => {
	let tempRoot: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'keycloak' });
		tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'foxauth-mig-kc-'));
	});

	afterAll(async () => {
		await fs.rm(tempRoot, { recursive: true, force: true });
	});

	it('extracts a full single-file realm export, strips private keys, verifies passwords, and reaches GO', async () => {
		const inputFile = path.join(tempRoot, 'full-realm.json');
		const jwksFile = path.join(tempRoot, 'kc-jwks.json');
		const pkgDir = path.join(tempRoot, 'kc-full-pkg');
		const pair = await jose.generateKeyPair('ES256', { extractable: true });
		const privateJwk = {
			...(await jose.exportJWK(pair.privateKey)),
			kid: 'kc-signing-1',
			alg: 'ES256'
		};
		await fs.writeFile(
			jwksFile,
			JSON.stringify({ keys: [privateJwk] }),
			'utf8'
		);

		const canaryClientSecret = 'KC_CANARY_CLIENT_SECRET_0123456789';
		const canaryProviderSecret = 'KC_CANARY_PROVIDER_SECRET_0123456789';
		const canaryTotp = 'JBSWY3DPEHPK3PXP';
		const plainPw = 'KeycloakPass!234';
		const bcryptHash = await Bun.password.hash(plainPw, {
			algorithm: 'bcrypt',
			cost: 10
		});
		const argon2Hash = await Bun.password.hash(plainPw, {
			algorithm: 'argon2id'
		});

		const realm = {
			realm: 'acme',
			clients: [
				{ clientId: 'account', protocol: 'openid-connect' },
				{ clientId: 'admin-cli', protocol: 'openid-connect' },
				{ clientId: 'saml-app', protocol: 'saml' },
				{
					clientId: 'api-only',
					protocol: 'openid-connect',
					bearerOnly: true
				},
				{
					clientId: 'web-portal',
					name: 'Web Portal',
					protocol: 'openid-connect',
					publicClient: false,
					secret: canaryClientSecret,
					standardFlowEnabled: true,
					redirectUris: [
						'https://portal.example.com/callback',
						'https://portal.example.com/*',
						'/relative'
					],
					webOrigins: ['https://portal.example.com', '+']
				}
			],
			identityProviders: [
				{
					alias: 'corp-saml',
					providerId: 'saml',
					enabled: true,
					config: {}
				},
				{
					alias: 'google',
					displayName: 'Google Workspace',
					providerId: 'oidc',
					enabled: true,
					trustEmail: true,
					config: {
						issuer: 'https://accounts.google.com',
						clientId: 'kc-google-cid',
						clientSecret: canaryProviderSecret,
						defaultScope: 'openid email profile'
					}
				}
			],
			groups: [
				{
					id: 'g-eng',
					name: 'Engineering',
					path: '/Engineering',
					subGroups: [
						{ id: 'g-sec', name: 'Security', path: '/Engineering/Security' }
					]
				}
			],
			users: [
				{
					id: 'kc-u1',
					username: 'alice',
					email: 'alice@example.com',
					emailVerified: true,
					enabled: true,
					firstName: 'Alice',
					lastName: 'Smith',
					groups: ['/Engineering', '/Engineering/Security'],
					federatedIdentities: [{ identityProvider: 'google', userId: 'g-1' }],
					credentials: [
						kcPbkdf2(plainPw, 'pbkdf2-sha256'),
						{
							type: 'otp',
							secretData: JSON.stringify({ value: canaryTotp }),
							credentialData: JSON.stringify({
								subType: 'totp',
								algorithm: 'HmacSHA1',
								digits: 6,
								period: 30
							})
						}
					]
				},
				{
					id: 'kc-u2',
					email: 'bob@example.com',
					emailVerified: true,
					enabled: true,
					credentials: [
						kcPbkdf2(plainPw, 'pbkdf2-sha512'),
						{
							type: 'otp',
							secretData: JSON.stringify({ value: canaryTotp }),
							credentialData: JSON.stringify({
								subType: 'totp',
								algorithm: 'HmacSHA256',
								digits: 8,
								period: 60
							})
						}
					]
				},
				{
					id: 'kc-u3',
					email: 'carol@example.com',
					credentials: [
						{
							type: 'password',
							secretData: JSON.stringify({ value: bcryptHash }),
							credentialData: JSON.stringify({ algorithm: 'bcrypt' })
						}
					]
				},
				{
					id: 'kc-u4',
					email: 'dave@example.com',
					credentials: [
						{
							type: 'password',
							secretData: JSON.stringify({ value: argon2Hash }),
							credentialData: JSON.stringify({ algorithm: 'argon2' })
						}
					]
				}
			]
		};
		await fs.writeFile(inputFile, JSON.stringify(realm), 'utf8');

		const summary = await extractKeycloakRealm({
			inputPath: inputFile,
			outputDir: pkgDir,
			sourceIssuer: 'https://sso.example.com/realms/acme',
			jwksPath: jwksFile
		});

		expect(summary.exportMode).toBe('full');
		expect(summary.userCount).toBe(4);
		expect(summary.skipped.systemClients).toBe(2);
		expect(summary.skipped.samlClients).toBe(1);
		expect(summary.skipped.bearerOnlyClients).toBe(1);
		expect(summary.skipped.wildcardRedirectUris).toBe(2);
		expect(summary.skipped.samlProviders).toBe(1);
		expect(summary.skipped.nonStandardOtp).toBe(1);
		expect(summary.skipped.privateKeysStripped).toBe(1);

		const summaryText = JSON.stringify(summary);
		expect(summaryText).not.toContain(canaryClientSecret);
		expect(summaryText).not.toContain(canaryProviderSecret);
		expect(summaryText).not.toContain(canaryTotp);
		expect(summaryText).not.toContain(privateJwk.d);

		const rawBundle = await fs.readFile(summary.bundlePath, 'utf8');
		expect(rawBundle).not.toContain(`"d"`);
		const bundle = JSON.parse(rawBundle) as MigrationBundle;
		expect(bundle.verificationKeys.length).toBe(1);
		expect(bundle.clients.map((c) => c.clientId)).toEqual(['web-portal']);
		expect(bundle.clients[0].redirectUris).toEqual([
			'https://portal.example.com/callback'
		]);

		const userLines = (await fs.readFile(summary.usersPath, 'utf8'))
			.trim()
			.split('\n')
			.map((l) => JSON.parse(l) as MigrationUserRecord);
		for (const u of userLines) {
			const checked = await verifyPassword(plainPw, u.passwordHash ?? '');
			expect(checked.valid).toBe(true);
		}
		expect(userLines[0].totp?.secret).toBe(canaryTotp);
		expect(userLines[1].totp).toBeUndefined();

		const target = await getBucketStore().create({
			name: 'KC Target',
			slug: `kc-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-kc'
		});
		const { plan } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: target._id
		});
		expect(plan.canApply).toBe(true);

		const applied = await applyMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			confirmPlanHash: plan.planHash,
			jobId: 'job-kc-e2e',
			checkpointStore: new MemoryCheckpointStore()
		});
		expect(applied.status).toBe('completed');
		expect((await getUserStore(target._id).tally()).total).toBe(4);

		const verified = await verifyMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			planHash: plan.planHash,
			acknowledgedSteps: ['new-issuer-api-dual-trust']
		});
		expect(verified.verdict).toBe('GO');
	});

	it('loads split-directory *-users-*.json files in order and detects partial UI exports with masked secrets', async () => {
		const splitDir = path.join(tempRoot, 'kc-split');
		const splitPkg = path.join(tempRoot, 'kc-split-pkg');
		await fs.mkdir(splitDir, { recursive: true });
		await fs.writeFile(
			path.join(splitDir, 'acme-realm.json'),
			JSON.stringify({ realm: 'acme', clients: [], groups: [] }),
			'utf8'
		);
		await fs.writeFile(
			path.join(splitDir, 'acme-users-0.json'),
			JSON.stringify({
				users: [{ id: 's-0', email: 's0@example.com' }]
			}),
			'utf8'
		);
		await fs.writeFile(
			path.join(splitDir, 'acme-users-1.json'),
			JSON.stringify({
				users: [{ id: 's-1', email: 's1@example.com' }]
			}),
			'utf8'
		);

		const splitSummary = await extractKeycloakRealm({
			inputPath: splitDir,
			outputDir: splitPkg,
			sourceIssuer: 'https://sso.example.com/realms/acme'
		});
		expect(splitSummary.exportMode).toBe('full');
		expect(splitSummary.userCount).toBe(2);

		// Partial UI export with masked secret and zero users.
		const partialFile = path.join(tempRoot, 'partial-realm.json');
		const partialPkg = path.join(tempRoot, 'kc-partial-pkg');
		await fs.writeFile(
			partialFile,
			JSON.stringify({
				realm: 'acme',
				clients: [
					{
						clientId: 'masked-kc-app',
						secret: '********',
						publicClient: false,
						redirectUris: ['https://app.example.com/cb']
					}
				]
			}),
			'utf8'
		);
		const partialSummary = await extractKeycloakRealm({
			inputPath: partialFile,
			outputDir: partialPkg,
			sourceIssuer: 'https://sso.example.com/realms/acme'
		});
		expect(partialSummary.exportMode).toBe('partial');
		expect(partialSummary.userCount).toBe(0);

		const target = await getBucketStore().create({
			name: 'KC Partial Target',
			slug: `kcp-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-kc'
		});
		const { plan } = await planMigration({
			packageDir: partialPkg,
			targetBucketId: target._id
		});
		expect(
			plan.steps.some((s) => s.id === 'rotate-client-secret:masked-kc-app')
		).toBe(true);
	});

	it('extracts signing keys carrying x5c/x5t/x5t#S256 metadata and skips use=enc keys cleanly', async () => {
		const { publicKey } = await jose.generateKeyPair('RS256', {
			modulusLength: 2048,
			extractable: true
		});
		const pubJwk = await jose.exportJWK(publicKey);
		const jwksPath = path.join(tempRoot, 'kc-realworld-jwks.json');
		const realmPath = path.join(tempRoot, 'kc-realworld-realm.json');
		const pkgDir = path.join(tempRoot, 'kc-realworld-pkg');

		await fs.writeFile(
			jwksPath,
			JSON.stringify({
				keys: [
					{
						...pubJwk,
						kid: 'enc-key-1',
						alg: 'RSA-OAEP',
						use: 'enc',
						x5c: ['AAAA'],
						x5t: 'enc-thumb',
						'x5t#S256': 'enc-thumb-256'
					},
					{
						...pubJwk,
						kid: 'sig-key-1',
						alg: 'RS256',
						use: 'sig',
						x5c: ['BBBB'],
						x5t: 'sig-thumb',
						'x5t#S256': 'sig-thumb-256'
					}
				]
			}),
			'utf8'
		);
		await fs.writeFile(
			realmPath,
			JSON.stringify({ realm: 'realworld', clients: [], groups: [] }),
			'utf8'
		);

		const summary = await extractKeycloakRealm({
			inputPath: realmPath,
			jwksPath,
			outputDir: pkgDir,
			sourceIssuer: 'https://sso.example.com/realms/realworld'
		});
		const bundle = JSON.parse(
			await fs.readFile(summary.bundlePath, 'utf8')
		) as MigrationBundle;
		expect(bundle.capabilities.verificationKeys.status).toBe('complete');
		expect(bundle.verificationKeys).toHaveLength(1);
		const extracted = bundle.verificationKeys[0].jwk as Record<string, unknown>;
		expect(extracted.kid).toBe('sig-key-1');
		expect(extracted.alg).toBe('RS256');
		expect(extracted.use).toBe('sig');
		expect(extracted.x5c).toBeUndefined();
		expect(extracted.x5t).toBeUndefined();
		expect(extracted['x5t#S256']).toBeUndefined();
	});

	it('does not treat public PKCE clients as needing a rotated secret in plan or apply', async () => {
		const realmPath = path.join(tempRoot, 'kc-public-spa.json');
		const pkgDir = path.join(tempRoot, 'kc-public-spa-pkg');
		await fs.writeFile(
			realmPath,
			JSON.stringify({
				realm: 'spa-realm',
				clients: [
					{
						clientId: 'public-spa-app',
						publicClient: true,
						standardFlowEnabled: true,
						redirectUris: ['https://spa.example.com/cb']
					}
				],
				groups: []
			}),
			'utf8'
		);
		await extractKeycloakRealm({
			inputPath: realmPath,
			outputDir: pkgDir,
			sourceIssuer: 'https://sso.example.com/realms/spa-realm'
		});
		const target = await getBucketStore().create({
			name: 'KC Public SPA Target',
			slug: `kcspa-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-kc'
		});
		const { plan } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			decisions: { missingClientSecretPolicy: 'skip' }
		});
		expect(plan.summary.clients.secretsUnavailable).toBe(0);
		expect(plan.summary.clients.toImport).toBe(1);
		expect(plan.summary.clients.toSkip).toBe(0);
		expect(
			plan.steps.some((s) => s.id === 'rotate-client-secret:public-spa-app')
		).toBe(false);

		const applied = await applyMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			confirmPlanHash: plan.planHash,
			jobId: 'job-kc-spa',
			decisions: { missingClientSecretPolicy: 'skip' },
			checkpointStore: new MemoryCheckpointStore()
		});
		expect(applied.counters.clients.created).toBe(1);
		expect(applied.counters.clients.skipped).toBe(0);
	});
});
