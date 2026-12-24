import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import * as jose from 'jose';

import bootstrap from '../test_helper.js';
import { fetchAnswering } from '../fetch_mock.js';
import { getBucketStore, getUserStore } from 'lib/adapters/index.js';
import { applyMigration } from 'lib/migration/apply.ts';
import { MemoryCheckpointStore } from 'lib/migration/checkpoint.ts';
import { COGNITO_READ_ONLY_ACTIONS } from 'lib/migration/extractors/aws_sigv4.ts';
import { extractCognitoUserPool } from 'lib/migration/extractors/cognito.ts';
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
 * @proves The read-only AWS Cognito user pool extractor signs only allowlisted read-only actions
 * with SigV4, skips email-less/phone-only accounts honestly without fabricating emails, always marks
 * passwordHashes unavailable, preserves disabled/unverified/federated fidelity, recovers from
 * TooManyRequestsException throttling, strips private JWK members, leaks zero AWS credentials,
 * refuses missing CLI env credentials with exit code 2, and achieves Spec 149 GO.
 */
describe('AWS Cognito SaaS extractor', () => {
	let tempRoot: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'cognito' });
		tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'foxauth-mig-cognito-'));
	});

	afterAll(async () => {
		await fs.rm(tempRoot, { recursive: true, force: true });
	});

	it('extracts a user pool with SigV4 read-only calls, throttling retry, email-less skip, and reaches GO', async () => {
		const pair = await jose.generateKeyPair('ES256', { extractable: true });
		const privateJwk = {
			...(await jose.exportJWK(pair.privateKey)),
			kid: 'cognito-key-1',
			alg: 'ES256'
		};

		const canaryAccessKey = 'AKIA_CANARY_COGNITO_1234';
		const canarySecretKey = 'COGNITO_CANARY_SECRET_5678';
		const canarySessionToken = 'COGNITO_CANARY_SESSION_9012';
		const canaryClientSecret = 'COGNITO_CANARY_CLIENT_SECRET_3456';
		const seenActions: string[] = [];
		let jwksSawAuth = false;
		let listUsersAttempts = 0;

		const fetchImpl = fetchAnswering(async (input, init) => {
			const url = new URL(
				typeof input === 'string'
					? input
					: input instanceof URL
						? input.href
						: input.url
			);
			if (url.pathname.endsWith('/.well-known/jwks.json')) {
				if (readHeader(init, 'authorization')) jwksSawAuth = true;
				return new Response(JSON.stringify({ keys: [privateJwk] }), {
					status: 200
				});
			}

			const auth = readHeader(init, 'authorization') ?? '';
			expect(auth).toStartWith('AWS4-HMAC-SHA256 ');
			expect(readHeader(init, 'x-amz-security-token')).toBe(canarySessionToken);

			const target = readHeader(init, 'x-amz-target') ?? '';
			const action = target.replace('AWSCognitoIdentityProviderService.', '');
			seenActions.push(action);
			const body = JSON.parse(
				typeof init?.body === 'string' ? init.body : '{}'
			) as Record<string, unknown>;

			if (action === 'ListUserPoolClients') {
				return new Response(
					JSON.stringify({
						UserPoolClients: [{ ClientId: 'cog-web' }, { ClientId: 'cog-spa' }]
					}),
					{ status: 200 }
				);
			}
			if (action === 'DescribeUserPoolClient') {
				if (body.ClientId === 'cog-web') {
					return new Response(
						JSON.stringify({
							UserPoolClient: {
								ClientId: 'cog-web',
								ClientName: 'Cognito Web',
								CallbackURLs: ['https://web.example.test/cb'],
								LogoutURLs: ['https://web.example.test/logout'],
								AllowedOAuthFlows: ['code'],
								ClientSecret: canaryClientSecret
							}
						}),
						{ status: 200 }
					);
				}
				return new Response(
					JSON.stringify({
						UserPoolClient: {
							ClientId: 'cog-spa',
							ClientName: 'Cognito SPA',
							CallbackURLs: ['https://spa.example.test/cb'],
							AllowedOAuthFlows: ['code']
						}
					}),
					{ status: 200 }
				);
			}
			if (action === 'ListResourceServers') {
				return new Response(
					JSON.stringify({
						ResourceServers: [
							{
								Identifier: 'https://orders.example.test',
								Name: 'Orders',
								Scopes: [{ ScopeName: 'read', ScopeDescription: 'Read orders' }]
							}
						]
					}),
					{ status: 200 }
				);
			}
			if (action === 'ListGroups') {
				return new Response(
					JSON.stringify({ Groups: [{ GroupName: 'admins' }] }),
					{ status: 200 }
				);
			}
			if (action === 'ListUsersInGroup') {
				return new Response(
					JSON.stringify({
						Users: [
							{
								Username: 'user-1',
								Attributes: [{ Name: 'sub', Value: 'sub-1' }]
							},
							{
								Username: 'phone-only',
								Attributes: [{ Name: 'sub', Value: 'sub-phone' }]
							}
						]
					}),
					{ status: 200 }
				);
			}
			if (action === 'ListUsers') {
				if (!body.PaginationToken) {
					listUsersAttempts += 1;
					if (listUsersAttempts === 1) {
						return new Response(
							JSON.stringify({ __type: 'TooManyRequestsException' }),
							{ status: 400 }
						);
					}
					return new Response(
						JSON.stringify({
							Users: [
								{
									Username: 'user-1',
									Enabled: true,
									Attributes: [
										{ Name: 'sub', Value: 'sub-1' },
										{ Name: 'email', Value: 'alice@example.test' },
										{ Name: 'email_verified', Value: 'true' },
										{ Name: 'given_name', Value: 'Alice' },
										{ Name: 'preferred_username', Value: 'alice' },
										{
											Name: 'picture',
											Value: 'https://cdn.example.test/a.png'
										},
										{ Name: 'phone_number', Value: '+15551234567' }
									]
								},
								{
									Username: 'fed-2',
									Enabled: false,
									Attributes: [
										{ Name: 'sub', Value: 'sub-2' },
										{ Name: 'email', Value: 'bob@example.test' },
										{ Name: 'email_verified', Value: 'false' },
										{
											Name: 'identities',
											Value: JSON.stringify([
												{ providerName: 'Google', userId: 'g-123' }
											])
										}
									]
								}
							],
							PaginationToken: 'page-2-token'
						}),
						{ status: 200 }
					);
				}
				return new Response(
					JSON.stringify({
						Users: [
							{
								Username: 'phone-only',
								Enabled: true,
								Attributes: [
									{ Name: 'sub', Value: 'sub-phone' },
									{ Name: 'phone_number', Value: '+15550000000' }
								]
							}
						]
					}),
					{ status: 200 }
				);
			}
			return new Response('unexpected action', { status: 400 });
		});

		const outDir = path.join(tempRoot, 'cognito-pkg');
		const summary = await extractCognitoUserPool({
			userPoolId: 'us-east-1_TestPool',
			region: 'us-east-1',
			accessKeyId: canaryAccessKey,
			secretAccessKey: canarySecretKey,
			sessionToken: canarySessionToken,
			outputDir: outDir,
			pageSize: 2,
			http: { fetchImpl, retryBaseDelayMs: 0 }
		});

		expect(jwksSawAuth).toBe(false);
		expect(listUsersAttempts).toBe(2);
		for (const action of seenActions) {
			expect(
				(COGNITO_READ_ONLY_ACTIONS as readonly string[]).includes(action)
			).toBe(true);
		}
		expect(summary.source).toBe('cognito');
		expect(summary.userCount).toBe(2);
		expect(summary.skipped.missingEmail).toBe(1);
		expect(summary.skipped.privateKeysStripped).toBe(1);

		const summaryJson = JSON.stringify(summary);
		for (const canary of [
			canaryAccessKey,
			canarySecretKey,
			canarySessionToken,
			canaryClientSecret,
			privateJwk.d ?? ''
		]) {
			if (canary !== '') expect(summaryJson).not.toContain(canary);
		}

		const bundle = JSON.parse(
			await fs.readFile(summary.bundlePath, 'utf8')
		) as MigrationBundle;
		expect(bundle.capabilities.passwordHashes.status).toBe('unavailable');
		expect(bundle.capabilities.users.status).toBe('partial');
		expect(bundle.groupMemberships).toEqual([
			{ groupKey: 'admins', userIds: ['sub-1'] }
		]);
		expect(bundle.resources[0]?.scopes).toEqual([
			'https://orders.example.test/read'
		]);

		const users = (await fs.readFile(summary.usersPath, 'utf8'))
			.trim()
			.split('\n')
			.map((line) => JSON.parse(line) as MigrationUserRecord);
		const alice = users.find((u) => u.id === 'sub-1');
		const bob = users.find((u) => u.id === 'sub-2');
		expect(alice?.verified).toBe(true);
		expect(alice?.userName).toBe('alice');
		expect(alice?.claims?.picture).toBe('https://cdn.example.test/a.png');
		expect(alice?.profile?.phoneNumbers?.[0]?.value).toBe('+15551234567');
		expect(bob?.verified).toBe(false);
		expect(bob?.active).toBe(false);
		expect(bob?.federated).toEqual([{ providerId: 'google', sub: 'g-123' }]);

		const target = await getBucketStore().create({
			name: 'Cognito Imported',
			slug: 'cognito-imported',
			ownerGroupId: 'grp-cognito'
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
			jobId: 'job-cognito-e2e',
			checkpointStore: new MemoryCheckpointStore()
		});
		expect(apply.status).toBe('completed');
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

	it('exits with code 2 when AWS credentials are missing from environment', async () => {
		const env = { ...process.env };
		delete env.AWS_ACCESS_KEY_ID;
		delete env.AWS_SECRET_ACCESS_KEY;
		const proc = Bun.spawn(
			[
				'bun',
				'scripts/migration/extract_cognito.ts',
				'--user-pool-id',
				'us-east-1_Pool',
				'--region',
				'us-east-1',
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
		expect(stderr).toContain('AWS_ACCESS_KEY_ID');
	});
});
