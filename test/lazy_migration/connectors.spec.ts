import crypto from 'node:crypto';
import {
	afterEach,
	beforeEach,
	describe,
	expect,
	it,
	spyOn,
	type Mock
} from 'bun:test';

import type { LazyPasswordMigrationProfile } from 'lib/adapters/types.js';
import {
	computeCognitoSecretHash,
	signWebhookPayload,
	verifyWithConnector
} from 'lib/migration/lazy/connectors.js';
import {
	presentLazyProfile,
	validateAndBuildProfile
} from 'lib/migration/lazy/validate.js';
import { resolver } from 'lib/shared/egress.js';

const USER = {
	_id: 'usr_lazy_1',
	email: 'alice@example.com',
	userName: 'alice'
};

function readUrl(input: RequestInfo | URL): string {
	if (typeof input === 'string') return input;
	if (input instanceof URL) return input.href;
	return input.url;
}

function readBody(init?: RequestInit): string {
	const raw = init?.body;
	if (typeof raw === 'string') return raw;
	if (raw instanceof URLSearchParams) return raw.toString();
	return '';
}

function asFetch(
	fn: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>
): typeof fetch {
	return Object.assign(fn, {
		preconnect: () => {}
	});
}

function baseProfile(
	partial: Partial<LazyPasswordMigrationProfile> &
		Pick<LazyPasswordMigrationProfile, 'type'>
): LazyPasswordMigrationProfile {
	const now = new Date();
	return {
		enabled: true,
		timeoutMs: 3000,
		createdAt: now,
		updatedAt: now,
		...partial
	};
}

/**
 * @proves Every lazy password verification connector enforces HTTPS-only egress safety,
 * authenticates outbound requests per protocol contract, maps upstream failures cleanly,
 * and never exposes connector secrets on redacted read projections.
 */
describe('lazy password verification connectors', () => {
	let fetchSpy: Mock<typeof fetch> | undefined;

	beforeEach(() => {
		resolver.lookup = async () => ['93.184.216.34'];
	});

	afterEach(() => {
		resolver.lookup = resolver.realLookup;
		fetchSpy?.mockRestore();
		fetchSpy = undefined;
	});

	it('sends Cognito USER_PASSWORD_AUTH with SECRET_HASH when a secret is configured', async () => {
		let capturedUrl = '';
		let capturedHeaders: Headers | undefined;
		let capturedBody = '';
		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			asFetch(async (input, init) => {
				capturedUrl = readUrl(input);
				capturedHeaders = new Headers(init?.headers);
				capturedBody = readBody(init);
				return new Response(
					JSON.stringify({
						AuthenticationResult: { AccessToken: 'cog-at-1' }
					}),
					{ status: 200, headers: { 'content-type': 'application/json' } }
				);
			})
		);

		const profile = baseProfile({
			type: 'cognito',
			cognitoRegion: 'eu-west-1',
			cognitoUserPoolId: 'eu-west-1_Abc123',
			cognitoClientId: 'client-123',
			connectorSecret: 'cog-secret-xyz'
		});

		const outcome = await verifyWithConnector(profile, USER, 's3cr3t-pw');
		expect(outcome).toEqual({ ok: true });
		expect(capturedUrl).toBe('https://cognito-idp.eu-west-1.amazonaws.com/');
		expect(capturedHeaders?.get('x-amz-target')).toBe(
			'AWSCognitoIdentityProviderService.InitiateAuth'
		);
		const parsed = JSON.parse(capturedBody) as {
			AuthFlow: string;
			ClientId: string;
			AuthParameters: Record<string, string>;
		};
		expect(parsed.AuthFlow).toBe('USER_PASSWORD_AUTH');
		expect(parsed.ClientId).toBe('client-123');
		expect(parsed.AuthParameters.USERNAME).toBe('alice@example.com');
		expect(parsed.AuthParameters.PASSWORD).toBe('s3cr3t-pw');
		expect(parsed.AuthParameters.SECRET_HASH).toBe(
			computeCognitoSecretHash(
				'alice@example.com',
				'client-123',
				'cog-secret-xyz'
			)
		);
	});

	it('maps Cognito auth errors, NEW_PASSWORD_REQUIRED, and rate limits accurately', async () => {
		const profile = baseProfile({
			type: 'cognito',
			cognitoRegion: 'us-east-1',
			cognitoUserPoolId: 'us-east-1_Pool9',
			cognitoClientId: 'client-9'
		});

		fetchSpy = spyOn(globalThis, 'fetch').mockResolvedValueOnce(
			new Response(JSON.stringify({ __type: 'NotAuthorizedException' }), {
				status: 400
			})
		);
		expect(await verifyWithConnector(profile, USER, 'bad')).toEqual({
			ok: false,
			category: 'auth_failed'
		});

		fetchSpy.mockResolvedValueOnce(
			new Response(JSON.stringify({ ChallengeName: 'NEW_PASSWORD_REQUIRED' }), {
				status: 200
			})
		);
		expect(await verifyWithConnector(profile, USER, 'old')).toEqual({
			ok: false,
			category: 'auth_failed'
		});

		fetchSpy.mockResolvedValueOnce(
			new Response(JSON.stringify({ __type: 'TooManyRequestsException' }), {
				status: 429
			})
		);
		expect(await verifyWithConnector(profile, USER, 'any')).toEqual({
			ok: false,
			category: 'rate_limited'
		});
	});

	it('posts Auth0/OIDC password-realm form grants when realm is set', async () => {
		let capturedBody = '';
		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			asFetch(async (_input, init) => {
				capturedBody = readBody(init);
				return new Response(JSON.stringify({ access_token: 'oidc-at-1' }), {
					status: 200
				});
			})
		);

		const profile = baseProfile({
			type: 'oidc_password',
			oidcTokenEndpoint: 'https://tenant.example.com/oauth/token',
			oidcClientId: 'oidc-cid',
			connectorSecret: 'oidc-secret',
			oidcRealm: 'Username-Password-Authentication',
			oidcAudience: 'https://api.example.com',
			oidcScope: 'openid profile'
		});

		expect(await verifyWithConnector(profile, USER, 'pass-123')).toEqual({
			ok: true
		});
		const params = new URLSearchParams(capturedBody);
		expect(params.get('grant_type')).toBe(
			'http://auth0.com/oauth/grant-type/password-realm'
		);
		expect(params.get('realm')).toBe('Username-Password-Authentication');
		expect(params.get('client_secret')).toBe('oidc-secret');
		expect(params.get('audience')).toBe('https://api.example.com');
		expect(params.get('scope')).toBe('openid profile');
	});

	it('signs webhook payloads with HMAC-SHA256 timestamp and requires boolean verified', async () => {
		const secret = 'whsec_test_123';
		let capturedTs = '';
		let capturedSig = '';
		let capturedBody = '';

		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			asFetch(async (_input, init) => {
				const headers = new Headers(init?.headers);
				capturedTs = headers.get('x-foxauth-timestamp') ?? '';
				capturedSig = headers.get('x-foxauth-signature') ?? '';
				capturedBody = readBody(init);
				return new Response(JSON.stringify({ verified: true }), {
					status: 200
				});
			})
		);

		const profile = baseProfile({
			type: 'webhook',
			webhookUrl: 'https://legacy.example.com/verify',
			connectorSecret: secret
		});

		expect(await verifyWithConnector(profile, USER, 'hunter2')).toEqual({
			ok: true
		});
		const expectedHex = crypto
			.createHmac('sha256', secret)
			.update(`${capturedTs}.${capturedBody}`)
			.digest('hex');
		expect(capturedSig).toBe(`t=${capturedTs},v1=${expectedHex}`);
		expect(capturedSig).toBe(
			signWebhookPayload(secret, capturedTs, capturedBody)
		);
		expect(JSON.parse(capturedBody)).toEqual({
			email: 'alice@example.com',
			userId: 'usr_lazy_1',
			userName: 'alice',
			password: 'hunter2'
		});

		fetchSpy.mockResolvedValueOnce(
			new Response(JSON.stringify({ verified: 'true' }), { status: 200 })
		);
		expect(await verifyWithConnector(profile, USER, 'hunter2')).toEqual({
			ok: false,
			category: 'invalid_response'
		});
	});

	it('refuses HTTP URLs, private/loopback/metadata IPs, DNS-resolved private IPs, and redirects', async () => {
		await expect(
			validateAndBuildProfile({
				type: 'webhook',
				webhook: { url: 'http://legacy.example.com/verify' },
				connectorSecret: 'whsec_abc123'
			})
		).rejects.toThrow('https://');

		await expect(
			validateAndBuildProfile({
				type: 'webhook',
				webhook: { url: 'https://127.0.0.1/verify' },
				connectorSecret: 'whsec_abc123'
			})
		).rejects.toThrow('blocked_address');

		await expect(
			validateAndBuildProfile({
				type: 'webhook',
				webhook: { url: 'https://169.254.169.254/latest/meta-data' },
				connectorSecret: 'whsec_abc123'
			})
		).rejects.toThrow('blocked_address');

		resolver.lookup = async () => ['10.0.0.5'];
		await expect(
			validateAndBuildProfile({
				type: 'oidc_password',
				oidcPassword: {
					tokenEndpoint: 'https://internal.example.com/token',
					clientId: 'cid'
				}
			})
		).rejects.toThrow('blocked_address');

		const profile = baseProfile({
			type: 'webhook',
			webhookUrl: 'https://legacy.example.com/verify',
			connectorSecret: 'whsec_abc123'
		});
		fetchSpy = spyOn(globalThis, 'fetch');
		expect(await verifyWithConnector(profile, USER, 'pw')).toEqual({
			ok: false,
			category: 'blocked_address'
		});
		expect(fetchSpy).not.toHaveBeenCalled();

		resolver.lookup = async () => ['93.184.216.34'];
		fetchSpy.mockResolvedValueOnce(
			new Response(null, {
				status: 302,
				headers: { location: 'https://10.0.0.1/steal' }
			})
		);
		expect(await verifyWithConnector(profile, USER, 'pw')).toEqual({
			ok: false,
			category: 'upstream_error'
		});
	});

	it('maps timeouts and refuses masked placeholder secrets while redacting read projections', async () => {
		await expect(
			validateAndBuildProfile({
				type: 'webhook',
				webhook: { url: 'https://legacy.example.com/verify' },
				connectorSecret: '********'
			})
		).rejects.toThrow('masked placeholder');

		const profile = await validateAndBuildProfile({
			type: 'webhook',
			webhook: { url: 'https://legacy.example.com/verify' },
			connectorSecret: 'whsec_super_real_value'
		});
		const view = presentLazyProfile(profile);
		expect(view?.hasSecret).toBe(true);
		expect(JSON.stringify(view)).not.toContain('whsec_super_real_value');

		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			asFetch(async () => {
				const err = new Error('timed out');
				err.name = 'TimeoutError';
				throw err;
			})
		);
		expect(await verifyWithConnector(profile, USER, 'pw')).toEqual({
			ok: false,
			category: 'timeout'
		});
	});
});
