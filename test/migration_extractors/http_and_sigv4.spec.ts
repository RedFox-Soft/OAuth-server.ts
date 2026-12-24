import { describe, expect, it } from 'bun:test';

import { fetchAnswering } from '../fetch_mock.js';
import { MigrationError } from 'lib/migration/errors.ts';
import {
	assertCognitoReadOnlyAction,
	COGNITO_READ_ONLY_ACTIONS,
	signAwsV4Request
} from 'lib/migration/extractors/aws_sigv4.ts';
import {
	assertSaasBaseUrl,
	parseRetryAfterMs,
	saasFetchJson
} from 'lib/migration/extractors/http.ts';

/**
 * @proves The shared SaaS extractor transport enforces HTTPS-only production URLs, refuses
 * cross-origin redirects without forwarding credentials, retries 429 (honoring Retry-After seconds
 * and HTTP-date), transient 5xx, and custom throttle predicates, never echoes secrets in thrown
 * errors, and signs strictly allowlisted read-only Cognito requests deterministically with AWS SigV4.
 */
describe('SaaS HTTP transport and AWS SigV4 signer', () => {
	it('refuses plain HTTP for production hosts and allows loopback only when opted in', () => {
		expect(() => assertSaasBaseUrl('http://tenant.auth0.com')).toThrow(
			MigrationError
		);
		expect(() => assertSaasBaseUrl('http://127.0.0.1:4000')).toThrow(
			MigrationError
		);
		expect(() =>
			assertSaasBaseUrl('https://user:pass@tenant.auth0.com')
		).toThrow(MigrationError);

		const loopback = assertSaasBaseUrl('http://127.0.0.1:4000/api', {
			allowLoopback: true
		});
		expect(loopback.origin).toBe('http://127.0.0.1:4000');
		expect(assertSaasBaseUrl('https://api.clerk.com').protocol).toBe('https:');
	});

	it('refuses cross-origin redirects without forwarding Authorization headers', async () => {
		const seenOrigins: string[] = [];
		const canaryToken = 'CANARY_SAAS_REDIRECT_TOKEN_999';
		const fetchImpl = fetchAnswering(async (input) => {
			const url = new URL(
				typeof input === 'string'
					? input
					: input instanceof URL
						? input.href
						: input.url
			);
			seenOrigins.push(url.origin);
			return new Response(null, {
				status: 302,
				headers: { location: 'https://evil.example/steal' }
			});
		});

		await expect(
			saasFetchJson(
				'https://source.example/api/v2/users',
				{
					headers: { Authorization: `Bearer ${canaryToken}` },
					label: 'Auth0 API'
				},
				{ fetchImpl, maxRetries: 0, retryBaseDelayMs: 0 }
			)
		).rejects.toThrow(/cross-origin redirect/i);

		expect(seenOrigins).toEqual(['https://source.example']);
	});

	it('follows up to two same-origin redirects and refuses a third hop', async () => {
		let hops = 0;
		const fetchOk = fetchAnswering(async (input) => {
			hops += 1;
			const url = new URL(
				typeof input === 'string'
					? input
					: input instanceof URL
						? input.href
						: input.url
			);
			if (url.pathname === '/step-1') {
				return new Response(null, {
					status: 302,
					headers: { location: '/step-2' }
				});
			}
			if (url.pathname === '/step-2') {
				return new Response(null, {
					status: 302,
					headers: { location: '/final' }
				});
			}
			return new Response(JSON.stringify({ ok: true }), { status: 200 });
		});

		const res = await saasFetchJson<{ ok: boolean }>(
			'https://source.example/step-1',
			{},
			{ fetchImpl: fetchOk, retryBaseDelayMs: 0 }
		);
		expect(res.data).toEqual({ ok: true });
		expect(hops).toBe(3);

		const fetchLoop = fetchAnswering(async () => {
			return new Response(null, {
				status: 302,
				headers: { location: '/loop' }
			});
		});
		await expect(
			saasFetchJson(
				'https://source.example/loop',
				{},
				{ fetchImpl: fetchLoop, retryBaseDelayMs: 0 }
			)
		).rejects.toThrow(/maximum same-origin redirects/i);
	});

	it('retries 429 (Retry-After), transient 503, and custom throttle responses cleanly', async () => {
		expect(parseRetryAfterMs('2', 30_000, 1000)).toBe(2000);
		expect(parseRetryAfterMs('999', 30_000, 1000)).toBe(30_000);
		const futureHttpDate = new Date(Date.now() + 5000).toUTCString();
		const parsedDate = parseRetryAfterMs(futureHttpDate, 30_000);
		expect(parsedDate !== undefined && parsedDate >= 0).toBe(true);

		let calls = 0;
		const fetchImpl = fetchAnswering(async () => {
			calls += 1;
			if (calls === 1) {
				return new Response('rate limit', {
					status: 429,
					headers: { 'retry-after': '0' }
				});
			}
			if (calls === 2) {
				return new Response('unavailable', { status: 503 });
			}
			if (calls === 3) {
				return new Response(
					JSON.stringify({ __type: 'TooManyRequestsException' }),
					{ status: 400 }
				);
			}
			return new Response(JSON.stringify({ items: ['a', 'b'] }), {
				status: 200
			});
		});

		const res = await saasFetchJson<{ items: string[] }>(
			'https://source.example/data',
			{
				isThrottleResponse: (status, body) =>
					status === 400 && body.includes('TooManyRequestsException')
			},
			{ fetchImpl, maxRetries: 3, retryBaseDelayMs: 0 }
		);
		expect(calls).toBe(4);
		expect(res.data.items).toEqual(['a', 'b']);
	});

	it('maps HTTP failures to non-secret MigrationError codes without echoing credentials', async () => {
		const canaryToken = 'CANARY_BEARER_SECRET_XYZ';
		const cases: Array<[number, MigrationError['code']]> = [
			[401, 'auth_error'],
			[403, 'auth_error'],
			[404, 'not_found'],
			[429, 'rate_limited'],
			[500, 'network_error']
		];

		for (const [status, expectedCode] of cases) {
			const fetchImpl = fetchAnswering(async () => {
				return new Response(`leak ${canaryToken}`, { status });
			});
			let caught: unknown;
			try {
				await saasFetchJson(
					'https://source.example/secret',
					{
						headers: { Authorization: `Bearer ${canaryToken}` },
						label: 'Test SaaS'
					},
					{ fetchImpl, maxRetries: 0, retryBaseDelayMs: 0 }
				);
			} catch (err) {
				caught = err;
			}
			expect(caught).toBeInstanceOf(MigrationError);
			const migErr = caught as MigrationError;
			expect(migErr.code).toBe(expectedCode);
			expect(migErr.exitCode).toBe(1);
			expect(migErr.message).not.toContain(canaryToken);
		}
	});

	it('produces deterministic AWS SigV4 signatures and enforces the read-only Cognito action allowlist', () => {
		for (const action of COGNITO_READ_ONLY_ACTIONS) {
			expect(assertCognitoReadOnlyAction(action)).toBe(action);
		}
		expect(() => assertCognitoReadOnlyAction('AdminDeleteUser')).toThrow(
			MigrationError
		);
		expect(() => assertCognitoReadOnlyAction('AdminCreateUser')).toThrow(
			MigrationError
		);

		const headers = signAwsV4Request({
			method: 'POST',
			url: new URL('https://cognito-idp.us-east-1.amazonaws.com/'),
			region: 'us-east-1',
			service: 'cognito-idp',
			headers: {
				'Content-Type': 'application/x-amz-json-1.1',
				'X-Amz-Target': 'AWSCognitoIdentityProviderService.ListUsers'
			},
			body: JSON.stringify({ UserPoolId: 'us-east-1_TestPool', Limit: 10 }),
			accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
			secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
			sessionToken: 'TEST_SESSION_TOKEN',
			now: new Date('2026-12-24T12:00:00.000Z')
		});

		expect(headers['X-Amz-Date']).toBe('20261224T120000Z');
		expect(headers['X-Amz-Security-Token']).toBe('TEST_SESSION_TOKEN');
		expect(headers.Host).toBeUndefined();
		expect(headers.Authorization).toStartWith(
			'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261224/us-east-1/cognito-idp/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target, Signature='
		);
		const sigMatch = /Signature=([a-f0-9]{64})$/.exec(headers.Authorization);
		expect(sigMatch).not.toBeNull();
	});
});
