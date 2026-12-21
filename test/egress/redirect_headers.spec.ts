import { describe, it, expect, afterEach, spyOn, type Mock } from 'bun:test';

import { guardedFetch, resolver } from 'lib/shared/egress.ts';
import { fetchAnswering } from '../fetch_mock.ts';

let fetchSpy: Mock<typeof fetch> | undefined;

afterEach(() => {
	resolver.lookup = resolver.realLookup;
	fetchSpy?.mockRestore();
	fetchSpy = undefined;
});

function stubPublicDns() {
	resolver.lookup = async () => ['93.184.216.34'];
}

function recordedHeaders(
	spy: Mock<typeof fetch>
): Array<{ url: string; headers: Record<string, string> }> {
	return spy.mock.calls.map(([input, init]) => ({
		url: String(input instanceof Request ? input.url : input),
		headers: (init?.headers as Record<string, string> | undefined) ?? {}
	}));
}

/**
 * @proves `guardedFetch` strips credential headers (`Authorization`, `Proxy-Authorization`,
 * `Cookie`) on cross-origin redirects, keeps them stripped on subsequent hops back to the
 * original origin, preserves them on same-origin redirects, and never mutates the caller's object.
 */
describe('guardedFetch redirect header handling', () => {
	it('preserves credential headers on same-origin redirects', async () => {
		stubPublicDns();
		const responses = [
			new Response(null, {
				status: 302,
				headers: { location: 'https://api.example/v2/me' }
			}),
			new Response('ok', { status: 200 })
		];
		let i = 0;
		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			fetchAnswering(async () => responses[i++])
		);

		const headers = {
			Authorization: 'Bearer secret-token',
			'Proxy-Authorization': 'Basic cHJveHk=',
			Cookie: 'sid=abc',
			Accept: 'application/json',
			'User-Agent': 'FoxAuth'
		};
		const res = await guardedFetch('https://api.example/v1/me', {
			headers,
			timeoutMs: 1_000
		});

		expect(res.status).toBe(200);
		const calls = recordedHeaders(fetchSpy);
		expect(calls).toHaveLength(2);
		expect(calls[1].url).toBe('https://api.example/v2/me');
		expect(calls[1].headers).toEqual(headers);
	});

	it('strips credential headers on cross-origin redirects regardless of casing without mutating caller headers', async () => {
		stubPublicDns();
		const responses = [
			new Response(null, {
				status: 302,
				headers: { location: 'https://other.example/collect' }
			}),
			new Response('ok', { status: 200 })
		];
		let i = 0;
		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			fetchAnswering(async () => responses[i++])
		);

		const headers = {
			Authorization: 'Bearer secret-token',
			'proxy-authorization': 'Basic cHJveHk=',
			COOKIE: 'sid=abc',
			Accept: 'application/json',
			'User-Agent': 'FoxAuth'
		};
		const snapshot = { ...headers };

		const res = await guardedFetch('https://api.example/me', {
			headers,
			timeoutMs: 1_000
		});

		expect(res.status).toBe(200);
		const calls = recordedHeaders(fetchSpy);
		expect(calls).toHaveLength(2);
		expect(calls[0].headers).toEqual(snapshot);
		expect(calls[1].url).toBe('https://other.example/collect');
		expect(calls[1].headers).toEqual({
			Accept: 'application/json',
			'User-Agent': 'FoxAuth'
		});
		expect(headers).toEqual(snapshot);
	});

	it('keeps credential headers stripped after bouncing back to the original origin', async () => {
		stubPublicDns();
		const responses = [
			new Response(null, {
				status: 302,
				headers: { location: 'https://other.example/b' }
			}),
			new Response(null, {
				status: 302,
				headers: { location: 'https://api.example/c' }
			}),
			new Response('ok', { status: 200 })
		];
		let i = 0;
		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			fetchAnswering(async () => responses[i++])
		);

		const res = await guardedFetch('https://api.example/a', {
			headers: {
				authorization: 'Bearer secret-token',
				cookie: 'sid=abc',
				accept: 'application/json'
			},
			timeoutMs: 1_000
		});

		expect(res.status).toBe(200);
		const calls = recordedHeaders(fetchSpy);
		expect(calls).toHaveLength(3);
		expect(calls[1].url).toBe('https://other.example/b');
		expect(calls[1].headers).toEqual({ accept: 'application/json' });
		expect(calls[2].url).toBe('https://api.example/c');
		expect(calls[2].headers).toEqual({ accept: 'application/json' });
	});
});
