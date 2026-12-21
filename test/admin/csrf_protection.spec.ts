import { describe, it, expect, beforeAll, beforeEach } from 'bun:test';

import bootstrap from '../test_helper.ts';
import { adminApp } from 'lib/admin/index.ts';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { getUserStore, resetAdminMemoryStores } from 'lib/adapters/index.ts';
import { ADMIN_BUCKET_ID, ADMIN_SESSION_COOKIE } from 'lib/admin/consts.ts';
import { markDispatched } from 'lib/mcp/channel.ts';
import { sessionFor } from '../admin_session.ts';
import { createAdministrator } from '../administrators.ts';

let superCookie: string;
let superId: string;
let plainId: string;

async function freshAdminCookie(): Promise<{
	cookie: string;
	superUserId: string;
	plainUserId: string;
}> {
	const superUser = await createAdministrator(
		'super',
		`csrf-super-${Math.random()}@x.io`
	);
	const plainUser = await createAdministrator(
		'plain',
		`csrf-plain-${Math.random()}@x.io`
	);
	const session = await sessionFor(superUser);
	return {
		cookie: `${ADMIN_SESSION_COOKIE}=${session._id}`,
		superUserId: superUser._id,
		plainUserId: plainUser._id
	};
}

function send(
	path: string,
	init: {
		method?: string;
		url?: string;
		headers?: Record<string, string>;
		body?: string;
		dispatched?: boolean;
	} = {}
) {
	const req = new Request(init.url ?? `http://e.ly${path}`, {
		method: init.method ?? 'POST',
		headers: init.headers,
		body: init.body
	});
	if (init.dispatched) markDispatched(req);
	return adminApp.handle(req);
}

/**
 * @proves State-changing `/admin/api/*` requests reject cross-origin, sibling-subdomain
 * (`same-site`), `Origin: null`, and non-JSON submissions while preserving legitimate
 * same-origin console requests and in-process MCP dispatches.
 */
describe('admin API CSRF protection', () => {
	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'admin' });
	});

	beforeEach(async () => {
		resetAdminMemoryStores();
		await ensureAdminSeed();
		const fresh = await freshAdminCookie();
		superCookie = fresh.cookie;
		superId = fresh.superUserId;
		plainId = fresh.plainUserId;
	});

	it('refuses mutating requests with Sec-Fetch-Site other than same-origin', async () => {
		for (const site of ['same-site', 'cross-site', 'none']) {
			const res = await send('/admin/api/admins', {
				headers: {
					cookie: superCookie,
					'content-type': 'application/json',
					'sec-fetch-site': site,
					origin: 'http://e.ly'
				},
				body: JSON.stringify({
					email: 'csrf@x.io',
					password: 'correct horse battery'
				})
			});
			expect(res.status).toBe(403);
			expect(await res.json()).toEqual({
				error: 'admin_error',
				message: 'cross-origin request refused'
			});
		}

		for (const [method, path] of [
			['POST', `/admin/api/admins/${plainId}/super-admin`],
			['DELETE', `/admin/api/admins/${plainId}`],
			['POST', '/admin/api/logout']
		] as const) {
			const res = await send(path, {
				method,
				headers: {
					cookie: superCookie,
					'sec-fetch-site': 'same-site'
				}
			});
			expect(res.status).toBe(403);
			expect(await res.json()).toEqual({
				error: 'admin_error',
				message: 'cross-origin request refused'
			});
		}

		expect(
			await getUserStore(ADMIN_BUCKET_ID).findByEmail('csrf@x.io')
		).toBeNull();
		expect((await getUserStore(ADMIN_BUCKET_ID).find(plainId))?.active).toBe(
			true
		);
	});

	it('refuses mutating requests with disallowed or null Origin even without Sec-Fetch-Site', async () => {
		for (const origin of [
			'http://app.e.ly',
			'https://evil.example',
			'null',
			''
		]) {
			const res = await send(`/admin/api/admins/${plainId}/super-admin`, {
				headers: {
					cookie: superCookie,
					origin
				}
			});
			expect(res.status).toBe(403);
			expect(await res.json()).toEqual({
				error: 'admin_error',
				message: 'cross-origin request refused'
			});
		}
	});

	it('refuses non-JSON Content-Type before body validation', async () => {
		for (const [contentType, body] of [
			[
				'application/x-www-form-urlencoded',
				'email=form%40x.io&password=correct+horse+battery'
			],
			['multipart/form-data; boundary=x', '--x--\r\n'],
			[
				'text/plain',
				'{"email":"plain@x.io","password":"correct horse battery"}'
			]
		] as const) {
			const res = await send('/admin/api/admins', {
				headers: {
					cookie: superCookie,
					'content-type': contentType
				},
				body
			});
			expect(res.status).toBe(403);
			expect(await res.json()).toEqual({
				error: 'admin_error',
				message: 'cross-origin request refused'
			});
		}
	});

	it('allows legitimate same-origin JSON and body-less mutations', async () => {
		const createRes = await send('/admin/api/admins', {
			headers: {
				cookie: superCookie,
				'content-type': 'application/json',
				'sec-fetch-site': 'same-origin',
				origin: 'http://e.ly'
			},
			body: JSON.stringify({
				email: 'legit@x.io',
				password: 'correct horse battery'
			})
		});
		expect(createRes.status).toBe(201);

		const promoteRes = await send(`/admin/api/admins/${plainId}/super-admin`, {
			headers: {
				cookie: superCookie,
				'sec-fetch-site': 'same-origin',
				origin: 'http://e.ly'
			}
		});
		expect(promoteRes.status).toBe(200);

		const logoutRes = await send('/admin/api/logout', {
			headers: {
				cookie: superCookie,
				'sec-fetch-site': 'same-origin',
				origin: 'http://e.ly'
			}
		});
		expect(logoutRes.status).toBe(200);
	});

	it('allows matching Origin on alternate non-tenant host and rejects mismatched port', async () => {
		const allowed = await send(`/admin/api/admins/${plainId}/super-admin`, {
			url: 'http://localhost:3000/admin/api/admins/' + plainId + '/super-admin',
			headers: {
				cookie: superCookie,
				host: 'localhost:3000',
				'sec-fetch-site': 'same-origin',
				origin: 'http://localhost:3000'
			}
		});
		expect(allowed.status).toBe(200);

		const wrongPort = await send(`/admin/api/admins/${plainId}/super-admin`, {
			url: 'http://localhost:3000/admin/api/admins/' + plainId + '/super-admin',
			headers: {
				cookie: superCookie,
				host: 'localhost:3000',
				origin: 'http://localhost:8080'
			}
		});
		expect(wrongPort.status).toBe(403);
	});

	it('allows safe GET requests even with Sec-Fetch-Site: same-site', async () => {
		const res = await send('/admin/api/me', {
			method: 'GET',
			headers: {
				cookie: superCookie,
				'sec-fetch-site': 'same-site',
				origin: 'http://app.e.ly'
			}
		});
		expect(res.status).toBe(200);
		const body = (await res.json()) as { userId: string };
		expect(body.userId).toBe(superId);
	});

	it('bypasses the CSRF guard for in-process MCP dispatched requests', async () => {
		const res = await send(`/admin/api/admins/${plainId}/super-admin`, {
			headers: {
				cookie: superCookie,
				'sec-fetch-site': 'cross-site',
				origin: 'https://agent.example',
				'content-type': 'text/plain'
			},
			dispatched: true
		});
		expect(res.status).toBe(200);
	});
});
