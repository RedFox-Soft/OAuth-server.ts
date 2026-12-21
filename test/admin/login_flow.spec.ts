import {
	describe,
	it,
	expect,
	beforeAll,
	afterEach,
	spyOn,
	type Mock
} from 'bun:test';
import bootstrap, { agent, getHeader } from '../test_helper.ts';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import {
	adminSessionStore,
	getUserStore,
	resetAdminMemoryStores
} from 'lib/adapters/index.ts';
import { configuration } from 'lib/configs/application.ts';
import { ADMIN_BUCKET_ID } from 'lib/admin/consts.ts';
import { grantSuperAdmin } from 'lib/admin/super_admins.ts';
import { routeNames } from 'lib/consts/param_list.ts';
import { Session } from 'lib/models/session.ts';
import { mintAdminIdToken } from './id_token_fixture.ts';
import { fetchAnswering } from 'test/fetch_mock.ts';
import { present } from 'test/shape.ts';
import { answered } from './answered.ts';

// Pull one `name=value` pair out of a Set-Cookie response header array.
function cookiePair(setCookies: string[], name: string): string {
	const raw = setCookies.find((c) => c.startsWith(`${name}=`));
	if (!raw) throw new Error(`expected Set-Cookie "${name}"`);
	return raw.split(';')[0];
}

let superAdminId: string;
let fetchSpy: Mock<typeof fetch> | undefined;

// Run the console's OIDC sign-in end to end and hand back its `_admin_session` cookie pair.
import { sessionCookieName } from 'lib/consts/param_list.ts';
import { ADMIN_REQUEST_BUCKET } from 'lib/configs/issuer.ts';

/* The console signs out of the administrators bucket, so that is the cookie it clears. */
const ADMIN_BUCKET_SESSION_COOKIE = sessionCookieName(ADMIN_REQUEST_BUCKET);
// The token exchange is stubbed (ISSUER points at a fake host under test) but the identity
// token is genuinely signed by the live keystore and carries this attempt's nonce.
async function signIn(): Promise<string> {
	const login = await agent.admin.login.get();
	const oauthCookie = cookiePair(
		login.response.headers.getSetCookie(),
		'admin_oauth'
	);
	const params = new URL(getHeader(login.response, 'location')).searchParams;
	const state = present(params.get('state'), 'a state parameter');

	const idToken = await mintAdminIdToken({
		sub: superAdminId,
		nonce: params.get('nonce') ?? undefined
	});
	fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
		fetchAnswering(async () =>
			Response.json({ access_token: 'x', id_token: idToken })
		)
	);

	const cb = await agent.admin.callback.get({
		query: { code: 'valid-code', state },
		headers: { cookie: oauthCookie }
	});
	return cookiePair(cb.response.headers.getSetCookie(), '_admin_session');
}

/**
 * @proves The console signs an administrator in through its own issuer with PKCE and state,
 * persists the session, and destroys both the console and the provider session on logout.
 */
describe('admin OIDC login (BFF)', () => {
	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'admin' });
		// Cross-suite isolation: drop cached admin store singletons other specs
		// seeded, re-seed the admin bucket/project/client, then plant our own
		// super administrator whose _id will be the id_token `sub` in the stubbed exchange.
		resetAdminMemoryStores();
		await ensureAdminSeed();
		const superAdmin = await getUserStore(ADMIN_BUCKET_ID).create(
			'root@x.io',
			await Bun.password.hash('correct horse battery')
		);
		await grantSuperAdmin(superAdmin._id);
		superAdminId = superAdmin._id;
	});

	afterEach(() => {
		// bun's mock.restore() would wipe beforeAll spies; restore the per-test
		// fetch spy explicitly instead.
		if (fetchSpy) {
			fetchSpy.mockRestore();
			fetchSpy = undefined;
		}
	});

	it('me is 401 without a session', async () => {
		const res = await agent.admin.api.me.get();
		expect(res.status).toBe(401);
	});

	it('login redirects to the OIDC authorization endpoint with PKCE + state and sets admin_oauth', async () => {
		const res = await agent.admin.login.get();
		expect(res.status).toBe(302);

		const location = getHeader(res.response, 'location');
		// Must target the provider's real authorization route (routeNames.authorization,
		// '/auth') — not a made-up '/authorize' path, which 404s and breaks login.
		expect(new URL(location).pathname).toBe(routeNames.authorization);
		const params = new URL(location).searchParams;
		expect(params.get('client_id')).toBe('admin-panel');
		expect(params.get('response_type')).toBe('code');
		expect(params.get('code_challenge_method')).toBe('S256');
		expect(params.get('code_challenge')).toBeTruthy();
		expect(params.get('state')).toBeTruthy();

		const setCookies = res.response.headers.getSetCookie();
		expect(setCookies.some((c) => c.startsWith('admin_oauth='))).toBe(true);
	});

	it('callback with a mismatched state is 400', async () => {
		const login = await agent.admin.login.get();
		const oauthCookie = cookiePair(
			login.response.headers.getSetCookie(),
			'admin_oauth'
		);
		const res = await agent.admin.callback.get({
			query: { code: 'anything', state: 'wrong-state' },
			headers: { cookie: oauthCookie }
		});
		expect(res.status).toBe(400);
	});

	/* Whatever the error page rendered, as text: Eden has already read the body. */
	function bodyOf(value: unknown): string {
		return typeof value === 'string' ? value : JSON.stringify(value);
	}

	/* Starts a sign-in and returns its `admin_oauth` cookie pair and the state it was sent with. */
	async function startedSignIn() {
		const login = await agent.admin.login.get();
		const params = new URL(getHeader(login.response, 'location')).searchParams;
		return {
			cookie: cookiePair(login.response.headers.getSetCookie(), 'admin_oauth'),
			state: present(params.get('state'), 'a state parameter')
		};
	}

	it('the authorization server’s refusal is shown by its own code and description', async () => {
		const { cookie, state } = await startedSignIn();

		const res = await agent.admin.callback.get({
			query: {
				error: 'access_denied',
				error_description: 'End-User denied consent',
				state,
				iss: 'http://e.ly'
			},
			headers: { cookie, accept: 'text/html' }
		});

		expect(res.status).toBe(400);
		const page = bodyOf(res.error?.value);
		expect(page).toContain('access_denied');
		expect(page).toContain('End-User denied consent');
		expect(page).not.toContain('Property');
	});

	it('a refusal arriving with a state this browser did not start shows none of its text', async () => {
		const { cookie } = await startedSignIn();

		const res = await agent.admin.callback.get({
			query: {
				error: 'access_denied',
				error_description: 'Call +1 555 0100 to restore your account',
				state: 'not-this-browsers'
			},
			headers: { cookie, accept: 'text/html' }
		});

		expect(res.status).toBe(400);
		expect(bodyOf(res.error?.value)).not.toContain('555 0100');
	});

	it('callback exchanges the code, sets a session, and /me reports a super administrator', async () => {
		// Drive the real /admin/login to obtain the signed admin_oauth cookie and
		// the matching state, so the callback's CSRF check passes.
		const login = await agent.admin.login.get();
		const oauthCookie = cookiePair(
			login.response.headers.getSetCookie(),
			'admin_oauth'
		);
		const params = new URL(getHeader(login.response, 'location')).searchParams;
		const state = present(params.get('state'), 'a state parameter');

		// Stub the internal token exchange: ISSUER points at a fake host in tests,
		// so the callback's fetch(`${ISSUER}/token`) can never reach a real server.
		// The token itself is genuinely signed by the live keystore and carries this
		// attempt's nonce — the callback verifies both.
		const idToken = await mintAdminIdToken({
			sub: superAdminId,
			nonce: params.get('nonce') ?? undefined
		});
		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			fetchAnswering(async () =>
				Response.json({ access_token: 'x', id_token: idToken })
			)
		);

		// Include `iss` — the provider appends the RFC 9207 issuer identifier to the
		// authorization response redirect, and the callback query schema must accept
		// it (a strict { code, state } schema 422s under `normalize: false`).
		const cb = await agent.admin.callback.get({
			query: { code: 'valid-code', state, iss: 'http://e.ly' },
			headers: { cookie: oauthCookie }
		});
		expect(cb.status).toBe(302);
		expect(getHeader(cb.response, 'location')).toBe('/admin');

		const sessionCookie = cookiePair(
			cb.response.headers.getSetCookie(),
			'_admin_session'
		);

		const me = await agent.admin.api.me.get({
			headers: { cookie: sessionCookie }
		});
		expect(me.status).toBe(200);
		const meData = answered(me.data);
		expect(meData.superAdmin).toBe(true);
		expect(meData.projectId).toBe(ADMIN_BUCKET_ID);
		// The admin shell header renders the email (not the raw user id).
		expect(meData.email).toBe('root@x.io');
	});

	/* Signs in from `/admin/login?next=<next>` and returns where the callback sends the browser. */
	async function returnAddressAfterSignIn(next: string): Promise<string> {
		const login = await agent.admin.login.get({ query: { next } });
		const oauthCookie = cookiePair(
			login.response.headers.getSetCookie(),
			'admin_oauth'
		);
		const params = new URL(getHeader(login.response, 'location')).searchParams;
		const idToken = await mintAdminIdToken({
			sub: superAdminId,
			nonce: params.get('nonce') ?? undefined
		});
		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			fetchAnswering(async () =>
				Response.json({ access_token: 'x', id_token: idToken })
			)
		);
		const cb = await agent.admin.callback.get({
			query: {
				code: 'valid-code',
				state: present(params.get('state'), 'a state parameter')
			},
			headers: { cookie: oauthCookie }
		});
		fetchSpy.mockRestore();
		fetchSpy = undefined;
		expect(cb.status).toBe(302);
		return getHeader(cb.response, 'location');
	}

	it('signing in returns to the address the person asked for', async () => {
		expect(
			await returnAddressAfterSignIn('/admin/projects/b-1/keys?tab=retired')
		).toBe('/admin/projects/b-1/keys?tab=retired');
	});

	/*
	 * The return address rides through the provider and back in a cookie, so it is a value anyone can
	 * write. An open redirect on the sign-in path would lend this server's name to a phishing page.
	 */
	it('a return address outside the console, protocol-relative, or into the console API lands on the console home', async () => {
		for (const next of [
			'https://evil.example/admin',
			'//evil.example/admin',
			'/admin//evil.example',
			'/admin/../evil',
			'/admin/%2e%2e/evil',
			'/admin/api/me',
			'/admin/callback'
		]) {
			expect(await returnAddressAfterSignIn(next)).toBe('/admin');
		}
	});

	it('logout destroys the session', async () => {
		const login = await agent.admin.login.get();
		const oauthCookie = cookiePair(
			login.response.headers.getSetCookie(),
			'admin_oauth'
		);
		const params = new URL(getHeader(login.response, 'location')).searchParams;
		const state = present(params.get('state'), 'a state parameter');

		const idToken = await mintAdminIdToken({
			sub: superAdminId,
			nonce: params.get('nonce') ?? undefined
		});
		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			fetchAnswering(async () =>
				Response.json({ access_token: 'x', id_token: idToken })
			)
		);

		const cb = await agent.admin.callback.get({
			query: { code: 'valid-code', state },
			headers: { cookie: oauthCookie }
		});
		const sessionCookie = cookiePair(
			cb.response.headers.getSetCookie(),
			'_admin_session'
		);

		const before = await agent.admin.api.me.get({
			headers: { cookie: sessionCookie }
		});
		expect(before.status).toBe(200);

		const out = await agent.admin.api.logout.post(undefined, {
			headers: { cookie: sessionCookie }
		});
		expect(out.status).toBe(200);

		const after = await agent.admin.api.me.get({
			headers: { cookie: sessionCookie }
		});
		expect(after.status).toBe(401);
	});

	/*
	 * The test above re-sends the same cookie string by hand, so it can only observe the store
	 * being emptied — it is blind to whether the browser was ever told to drop the cookie, and to
	 * the provider session that actually decides whether the next visit re-authenticates. Both of
	 * those were broken. These cover them.
	 */
	it('logout clears both cookies with the attributes they were set with', async () => {
		const sessionCookie = await signIn();

		const out = await agent.admin.api.logout.post(undefined, {
			headers: { cookie: sessionCookie }
		});
		expect(out.status).toBe(200);

		const cleared = out.response.headers.getSetCookie();

		// `Path` must match the cookie that is live in the browser. Omit it and the browser
		// applies the default-path of the request URI — `/admin/api` — which names a different
		// cookie, so the real `_admin_session` (`Path=/admin`) survives the sign-out untouched.
		const adminCleared = cleared.find((c) => c.startsWith('_admin_session='));
		expect(adminCleared).toBeDefined();
		expect(adminCleared).toContain('Path=/admin');
		expect(adminCleared).toMatch(/Max-Age=0|Expires=Thu, 01 Jan 1970/i);

		const providerCleared = cleared.find((c) =>
			c.startsWith(`${ADMIN_BUCKET_SESSION_COOKIE}=`)
		);
		expect(providerCleared).toBeDefined();
		expect(providerCleared).toMatch(/Path=\/(;|$)/);
		expect(providerCleared).toMatch(/Max-Age=0|Expires=Thu, 01 Jan 1970/i);
		// This route's cookie jar carries none of the end-user schema's defaults, so the clearing
		// attributes have to come from `expiredSessionCookie()` itself -- which is why it spreads
		// `endUserCookieAttributes` rather than listing only value/path/expiry.
		expect(providerCleared).toContain('HttpOnly');
		expect(providerCleared).toContain('Secure');
		// Lax, like every other write of a session cookie: a clear whose attributes differ from the ones the
		// cookie was set with names a different cookie and removes nothing.
		expect(providerCleared).toContain('SameSite=Lax');
	});

	it('logout destroys the provider session, not just the console session', async () => {
		const sessionCookie = await signIn();

		// A live provider session for the same operator — the thing that, left alone, let
		// `/admin/login` walk straight back through `/auth` and mint a new console session.
		const providerSession = new Session({ uid: 'logout-spec' });
		providerSession.loginAccount({ accountId: superAdminId });
		await providerSession.save();
		const providerSessionId = providerSession.id;
		expect(await Session.tryFind(providerSessionId)).toBeDefined();

		const out = await agent.admin.api.logout.post(undefined, {
			headers: {
				cookie: `${sessionCookie}; ${ADMIN_BUCKET_SESSION_COOKIE}=${providerSessionId}`
			}
		});
		expect(out.status).toBe(200);

		expect(await Session.tryFind(providerSessionId)).toBeUndefined();
	});

	it('logout is idempotent when nothing is signed in', async () => {
		const out = await agent.admin.api.logout.post(undefined, {});
		expect(out.status).toBe(200);
		expect(out.data).toEqual({ ok: true });
	});

	it('ignores a provider session belonging to another administrator in /admin/callback', async () => {
		const otherSession = new Session({ uid: 'other-admin-session' });
		otherSession.loginAccount({ accountId: 'other-admin' });
		otherSession.payload.bucketId = ADMIN_BUCKET_ID;
		otherSession.payload.acr = configuration.acrMap.phishing_resistant;
		otherSession.payload.amr = ['pop', 'mfa'];
		otherSession.payload.upstream = { providerId: 'idp-other' };
		await otherSession.save();

		const login = await agent.admin.login.get();
		const oauthCookie = cookiePair(
			login.response.headers.getSetCookie(),
			'admin_oauth'
		);
		const params = new URL(getHeader(login.response, 'location')).searchParams;
		const state = present(params.get('state'), 'a state parameter');

		const idToken = await mintAdminIdToken({
			sub: superAdminId,
			nonce: params.get('nonce') ?? undefined,
			acr: configuration.acrMap.password,
			amr: ['pwd']
		});
		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			fetchAnswering(async () =>
				Response.json({ access_token: 'x', id_token: idToken })
			)
		);

		const cb = await agent.admin.callback.get({
			query: { code: 'valid-code', state },
			headers: {
				cookie: `${oauthCookie}; ${ADMIN_BUCKET_SESSION_COOKIE}=${otherSession.id}`
			}
		});
		expect(cb.status).toBe(302);
		const sessionId = cookiePair(
			cb.response.headers.getSetCookie(),
			'_admin_session'
		).split('=')[1];
		const created = present(
			await adminSessionStore.find(sessionId),
			'created admin session'
		);
		expect(created.signedInWith).toBeNull();
		expect(created.signInAcr).toBe(configuration.acrMap.password);
		expect(created.signInAmr).toEqual(['pwd']);
	});

	it('returns 400 invalid_state when admin_oauth cookie is malformed', async () => {
		for (const badCookie of [
			'admin_oauth={not-json',
			'admin_oauth=null',
			'admin_oauth={"state":"s"}'
		]) {
			const cb = await agent.admin.callback.get({
				query: { code: 'x', state: 's' },
				headers: { cookie: badCookie }
			});
			expect(cb.status).toBe(400);
			expect(cb.error?.value as unknown).toEqual({
				error: 'invalid_state',
				message: 'state mismatch'
			});
		}
	});
});
