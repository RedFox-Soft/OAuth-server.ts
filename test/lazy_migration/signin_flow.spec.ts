import {
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
	jest,
	spyOn,
	type Mock
} from 'bun:test';

import bootstrap, {
	agent,
	bindClientToBucket,
	getHeader
} from '../test_helper.ts';
import { AuthorizationRequest } from '../AuthorizationRequest.ts';
import { getBucketStore, getUserStore } from 'lib/adapters/index.ts';
import { UNASSIGNED_GROUP_ID } from 'lib/admin/consts.js';
import { elysia } from 'lib/index.ts';
import { hashPassword, verifyPassword } from 'lib/helpers/password.ts';
import { unusablePassword } from 'lib/helpers/unusable_password.ts';
import { resetEndUserPassword } from 'lib/end_users/service.ts';
import * as mailSend from 'lib/mail/send.js';
import {
	consume as consumeReset,
	request as requestReset
} from 'lib/password_reset/challenge.ts';
import { resolver } from 'lib/shared/egress.ts';
import type { LazyPasswordMigrationProfile } from 'lib/adapters/types.ts';

jest.setTimeout(30_000);

const LEGACY_PASSWORD = 'legacy-password-2026!';
const NEW_RESET_PASSWORD = 'brand-new-reset-pw-99!';
const WRONG_PASSWORD = 'definitely-wrong-pw';
const CLIENT_ID = 'client-lazy-signin';

let bucketId: string;
let seq = 0;
const uniqueEmail = (tag: string) => `lazy-${tag}-${(seq += 1)}@example.com`;

async function startInteraction(clientId: string) {
	const auth = new AuthorizationRequest({
		client_id: clientId,
		scope: 'openid'
	});
	const { response } = await agent.auth.get({ query: auth.params });
	const location = getHeader(response, 'location');
	const uid = location.split('/')[2];
	const cookie = response.headers.get('set-cookie');
	if (!cookie) throw new Error('expected interaction cookie from /auth');
	return { uid, cookie };
}

async function attemptLogin(clientId: string, email: string, password: string) {
	const { uid, cookie } = await startInteraction(clientId);
	const res = await elysia.handle(
		new Request(`http://e.ly/ui/${uid}/login`, {
			method: 'POST',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				cookie
			},
			body: new URLSearchParams({ username: email, password }).toString(),
			redirect: 'manual'
		})
	);
	return {
		status: res.status,
		text: await res.text(),
		location: res.headers.get('location')
	};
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

function webhookProfile(enabled = true): LazyPasswordMigrationProfile {
	const now = new Date();
	return {
		type: 'webhook',
		enabled,
		timeoutMs: 3000,
		webhookUrl: 'https://legacy.example.com/verify',
		connectorSecret: 'whsec_signin_flow_secret',
		createdAt: now,
		updatedAt: now
	};
}

async function seedPendingUser(
	targetBucketId: string,
	email: string,
	extra?: {
		active?: boolean;
		totp?: { secret: string; enrolledAt: Date; lastStep: number };
	}
) {
	return getUserStore(targetBucketId).create(
		email,
		await unusablePassword(),
		true,
		`sub_${tagId()}`,
		{
			passwordSet: false,
			lazyPasswordPending: true,
			active: extra?.active ?? true,
			...(extra?.totp ? { totp: extra.totp } : {})
		}
	);
}

function tagId() {
	seq += 1;
	return `id_${seq}`;
}

/**
 * @proves Pre-seeded pending users authenticate once against the configured legacy connector,
 * upgrade atomically to native Argon2id, authenticate locally afterward, enforce throttling/account
 * locks/TOTP/CAS reset safety before and after legacy verification, and clear pending state on resets.
 */
describe('pre-seeded lazy password sign-in flow', () => {
	let fetchSpy: Mock<typeof fetch> | undefined;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'signin_flow' });
		const bucket = await getBucketStore().create({
			ownerGroupId: UNASSIGNED_GROUP_ID,
			name: 'Lazy Migration Sign-In',
			passwordLogin: true,
			emailVerificationRequired: false
		});
		bucketId = bucket._id;
		await getBucketStore().update(bucketId, {
			lazyPasswordMigration: webhookProfile(true)
		});
		await bindClientToBucket(CLIENT_ID, bucketId);
	});

	beforeEach(async () => {
		resolver.lookup = async () => ['93.184.216.34'];
		await getBucketStore().update(bucketId, {
			passwordLogin: true,
			lazyPasswordMigration: webhookProfile(true)
		});
	});

	afterEach(() => {
		resolver.lookup = resolver.realLookup;
		fetchSpy?.mockRestore();
		fetchSpy = undefined;
	});

	it('upgrades on first valid login and signs in locally afterward with zero outbound calls', async () => {
		const email = uniqueEmail('happy');
		const user = await seedPendingUser(bucketId, email);
		const calls: string[] = [];

		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			asFetch(async (_input, init) => {
				const raw = readBody(init);
				calls.push(raw);
				const body = JSON.parse(raw || '{}') as {
					password: string;
				};
				return new Response(
					JSON.stringify({ verified: body.password === LEGACY_PASSWORD }),
					{ status: 200 }
				);
			})
		);

		const first = await attemptLogin(CLIENT_ID, email, LEGACY_PASSWORD);
		expect(first.status).toBe(303);
		expect(calls).toHaveLength(1);

		const afterFirst = await getUserStore(bucketId).find(user._id);
		expect(afterFirst?.passwordSet).toBe(true);
		expect(afterFirst?.lazyPasswordPending).toBeUndefined();
		expect(afterFirst?.lazyPasswordMigratedAt).toBeInstanceOf(Date);
		expect(
			(await verifyPassword(LEGACY_PASSWORD, afterFirst?.password ?? '')).valid
		).toBe(true);

		const second = await attemptLogin(CLIENT_ID, email, LEGACY_PASSWORD);
		expect(second.status).toBe(303);
		expect(calls).toHaveLength(1);
	});

	it('enforces throttling, inactive/locked checks, unknown emails, native users, and paused state with zero outbound calls', async () => {
		const lockedEmail = uniqueEmail('locked');
		const locked = await seedPendingUser(bucketId, lockedEmail);
		await getUserStore(bucketId).update(locked._id, {
			lockedLocally: { at: new Date(), by: 'adm', reason: 'risk' }
		});

		const inactiveEmail = uniqueEmail('inactive');
		await seedPendingUser(bucketId, inactiveEmail, { active: false });

		const nativeEmail = uniqueEmail('native');
		await getUserStore(bucketId).create(
			nativeEmail,
			await hashPassword(LEGACY_PASSWORD),
			true,
			undefined,
			{ passwordSet: true }
		);

		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			asFetch(async () => {
				return new Response(JSON.stringify({ verified: false }), {
					status: 200
				});
			})
		);

		const resLocked = await attemptLogin(
			CLIENT_ID,
			lockedEmail,
			LEGACY_PASSWORD
		);
		expect(resLocked.text).toContain('Invalid username or password');
		expect(fetchSpy).not.toHaveBeenCalled();

		const resInactive = await attemptLogin(
			CLIENT_ID,
			inactiveEmail,
			LEGACY_PASSWORD
		);
		expect(resInactive.text).toContain('Invalid username or password');
		expect(fetchSpy).not.toHaveBeenCalled();

		const resUnknown = await attemptLogin(
			CLIENT_ID,
			uniqueEmail('ghost'),
			LEGACY_PASSWORD
		);
		expect(resUnknown.text).toContain('Invalid username or password');
		expect(fetchSpy).not.toHaveBeenCalled();

		const resNative = await attemptLogin(
			CLIENT_ID,
			nativeEmail,
			WRONG_PASSWORD
		);
		expect(resNative.text).toContain('Invalid username or password');
		expect(fetchSpy).not.toHaveBeenCalled();

		await getBucketStore().update(bucketId, {
			lazyPasswordMigration: webhookProfile(false)
		});
		const pausedEmail = uniqueEmail('paused');
		await seedPendingUser(bucketId, pausedEmail);
		const resPaused = await attemptLogin(
			CLIENT_ID,
			pausedEmail,
			LEGACY_PASSWORD
		);
		expect(resPaused.text).toContain('Invalid username or password');
		expect(fetchSpy).not.toHaveBeenCalled();

		await getBucketStore().update(bucketId, {
			lazyPasswordMigration: webhookProfile(true)
		});
		const throttledEmail = uniqueEmail('throttle');
		await seedPendingUser(bucketId, throttledEmail);
		for (let i = 0; i < 3; i += 1) {
			const res = await attemptLogin(CLIENT_ID, throttledEmail, WRONG_PASSWORD);
			expect(res.text).toContain('Invalid username or password');
		}
		expect(fetchSpy).toHaveBeenCalledTimes(3);

		const blocked = await attemptLogin(
			CLIENT_ID,
			throttledEmail,
			LEGACY_PASSWORD
		);
		expect(blocked.text).toContain('Invalid username or password');
		expect(fetchSpy).toHaveBeenCalledTimes(3);
	});

	it('still challenges enrolled TOTP after legacy password verification succeeds', async () => {
		const email = uniqueEmail('totp');
		const user = await seedPendingUser(bucketId, email, {
			totp: {
				secret: 'JBSWY3DPEHPK3PXP',
				enrolledAt: new Date(),
				lastStep: 0
			}
		});
		fetchSpy = spyOn(globalThis, 'fetch').mockResolvedValue(
			new Response(JSON.stringify({ verified: true }), { status: 200 })
		);

		const res = await attemptLogin(CLIENT_ID, email, LEGACY_PASSWORD);
		expect(res.status).toBe(303);
		expect(res.location).toContain('/totp');

		const stored = await getUserStore(bucketId).find(user._id);
		expect(stored?.passwordSet).toBe(true);
		expect(stored?.lazyPasswordPending).toBeUndefined();
	});

	it('never overwrites or bypasses a concurrent password reset during an in-flight legacy check', async () => {
		const email = uniqueEmail('race');
		const user = await seedPendingUser(bucketId, email);
		const bucket = await getBucketStore().find(bucketId);
		if (!bucket) throw new Error('expected bucket');

		fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(
			asFetch(async () => {
				await resetEndUserPassword(
					bucket,
					{ kind: 'admin' },
					user._id,
					NEW_RESET_PASSWORD,
					async () => {}
				);
				return new Response(JSON.stringify({ verified: true }), {
					status: 200
				});
			})
		);

		const staleAttempt = await attemptLogin(CLIENT_ID, email, LEGACY_PASSWORD);
		expect(staleAttempt.text).toContain('Invalid username or password');

		const stored = await getUserStore(bucketId).find(user._id);
		expect(stored?.passwordSet).toBe(true);
		expect(stored?.lazyPasswordPending).toBeUndefined();
		expect(
			(await verifyPassword(NEW_RESET_PASSWORD, stored?.password ?? '')).valid
		).toBe(true);
		expect(
			(await verifyPassword(LEGACY_PASSWORD, stored?.password ?? '')).valid
		).toBe(false);
	});

	it('clears lazyPasswordPending and sets lazyPasswordMigratedAt on self-service and admin resets', async () => {
		const adminEmail = uniqueEmail('admreset');
		const adminUser = await seedPendingUser(bucketId, adminEmail);
		const bucket = await getBucketStore().find(bucketId);
		if (!bucket) throw new Error('expected bucket');

		await resetEndUserPassword(
			bucket,
			{ kind: 'admin' },
			adminUser._id,
			NEW_RESET_PASSWORD,
			async () => {}
		);
		const afterAdmin = await getUserStore(bucketId).find(adminUser._id);
		expect(afterAdmin?.passwordSet).toBe(true);
		expect(afterAdmin?.lazyPasswordPending).toBeUndefined();
		expect(afterAdmin?.lazyPasswordMigratedAt).toBeInstanceOf(Date);

		const selfEmail = uniqueEmail('selfreset');
		const selfUser = await seedPendingUser(bucketId, selfEmail);
		let capturedUrl = '';
		const mailSpy = spyOn(
			mailSend,
			'sendPasswordResetEmail'
		).mockImplementation(async (params) => {
			capturedUrl = params.resetUrl;
		});
		try {
			const req = await requestReset(selfEmail, bucketId);
			expect(req).toEqual({ ok: true, sent: true });
			await Promise.resolve();
			const token = new URL(capturedUrl).searchParams.get('token') ?? '';
			expect(token.length).toBeGreaterThan(10);
			const consumed = await consumeReset(token, NEW_RESET_PASSWORD);
			expect(consumed.ok).toBe(true);
		} finally {
			mailSpy.mockRestore();
		}
		const afterSelf = await getUserStore(bucketId).find(selfUser._id);
		expect(afterSelf?.passwordSet).toBe(true);
		expect(afterSelf?.lazyPasswordPending).toBeUndefined();
		expect(afterSelf?.lazyPasswordMigratedAt).toBeInstanceOf(Date);
		expect(
			(await verifyPassword(NEW_RESET_PASSWORD, afterSelf?.password ?? ''))
				.valid
		).toBe(true);
	});

	it('upgrades pending users through both Cognito and Auth0/OIDC connectors on first login', async () => {
		const now = new Date();
		const cogEmail = uniqueEmail('cognito');
		const cogUser = await seedPendingUser(bucketId, cogEmail);
		await getBucketStore().update(bucketId, {
			lazyPasswordMigration: {
				type: 'cognito',
				enabled: true,
				timeoutMs: 3000,
				cognitoRegion: 'eu-west-1',
				cognitoUserPoolId: 'eu-west-1_Pool1',
				cognitoClientId: 'cog-client-1',
				connectorSecret: 'cog-secret-1',
				createdAt: now,
				updatedAt: now
			}
		});
		fetchSpy = spyOn(globalThis, 'fetch').mockResolvedValueOnce(
			new Response(
				JSON.stringify({ AuthenticationResult: { IdToken: 'cog-id-1' } }),
				{ status: 200 }
			)
		);
		const cogRes = await attemptLogin(CLIENT_ID, cogEmail, LEGACY_PASSWORD);
		expect(cogRes.status).toBe(303);
		expect(
			(await getUserStore(bucketId).find(cogUser._id))?.lazyPasswordPending
		).toBeUndefined();

		const oidcEmail = uniqueEmail('oidc');
		const oidcUser = await seedPendingUser(bucketId, oidcEmail);
		await getBucketStore().update(bucketId, {
			lazyPasswordMigration: {
				type: 'oidc_password',
				enabled: true,
				timeoutMs: 3000,
				oidcTokenEndpoint: 'https://legacy-tenant.example.com/oauth/token',
				oidcClientId: 'oidc-client-1',
				connectorSecret: 'oidc-secret-1',
				createdAt: now,
				updatedAt: now
			}
		});
		fetchSpy.mockResolvedValueOnce(
			new Response(JSON.stringify({ access_token: 'oidc-at-1' }), {
				status: 200
			})
		);
		const oidcRes = await attemptLogin(CLIENT_ID, oidcEmail, LEGACY_PASSWORD);
		expect(oidcRes.status).toBe(303);
		expect(
			(await getUserStore(bucketId).find(oidcUser._id))?.lazyPasswordPending
		).toBeUndefined();
		expect(fetchSpy).toHaveBeenCalledTimes(2);
	});
});
