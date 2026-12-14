import {
	describe,
	it,
	beforeAll,
	beforeEach,
	afterEach,
	spyOn,
	mock,
	expect,
	setSystemTime
} from 'bun:test';
import { Type } from '@sinclair/typebox';

import bootstrap, {
	agent,
	passInteractionChecks,
	type Setup,
	redirectParameter
} from '../test_helper.js';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { OIDCContext } from 'lib/helpers/oidc_context.js';
import { Grant } from 'lib/models/grant.js';
import { RefreshToken } from 'lib/models/refresh_token.js';
import {
	DEFAULT_REFRESH_BROWSER_MAX_TTL_SECONDS,
	DEFAULT_REFRESH_IDLE_TTL_SECONDS,
	DEFAULT_REFRESH_MAX_TTL_SECONDS,
	setRefreshLifetimePolicy
} from 'lib/configs/liveTime.js';
import { applySettings, ApplicationConfig } from 'lib/configs/application.js';
import { createEndUser, lockEndUser } from 'lib/end_users/service.js';
import { getBucketStore } from 'lib/adapters/index.js';
import { DEFAULT_BUCKET_ID } from 'lib/admin/consts.js';
import { present, shaped } from 'test/shape.js';
import { AuthorizationRequest } from 'test/AuthorizationRequest.js';

const DAY = 24 * 60 * 60;
const TokenResponse = Type.Object({
	access_token: Type.String(),
	refresh_token: Type.Optional(Type.String())
});

/**
 * @proves An offline_access authorization keeps renewing across active refreshes up to the
 * instance maximum ceiling, expires after idle inactivity or reaching the ceiling, enforces
 * tightened lifetime policies immediately, and never outlives session bindings or user revocation.
 */
describe('sliding offline_access lifecycle and bounded absolute maximum', () => {
	let setup: Setup;
	let t0: number;

	beforeAll(async () => {
		setup = await bootstrap(import.meta.url, { config: 'sliding_offline' });
		await ensureAdminSeed();
	});

	passInteractionChecks('native_client_prompt', () => {
		beforeEach(() => {
			spyOn(OIDCContext.prototype, 'promptPending').mockReturnValue(false);
			setRefreshLifetimePolicy({
				idleTtlSeconds: DEFAULT_REFRESH_IDLE_TTL_SECONDS,
				maxTtlSeconds: DEFAULT_REFRESH_MAX_TTL_SECONDS,
				browserMaxTtlSeconds: DEFAULT_REFRESH_BROWSER_MAX_TTL_SECONDS
			});
			t0 = Date.now();
			setSystemTime(t0);
		});

		afterEach(() => {
			setSystemTime();
			mock.restore();
			applySettings({
				'refreshToken.idleTtlSeconds': DEFAULT_REFRESH_IDLE_TTL_SECONDS,
				'refreshToken.maxTtlSeconds': DEFAULT_REFRESH_MAX_TTL_SECONDS,
				'refreshToken.browserMaxTtlSeconds':
					DEFAULT_REFRESH_BROWSER_MAX_TTL_SECONDS
			});
		});

		function at(days: number, seconds = 0) {
			setSystemTime(new Date(t0 + (days * DAY + seconds) * 1000));
		}

		async function authorize(
			clientId: string,
			redirectUri: string,
			scope = 'openid offline_access',
			accountId?: string
		) {
			const req = new AuthorizationRequest({
				client_id: clientId,
				scope,
				prompt: 'consent',
				redirect_uri: redirectUri
			});
			const cookie = await setup.login({
				...(accountId ? { accountId } : {}),
				scope
			});
			const auth = await agent.auth.get({
				query: req.params,
				headers: { cookie }
			});
			const headers =
				clientId === 'confidential'
					? AuthorizationRequest.basicAuthHeader('confidential', 'secret')
					: {};
			const { data, status } = await req.getToken(
				redirectParameter(auth.response, 'code'),
				{ headers }
			);
			expect(status).toBe(200);
			return {
				tokens: shaped(TokenResponse, data),
				cookie,
				accountId: setup.getAccountId()
			};
		}

		async function refresh(clientId: string, refreshToken: string) {
			const confidential = clientId === 'confidential';
			return agent.token.post(
				{
					grant_type: 'refresh_token',
					refresh_token: refreshToken,
					...(confidential ? {} : { client_id: clientId })
				},
				{
					headers: confidential
						? AuthorizationRequest.basicAuthHeader('confidential', 'secret')
						: {}
				}
			);
		}

		it('keeps renewing an active native offline_access session past day 14 and passes advanced TTL to storage', async () => {
			const { tokens } = await authorize('native', 'http://127.0.0.1:43210/cb');
			let current = present(tokens.refresh_token, 'initial refresh token');
			const upsertSpy = spyOn(Grant.adapter, 'upsert');

			for (const day of [10, 20, 30]) {
				at(day);
				upsertSpy.mockClear();
				const res = await refresh('native', current);
				expect(res.status).toBe(200);
				current = present(
					shaped(TokenResponse, res.data).refresh_token,
					'rotated refresh token'
				);
				const grantUpserts = upsertSpy.mock.calls;
				expect(grantUpserts.length).toBeGreaterThanOrEqual(1);
				const ttlArg = grantUpserts.at(-1)?.[2];
				expect(ttlArg).toBe(DEFAULT_REFRESH_IDLE_TTL_SECONDS);
			}
		});

		it('refuses as invalid_grant after the idle inactivity window elapses', async () => {
			const { tokens } = await authorize('native', 'http://127.0.0.1:43210/cb');
			const initial = present(tokens.refresh_token, 'initial refresh token');

			at(14, 5);
			const res = await refresh('native', initial);
			expect(res.status).toBe(400);
			expect(res.error?.value).toHaveProperty('error', 'invalid_grant');
		});

		it('refuses active refreshes once the absolute maximum lifetime ceiling is reached', async () => {
			const { tokens } = await authorize('native', 'http://127.0.0.1:43210/cb');
			let current = present(tokens.refresh_token, 'initial refresh token');

			for (const day of [10, 20, 30, 40, 50, 60, 70, 80, 88]) {
				at(day);
				const res = await refresh('native', current);
				expect(res.status).toBe(200);
				current = present(
					shaped(TokenResponse, res.data).refresh_token,
					'rotated refresh token'
				);
			}

			// Day 90 + 5s passes the 90-day absolute cap anchored to initial grant creation.
			at(90, 5);
			const expired = await refresh('native', current);
			expect(expired.status).toBe(400);
			expect(expired.error?.value).toHaveProperty('error', 'invalid_grant');
		});

		it('extends the grant on active non-rotating confidential refreshes before the rotation threshold', async () => {
			const { tokens } = await authorize(
				'confidential',
				'https://confidential.example.com/cb'
			);
			const persistent = present(tokens.refresh_token, 'confidential rt');
			const storedRt = await RefreshToken.tryFind(persistent);
			const grantId = present(storedRt?.payload.grantId, 'grantId');
			const upsertSpy = spyOn(Grant.adapter, 'upsert');

			// Day 5 is < 70% of 14 days, so rotation does not trigger; grant still slides to day 19.
			at(5);
			upsertSpy.mockClear();
			const early = await refresh('confidential', persistent);
			expect(early.status).toBe(200);
			expect(shaped(TokenResponse, early.data).refresh_token).toBe(persistent);

			const grant = await Grant.tryFind(grantId);
			expect(grant?.payload.exp).toBe(Math.floor(t0 / 1000) + 19 * DAY);
			expect(upsertSpy.mock.calls.at(-1)?.[2]).toBe(
				DEFAULT_REFRESH_IDLE_TTL_SECONDS
			);
		});

		it('slides non-rotating grant expiry so subsequent rotation near threshold keeps the grant alive past day 14', async () => {
			const { tokens } = await authorize(
				'confidential',
				'https://confidential.example.com/cb'
			);
			let current = present(tokens.refresh_token, 'confidential rt');

			// Refresh at day 11 (>= 70% of 14d -> rotates); without sliding grant, grant would die at day 14.
			at(11);
			const first = await refresh('confidential', current);
			expect(first.status).toBe(200);
			current = present(
				shaped(TokenResponse, first.data).refresh_token,
				'rotated confidential rt'
			);

			// Day 18 exceeds original 14d grant expiry; succeeds because grant slid to day 25 on day 11.
			at(18);
			const second = await refresh('confidential', current);
			expect(second.status).toBe(200);
		});

		it('enforces tightened policy limits immediately on pre-existing grants', async () => {
			const { tokens } = await authorize('native', 'http://127.0.0.1:43210/cb');
			let current = present(tokens.refresh_token, 'initial rt');

			at(10);
			const mid = await refresh('native', current);
			expect(mid.status).toBe(200);
			current = present(
				shaped(TokenResponse, mid.data).refresh_token,
				'rotated rt'
			);

			// Advance to day 20 (still alive under 90d cap) then lower maxTtlSeconds to 14 days.
			at(20);
			const updated = applySettings({
				'refreshToken.maxTtlSeconds': 14 * DAY,
				'refreshToken.idleTtlSeconds': 7 * DAY,
				'refreshToken.browserMaxTtlSeconds': 7 * DAY
			});
			expect(updated.state).toBe('applied');
			expect(ApplicationConfig['refreshToken.maxTtlSeconds']).toBe(14 * DAY);

			const refused = await refresh('native', current);
			expect(refused.status).toBe(400);
			expect(refused.error?.value).toHaveProperty('error', 'invalid_grant');
		});

		it('never extends non-offline_access session-bound grants past browser sign-out', async () => {
			const { tokens, cookie } = await authorize(
				'native',
				'http://127.0.0.1:43210/cb',
				'openid'
			);
			expect(tokens.refresh_token).toBeUndefined();
			expect(cookie).toBeTruthy();
		});

		it('ends sliding access immediately when the account is locked', async () => {
			const bucket = await getBucketStore().find(DEFAULT_BUCKET_ID);
			if (!bucket) throw new Error('missing default bucket');
			const suffix = Date.now();
			const created = await createEndUser(
				bucket,
				{ kind: 'admin' },
				{ id: `lock-${suffix}`, email: `lock-${suffix}@example.com` },
				async () => {}
			);
			const { tokens } = await authorize(
				'native',
				'http://127.0.0.1:43210/cb',
				'openid offline_access',
				created._id
			);
			let current = present(tokens.refresh_token, 'initial rt');

			at(10);
			const r1 = await refresh('native', current);
			expect(r1.status).toBe(200);
			current = present(
				shaped(TokenResponse, r1.data).refresh_token,
				'rotated rt'
			);

			at(20);
			await lockEndUser(
				bucket,
				created._id,
				{ by: 'admin-test', reason: 'operator test' },
				async () => {}
			);

			const blocked = await refresh('native', current);
			expect(blocked.status).toBe(400);
			expect(blocked.error?.value).toHaveProperty('error', 'invalid_grant');
		});
	});
});
