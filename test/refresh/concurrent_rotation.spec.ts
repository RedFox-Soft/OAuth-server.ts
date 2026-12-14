import {
	describe,
	it,
	beforeAll,
	beforeEach,
	afterEach,
	expect,
	mock,
	spyOn
} from 'bun:test';

import { addons } from 'lib/addon/index.js';
import bootstrap, {
	agent,
	redirectParameter,
	type Setup
} from '../test_helper.js';
import { OIDCContext } from 'lib/helpers/oidc_context.js';
import { AccessToken } from 'lib/models/access_token.js';
import { AuthorizationRequest } from 'test/AuthorizationRequest.js';
import { eventBus } from 'lib/event_bus.js';

/*
 * A rotating refresh token is single use under concurrency, not only in sequence. Rotation read the
 * token, checked it unspent, and marked it spent with an unconditional write, so several refreshes
 * arriving together — the token's holder racing whoever stole it — each rotated it into a chain of its
 * own, and the reuse rule that revokes the grant never fired because none of them was the second use.
 */

/**
 * @proves A rotating refresh token presented by several requests at once is rotated for at most one
 * of them.
 */
describe('a rotating refresh token presented concurrently', () => {
	let setup: Setup;

	beforeAll(async () => {
		setup = await bootstrap(import.meta.url, { config: 'refresh' });
	});

	beforeEach(() => {
		spyOn(OIDCContext.prototype, 'promptPending').mockReturnValue(false);
		addons.override({ rotateRefreshToken: () => true });
	});

	afterEach(() => {
		eventBus.removeAllListeners();
		mock.restore();
	});

	it('issues a new refresh token to at most one of the requests', async () => {
		const authReq = new AuthorizationRequest({
			client_id: 'client',
			scope: 'openid offline_access',
			prompt: 'consent',
			redirect_uri: 'https://client.example.com/cb'
		});
		const cookie = await setup.login({ scope: 'openid offline_access' });
		const auth = await agent.auth.get({
			query: authReq.params,
			headers: { cookie }
		});
		const { data } = await authReq.getToken(
			redirectParameter(auth.response, 'code')
		);
		const refreshToken = data?.refresh_token;
		if (!refreshToken) throw new Error('expected a refresh token');

		const results = await Promise.all(
			Array.from({ length: 5 }, () =>
				agent.token.post(
					{ refresh_token: refreshToken, grant_type: 'refresh_token' },
					{ headers: AuthorizationRequest.basicAuthHeader('client', 'secret') }
				)
			)
		);

		expect(
			results.filter(({ data }) => data?.refresh_token).length
		).toBeLessThanOrEqual(1);
	});

	it('leaves zero usable access or refresh tokens when reuse revocation completes before winner token persistence', async () => {
		const authReq = new AuthorizationRequest({
			client_id: 'client',
			scope: 'openid offline_access',
			prompt: 'consent',
			redirect_uri: 'https://client.example.com/cb'
		});
		const cookie = await setup.login({ scope: 'openid offline_access' });
		const auth = await agent.auth.get({
			query: authReq.params,
			headers: { cookie }
		});
		const { data } = await authReq.getToken(
			redirectParameter(auth.response, 'code')
		);
		const refreshToken = data?.refresh_token;
		if (!refreshToken) throw new Error('expected a refresh token');

		let revokeCount = 0;
		eventBus.on('grant.revoked', () => {
			revokeCount += 1;
		});

		// Force the consumption winner to pause right before saving AccessToken so the racing reuse
		// detector completes `revokeReused` first.
		const origSave = AccessToken.prototype.save;
		let pausedOnce = false;
		spyOn(AccessToken.prototype, 'save').mockImplementation(async function (
			this: AccessToken
		) {
			if (!pausedOnce) {
				pausedOnce = true;
				await new Promise((resolve) => setTimeout(resolve, 25));
			}
			return origSave.call(this);
		});

		const [first, second] = await Promise.all([
			agent.token.post(
				{ refresh_token: refreshToken, grant_type: 'refresh_token' },
				{ headers: AuthorizationRequest.basicAuthHeader('client', 'secret') }
			),
			new Promise<Awaited<ReturnType<typeof agent.token.post>>>((resolve) =>
				setTimeout(
					() =>
						resolve(
							agent.token.post(
								{ refresh_token: refreshToken, grant_type: 'refresh_token' },
								{
									headers: AuthorizationRequest.basicAuthHeader(
										'client',
										'secret'
									)
								}
							)
						),
					5
				)
			)
		]);

		expect(revokeCount).toBe(1);
		for (const res of [first, second]) {
			if (res.data?.access_token) {
				const me = await agent.userinfo.get({
					headers: { authorization: `Bearer ${res.data.access_token}` }
				});
				expect(me.status).toBe(401);
			}
			if (res.data?.refresh_token) {
				const next = await agent.token.post(
					{
						refresh_token: res.data.refresh_token,
						grant_type: 'refresh_token'
					},
					{
						headers: AuthorizationRequest.basicAuthHeader('client', 'secret')
					}
				);
				expect(next.status).toBe(400);
				expect(next.error?.value).toHaveProperty('error', 'invalid_grant');
			}
		}
	});
});
