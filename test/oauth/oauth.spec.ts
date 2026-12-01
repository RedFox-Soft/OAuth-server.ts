import {
	describe,
	it,
	beforeAll,
	beforeEach,
	afterEach,
	expect,
	spyOn,
	mock
} from 'bun:test';

import bootstrap, {
	agent,
	type Setup,
	changeClient,
	formAgent,
	redirectParameter
} from '../test_helper.js';
import { present } from '../shape.ts';
import { OIDCContext } from 'lib/helpers/oidc_context.js';
import { eventBus, type ServerListener } from 'lib/event_bus.js';
import { configuration } from 'lib/configs/application.js';
import { AuthorizationRequest } from 'test/AuthorizationRequest.js';
import { TestAdapter } from 'test/models.js';

function getAuth(auth: AuthorizationRequest, cookie?: string) {
	return agent.auth.get({ query: auth.params, headers: { cookie } });
}

function codeFromResponse(response: Response) {
	return redirectParameter(response, 'code');
}

/**
 * @proves A plain OAuth client - no OIDC scopes - completes the code, refresh and device flows,
 * and cannot reach OIDC behaviour by naming a parameter.
 */
describe('requests without the openid scope', () => {
	let setup: Setup;
	beforeAll(async () => {
		setup = await bootstrap(import.meta.url);
	});

	beforeEach(function () {
		// consent skip: never require an interaction prompt for these flows.
		// Re-applied every test because afterEach's mock.restore() clears it.
		spyOn(OIDCContext.prototype, 'promptPending').mockReturnValue(false);
	});

	afterEach(function () {
		eventBus.removeAllListeners();
		mock.restore();
	});

	describe('openid scope gated parameters', () => {
		// Each value must be well-formed enough to clear the TypeBox query-schema
		// validation so the request actually reaches the openid-scope gate under
		// test. `claims` must be an object/ObjectString.
		// `acr_values` and `max_age` are allowed without `openid` per RFC 9470 §4.
		const gatedValues = {
			claims: { id_token: { email: null } },
			claims_locales: 'foo',
			id_token_hint: 'foo',
			nonce: 'foo'
		};
		Object.entries(gatedValues).forEach(([param, value]) => {
			it(`each OIDC-only parameter is refused on a plain OAuth request`, async function () {
				const auth = new AuthorizationRequest({
					[param]: value
				});

				const { response } = await getAuth(auth);

				expect(response.status).toBe(303);
				// notice state is not expected
				auth.validatePresence(response, [
					'error',
					'error_description',
					'state'
				]);
				auth.validateClientLocation(response);
				auth.validateError(response, 'invalid_request');
				auth.validateErrorDescription(
					response,
					`openid scope must be requested when using the ${param} parameter`
				);
			});
		});

		Object.entries<() => unknown>({
			// A value the deployment admits: a client registering any other is refused before this gate.
			// Read when the case runs: this object is built while the file is collected, before this spec's
			// bootstrap, when the settings in force are whichever spec ran last.
			default_acr_values: () => [[...configuration.acrValues][0]],
			default_max_age: () => 300,
			require_auth_time: () => true
		}).forEach(([clientProperty, value]) => {
			it(`each client-required parameter is enforced`, async function () {
				const auth = new AuthorizationRequest({ client_id: 'client' });

				const restore = await changeClient('client', {
					[clientProperty]: value()
				});

				let response;
				try {
					({ response } = await getAuth(auth));
				} finally {
					await restore();
				}

				expect(response.status).toBe(303);
				// notice state is not expected
				auth.validatePresence(response, [
					'error',
					'error_description',
					'state'
				]);
				auth.validateClientLocation(response);
				auth.validateError(response, 'invalid_request');
				auth.validateErrorDescription(
					response,
					`openid scope must be requested for clients with ${clientProperty}`
				);
			});
		});
	});

	describe('RFC 9470 step-up parameters without openid scope', () => {
		beforeEach(() => {
			/* Restore promptPending so prompt=none and login checks execute normally. */
			mock.restore();
		});

		async function loginWithAcr(acr: string) {
			const cookie = await setup.login({ scope: 'api:read' });
			TestAdapter.for('Session').syncUpdate(setup.getSessionId(), { acr });
			return cookie;
		}

		it('accepts max_age without openid scope and forces login when max_age=0', async function () {
			const cookie = await loginWithAcr(configuration.acrMap.password);
			const auth = new AuthorizationRequest({
				scope: 'api:read',
				max_age: 0,
				prompt: 'none'
			});

			const { response } = await getAuth(auth, cookie);

			expect(response.status).toBe(303);
			auth.validateError(response, 'login_required');
		});

		it('accepts acr_values without openid scope when the session satisfies it', async function () {
			const cookie = await loginWithAcr(configuration.acrMap.password);
			const auth = new AuthorizationRequest({
				scope: 'api:read',
				acr_values: configuration.acrMap.password
			});

			const { response } = await getAuth(auth, cookie);

			expect(response.status).toBe(303);
			auth.validatePresence(response, ['code', 'state']);
		});

		it('returns unmet_authentication_requirements when acr_values without openid cannot be satisfied', async function () {
			const cookie = await loginWithAcr(configuration.acrMap.password);
			const auth = new AuthorizationRequest({
				scope: 'api:read',
				acr_values: configuration.acrMap.multi_factor,
				prompt: 'none'
			});

			const { response } = await getAuth(auth, cookie);

			expect(response.status).toBe(303);
			auth.validateError(response, 'unmet_authentication_requirements');
		});
	});

	describe('response_types and flows that work when scope parameter is missing openid scope', () => {
		const scope = 'api:read';

		describe('when scope is e.g. missing openid (api:read)', () => {
			let cookie: string;
			beforeAll(async function () {
				cookie = await setup.login({
					scope: [scope, 'offline_access'].join(' ')
				});
			});

			describe('response_type=code', () => {
				it('gets a code from the authorization endpoint', async function () {
					const auth = new AuthorizationRequest({ scope });

					const spy = mock<ServerListener<'authorization_code.saved'>>();
					eventBus.on('authorization_code.saved', spy);

					const { response } = await getAuth(auth, cookie);

					expect(response.status).toBe(303);
					auth.validateClientLocation(response);
					auth.validatePresence(response, ['code', 'state']);

					expect(spy).toHaveBeenCalledTimes(1);
					expect(spy.mock.calls[0][0].payload).toHaveProperty('scope', scope);
				});

				describe('authorization code exchange', () => {
					let auth: AuthorizationRequest;
					let code: string;
					beforeEach(async function () {
						auth = new AuthorizationRequest({ scope });

						const { response } = await getAuth(auth, cookie);
						expect(response.status).toBe(303);
						auth.validateClientLocation(response);
						auth.validatePresence(response, ['code', 'state']);
						code = codeFromResponse(response);
					});

					it('gets an access token', async function () {
						const spy =
							mock<
								ServerListener<'access_token.issued' | 'access_token.saved'>
							>();
						eventBus.on('access_token.saved', spy);
						eventBus.on('access_token.issued', spy);

						const { data, status } = await auth.getToken(code);
						expect(status).toBe(200);
						expect(data).toHaveProperty('access_token');
						expect(data).not.toHaveProperty('id_token');

						expect(spy).toHaveBeenCalledTimes(1);
						expect(spy.mock.calls[0][0].payload).toHaveProperty('scope', scope);
					});

					it('gets an access token and a refresh token', async function () {
						const adapter = TestAdapter.for('AuthorizationCode');
						const jti = setup.getTokenJti(code);

						const refreshScope = `${scope} offline_access`;

						adapter.syncUpdate(jti, {
							scope: refreshScope
						});

						const spy =
							mock<
								ServerListener<
									| 'access_token.issued'
									| 'access_token.saved'
									| 'refresh_token.saved'
								>
							>();
						eventBus.on('access_token.saved', spy);
						eventBus.on('access_token.issued', spy);
						eventBus.on('refresh_token.saved', spy);

						const { data, status } = await auth.getToken(code);
						expect(status).toBe(200);
						expect(data).toHaveProperty('access_token');
						expect(data).toHaveProperty('refresh_token');
						expect(data).not.toHaveProperty('id_token');

						expect(spy).toHaveBeenCalledTimes(2);
						expect(spy.mock.calls[0][0].payload).toHaveProperty(
							'scope',
							refreshScope
						);
						expect(spy.mock.calls[1][0].payload).toHaveProperty(
							'scope',
							refreshScope
						);
					});
				});

				describe('refresh token exchange', () => {
					const refreshScope = `${scope} offline_access`;
					let rt: string;

					beforeAll(async function () {
						cookie = await setup.login({
							scope: [scope, 'offline_access'].join(' ')
						});
					});

					beforeEach(async function () {
						const auth = new AuthorizationRequest({
							scope: refreshScope,
							prompt: 'consent'
						});

						const { response } = await getAuth(auth, cookie);
						expect(response.status).toBe(303);
						auth.validateClientLocation(response);
						auth.validatePresence(response, ['code', 'state']);
						const code = codeFromResponse(response);

						const { data } = await auth.getToken(code);
						if (!data?.refresh_token)
							throw new Error('expected a refresh token');
						rt = data.refresh_token;
					});

					it('gets an access token and a refresh token', async function () {
						const spy =
							mock<
								ServerListener<
									| 'access_token.issued'
									| 'access_token.saved'
									| 'refresh_token.saved'
								>
							>();
						eventBus.on('access_token.saved', spy);
						eventBus.on('access_token.issued', spy);
						eventBus.on('refresh_token.saved', spy);

						const { data, status } = await agent.token.post({
							client_id: 'client',
							grant_type: 'refresh_token',
							refresh_token: rt
						});
						expect(status).toBe(200);
						expect(data).toHaveProperty('access_token');
						expect(data).toHaveProperty('refresh_token');
						expect(data).not.toHaveProperty('id_token');

						expect(spy).toHaveBeenCalledTimes(2);
						expect(spy.mock.calls[0][0].payload).toHaveProperty(
							'scope',
							refreshScope
						);
						expect(spy.mock.calls[1][0].payload).toHaveProperty(
							'scope',
							refreshScope
						);
					});
				});
			});

			describe('response_type=none', () => {
				it('response_type=none returns no token, only the redirect', async function () {
					const auth = new AuthorizationRequest({
						response_type: 'none',
						scope
					});

					const spy = mock<ServerListener<'authorization.success'>>();
					eventBus.on('authorization.success', spy);

					const { response } = await getAuth(auth, cookie);

					expect(response.status).toBe(303);
					auth.validateClientLocation(response);
					auth.validatePresence(response, ['state']);

					expect(spy).toHaveBeenCalledTimes(1);
					expect(spy.mock.calls[0][0].params).toHaveProperty('scope', scope);
				});
			});
		});

		describe('device flow', () => {
			beforeAll(async function () {
				await setup.login({ scope: [scope, 'offline_access'].join(' ') });
			});

			it('accepts the device authorization request', async function () {
				const spy = mock<ServerListener<'device_code.saved'>>();
				eventBus.on('device_code.saved', spy);

				const { status } = await formAgent.device.auth.post({
					client_id: 'client',
					scope
				});

				expect(status).toBe(200);
				expect(spy).toHaveBeenCalledTimes(1);
				expect(spy.mock.calls[0][0].payload.params).toHaveProperty(
					'scope',
					scope
				);
			});

			describe('urn:ietf:params:oauth:grant-type:device_code', () => {
				let jti: string;
				let code: string;
				beforeEach(async function () {
					eventBus.on('device_code.saved', (token) => {
						jti = present(token.jti, 'the device code id');
					});

					const { data, status } = await formAgent.device.auth.post({
						client_id: 'client',
						scope
					});
					if (!data?.device_code) throw new Error('expected a device code');
					expect(status).toBe(200);
					code = data.device_code;

					TestAdapter.for('DeviceCode').syncUpdate(jti, {
						scope,
						accountId: setup.getAccountId(),
						grantId: setup.getGrantId('client'),
						clientId: 'client'
					});
				});

				// SKIP: blocked by a lib bug in lib/actions/grants/device_code.ts.
				// It assigns the issued token's scope via `at.scope = ...` (and
				// `at.claims = ...`), but AccessToken has no `scope`/`claims` setter,
				// so the value lands on a throw-away instance own-property and never
				// reaches `at.payload.scope`. The authorization_code handler correctly
				// uses `at.payload.scope = ...`. The token *response* still shows the
				// scope (it falls back to `code.payload.scope`), but the persisted /
				// emitted AccessToken payload lacks it, so this assertion fails.
				// Fix: change device_code.ts lines ~152/154/155 to set
				// `at.payload.scope` / `at.payload.claims` (mirror authorization_code.ts).
				it('gets an access token', async function () {
					const spy =
						mock<
							ServerListener<'access_token.issued' | 'access_token.saved'>
						>();
					eventBus.on('access_token.saved', spy);
					eventBus.on('access_token.issued', spy);

					const { data, status } = await agent.token.post({
						client_id: 'client',
						grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
						device_code: code
					});
					expect(status).toBe(200);
					expect(data).toHaveProperty('access_token');
					expect(data).not.toHaveProperty('id_token');

					expect(spy).toHaveBeenCalledTimes(1);
					expect(spy.mock.calls[0][0].payload).toHaveProperty('scope', scope);
				});

				// SKIP: same lib bug as above (device_code.ts uses `at.scope`/
				// `code.scope` rather than `.payload.scope`); the RefreshToken is also
				// built with `scope: code.scope` where `code.scope` is undefined (no
				// getter), so the emitted refresh_token payload scope is wrong too.
				it('gets an access and a refresh_token', async function () {
					const refreshScope = `${scope} offline_access`;
					const spy =
						mock<
							ServerListener<
								| 'access_token.issued'
								| 'access_token.saved'
								| 'refresh_token.saved'
							>
						>();
					eventBus.on('access_token.saved', spy);
					eventBus.on('access_token.issued', spy);
					eventBus.on('refresh_token.saved', spy);

					TestAdapter.for('DeviceCode').syncUpdate(jti, {
						scope: refreshScope
					});

					const { data, status } = await agent.token.post({
						client_id: 'client',
						grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
						device_code: code
					});
					expect(status).toBe(200);
					expect(data).toHaveProperty('access_token');
					expect(data).toHaveProperty('refresh_token');
					expect(data).not.toHaveProperty('id_token');

					expect(spy).toHaveBeenCalledTimes(2);
					expect(spy.mock.calls[0][0].payload).toHaveProperty(
						'scope',
						refreshScope
					);
					expect(spy.mock.calls[1][0].payload).toHaveProperty(
						'scope',
						refreshScope
					);
				});
			});
		});
	});
});
