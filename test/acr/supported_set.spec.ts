import { describe, it, expect, beforeAll } from 'bun:test';
import bootstrap, { agent } from '../test_helper.ts';
import { elysia } from 'lib/index.ts';
import { configuration } from 'lib/configs/application.js';
import { ACR_DISTINCTIONS, RESERVED_ACR_VALUE } from 'lib/consts/acr.ts';
import { Type } from '@sinclair/typebox';
import { shaped } from 'test/shape.ts';

/*
 * Every mounted way of finishing a sign-in, and whether completing it records an authentication
 * context — and the authentication methods — on the session. Declared here and checked against the
 * routes the constructed application actually mounts, so the defect this closes is the sign-in path
 * somebody adds later and forgets to give a context or methods — which no example-based case can
 * close, because the defect is the path nobody thought of.
 */
const SIGN_IN_ROUTES: Record<
	string,
	'records a context and methods' | 'records a context only' | 'records none'
> = {
	'POST /ui/:uid/login': 'records a context and methods',
	'POST /ui/:uid/totp': 'records a context and methods',
	'POST /ui/:uid/totp/enroll': 'records a context and methods',
	// The passkey door (specs/139): the multi-factor context with the passkey's own methods.
	'POST /ui/:uid/passkey': 'records a context and methods',
	// This server observed no method of its own; it does not repeat the upstream provider's.
	'GET /ui/:uid/federation/complete': 'records a context only',
	// Stages a pending sign-in and hands off; it writes no login result of its own.
	'POST /ui/:uid/registration': 'records none',
	// Neither finishes an authentication: one records consent, the other abandons the request.
	'POST /ui/:uid/consent': 'records none',
	'POST /ui/:uid/abort': 'records none',
	// Renders a form or starts a redirect. Nothing is authenticated until one of the above is posted.
	'GET /ui/:uid/login': 'records none',
	'GET /ui/:uid/totp': 'records none',
	'GET /ui/:uid/totp/enroll': 'records none',
	// The mailed link after an administrator's removal (specs/126): it offers a secret, and signs nobody in.
	'GET /ui/:uid/totp/enroll/link': 'records none',
	'GET /ui/:uid/registration': 'records none',
	'GET /ui/:uid/consent': 'records none',
	'GET /ui/:uid/federation/:providerId/start': 'records none',
	// The passkey offer after a password sign-in (specs/141): it follows a finished sign-in and writes no login of its own.
	'GET /ui/:uid/passkey-offer': 'records none',
	'POST /ui/:uid/passkey-offer': 'records none',
	// Pre-account passkey registration (specs/145): only /create finishes sign-in with phishing_resistant + passkey methods.
	'GET /ui/:uid/registration/passkey': 'records none',
	'POST /ui/:uid/registration/passkey': 'records none',
	'GET /ui/:uid/registration/passkey/verify': 'records none',
	'POST /ui/:uid/registration/passkey/code': 'records none',
	'GET /ui/:uid/registration/passkey/create': 'records none',
	'POST /ui/:uid/registration/passkey/create': 'records a context and methods',
	// Self-service passkey recovery (specs/145): never auto-signs-in; returns a link to /login instead.
	'GET /ui/:uid/passkey-recovery': 'records none',
	'POST /ui/:uid/passkey-recovery': 'records none',
	'GET /ui/:uid/passkey-recovery/verify': 'records none',
	'POST /ui/:uid/passkey-recovery/totp': 'records none',
	'GET /ui/:uid/passkey-recovery/create': 'records none',
	'POST /ui/:uid/passkey-recovery/create': 'records none',
	// Adaptive MFA step-up (specs/155): POST email-otp and POST step-up-passkey finish sign-in with context and methods.
	'GET /ui/:uid/email-otp': 'records none',
	'POST /ui/:uid/email-otp': 'records a context and methods',
	'POST /ui/:uid/email-otp/resend': 'records none',
	'GET /ui/:uid/step-up-passkey': 'records none',
	'POST /ui/:uid/step-up-passkey': 'records a context and methods'
};

/**
 * @proves Every authentication context the server advertises is one it can actually produce, and
 * every mounted way of signing in is accounted for as recording one or deliberately not.
 */
describe('what the server says it can report', () => {
	let advertised: string[];

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'acr' });
		const { data } = await agent['.well-known']['openid-configuration'].get();
		advertised = shaped(
			Type.Object({ acr_values_supported: Type.Array(Type.String()) }),
			data
		).acr_values_supported;
	});

	it('advertises a set that is not empty', () => {
		// Without this, every for-every below would pass vacuously.
		expect(advertised.length).toBeGreaterThan(0);
	});

	it('advertises only contexts some sign-in can produce', () => {
		const producible = new Set(Object.values(configuration.acrMap));

		for (const value of advertised) {
			expect(producible.has(value), value).toBe(true);
		}
	});

	/*
	 * The default project here accepts no passkeys, the only sign-in reaching the phishing-resistant context, so that
	 * one is produced nowhere at this issuer (specs/142; per project in test/passkeys/discovery.spec.ts).
	 */
	it('advertises every context some sign-in can produce', () => {
		for (const distinction of ACR_DISTINCTIONS) {
			if (distinction === 'phishing_resistant') continue;
			expect(advertised, distinction).toContain(
				configuration.acrMap[distinction]
			);
		}
		expect(advertised).not.toContain(configuration.acrMap.phishing_resistant);
	});

	it('advertises no context carrying the reserved level-zero meaning', () => {
		expect(advertised).not.toContain(RESERVED_ACR_VALUE);
	});

	it('accounts for every mounted way of signing in', () => {
		const mounted = elysia.routes
			.map((route) => `${route.method} ${route.path}`)
			.filter((key) => /^(POST|GET) \/ui\/:uid\//.test(key))
			.filter(isCandidate);

		expect(mounted.length).toBeGreaterThan(0);
		// Listed together, so adding a route names every gap at once rather than one per run.
		expect(mounted.filter((key) => !(key in SIGN_IN_ROUTES))).toEqual([]);
	});
});

/*
 * The interaction surface also serves pages and notices; only the routes that can conclude an
 * authentication are in scope. A new one lands here and fails the guard above until it is
 * classified.
 */
function isCandidate(key: string) {
	return /(login|totp|passkey|email-otp|federation|registration|consent|abort)/.test(
		key
	);
}
