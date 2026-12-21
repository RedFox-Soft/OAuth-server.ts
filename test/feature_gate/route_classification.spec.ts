import { describe, it, expect } from 'bun:test';

import { elysia } from '../../lib/index.ts';
import { ApplicationConfig } from '../../lib/configs/application.ts';
import {
	alwaysAvailablePrefixes,
	alwaysAvailableRoutes,
	bucketScopedPaths,
	classifyRoutePattern,
	corsClassForPattern,
	corsMethodsForPath,
	corsRoutes,
	gatedRoutes,
	rateClassForPattern,
	rateClassForRequest,
	rateRoutes
} from '../../lib/consts/route_classification.ts';

// The two-way drift guard. Behavioural specs prove the 15 known gated endpoints refuse correctly;
// only this one can catch endpoint number 16 being mounted with no classification at all, which is
// the failure mode the whole feature exists to prevent.
/**
 * @proves Every mounted route is classified exactly once for gating, cross-origin readability
 * and rate limiting, with nothing declared that the server does not serve.
 */
/*
 * The expected sets below are written out for the bare addresses, which is what makes them an
 * independent statement of intent rather than a copy of the implementation. A bucket's endpoints are
 * the same endpoints at a different address, so their expected classification is *derived* by the same
 * rule the implementation uses — asserting the rule, rather than re-typing twenty entries whose only
 * content is that they follow it.
 */
function alsoBeneathBucket(keys: readonly string[]): string[] {
	const scoped = keys.filter((key) => {
		const path = key.slice(key.indexOf(' ') + 1);
		/* A path that already names a bucket is the RFC 8414 inserted form, written out below rather
		 * than derived — prefixing it again would invent an address nothing serves. */
		if (path.includes(':bucket')) return false;
		return bucketScopedPaths.some(
			(base) => path === base || path.startsWith(`${base}/`)
		);
	});
	return [
		...keys,
		...scoped.map((key) => {
			const space = key.indexOf(' ');
			return `${key.slice(0, space)} /:bucket${key.slice(space + 1)}`;
		})
	];
}

describe('route classification', () => {
	const mounted = elysia.routes.map((route) => ({
		method: route.method,
		path: route.path
	}));

	const key = (r: { method: string; path: string }) => `${r.method} ${r.path}`;

	it('classifies every mounted route exactly once', () => {
		const unclassified = mounted
			.filter(
				(route) => classifyRoutePattern(route.method, route.path) === undefined
			)
			.map(key);

		expect(unclassified).toEqual([]);
	});

	it('declares no entry for a route the server does not serve', () => {
		const mountedKeys = new Set(mounted.map(key));

		const declared = [
			...gatedRoutes.map((r) => key(r)),
			...alwaysAvailableRoutes.map((r) => key(r))
		];

		const stale = declared.filter((k) => !mountedKeys.has(k));

		expect(stale).toEqual([]);
	});

	it('declares each route pattern only once across both classifications', () => {
		const declared = [
			...gatedRoutes.map((r) => key(r)),
			...alwaysAvailableRoutes.map((r) => key(r))
		];

		expect(declared.length).toBe(new Set(declared).size);
	});

	// A flag that is absent from ApplicationConfig reads `undefined`, which is falsy — so a typo
	// here would silently refuse a working endpoint forever rather than failing loudly.
	it('governs every gated route with a flag that exists on ApplicationConfig', () => {
		const unknown = gatedRoutes
			.filter((route) => !(route.flag in ApplicationConfig))
			.map((route) => `${key(route)} -> ${route.flag}`);

		expect(unknown).toEqual([]);
	});

	// The CORS mirror of the checks above. A route that is readable cross-origin by accident is the
	// failure this half exists to prevent, so the enumerated set is pinned exactly rather than merely
	// checked for staleness.
	describe('CORS classification', () => {
		const CORS_ENABLED = [
			'GET /.well-known/openid-configuration',
			'GET /.well-known/oauth-authorization-server',
			/*
			 * RFC 8414 §3 puts the well-known segment *before* the issuer's path, so these two cannot be
			 * produced by prefixing and are the one pair written out. Same reasoning as the bare
			 * documents above: a browser client discovering a deployment it was not built against reaches
			 * them first of all.
			 */
			'GET /.well-known/openid-configuration/:bucket',
			'GET /.well-known/oauth-authorization-server/:bucket',
			'GET /jwks',
			'POST /token',
			'GET /userinfo',
			'POST /userinfo',
			'POST /token/revocation',
			'POST /par',
			'POST /device/auth'
		];

		it('declares no entry for a route the server does not serve', () => {
			const mountedKeys = new Set(mounted.map(key));

			const stale = corsRoutes
				.map((r) => key(r))
				.filter((k) => !mountedKeys.has(k));

			expect(stale).toEqual([]);
		});

		it('declares each route pattern only once', () => {
			const declared = corsRoutes.map((r) => key(r));

			expect(declared.length).toBe(new Set(declared).size);
		});

		it('exposes exactly the routes a browser may read cross-origin, and no others', () => {
			const enabled = mounted
				.filter(
					(route) => corsClassForPattern(route.method, route.path) !== 'none'
				)
				.map(key);

			expect(enabled.sort()).toEqual(alsoBeneathBucket(CORS_ENABLED).sort());
		});

		it('classifies every other mounted route as none', () => {
			const enabled = new Set(alsoBeneathBucket(CORS_ENABLED));

			const leaked = mounted
				.filter((route) => !enabled.has(key(route)))
				.filter(
					(route) => corsClassForPattern(route.method, route.path) !== 'none'
				)
				.map(key);

			expect(leaked).toEqual([]);
		});

		// Preflight advertises Access-Control-Allow-Methods from this derivation, so a path that
		// serves two methods must report both or a browser will refuse the one it omitted.
		it('derives served methods from the same table', () => {
			expect(corsMethodsForPath('/userinfo').sort()).toEqual(['GET', 'POST']);
			expect(corsMethodsForPath('/token')).toEqual(['POST']);
			expect(corsMethodsForPath('/auth')).toEqual([]);
		});
	});

	/*
	 * The rate-limit mirror of the two above. Unlike the feature gate, an unclassified route here is not
	 * an error — it falls to `ordinary` and is still limited, because defaulting to unlimited would make
	 * forgetting this table equivalent to opting out of protection.
	 *
	 * That default is exactly why the three enumerated classes are pinned as exact sets rather than merely
	 * checked for staleness. The failure this half exists to catch is a new expensive endpoint being
	 * mounted and landing in `ordinary` unnoticed, or a cheap one being widened to `public` — neither of
	 * which any behavioural spec would report, because both still answer correctly.
	 */
	describe('rate limit classification', () => {
		// Unauthenticated, or expensive, or both: everything an attacker can make the server do real work
		// for without first proving anything.
		const STRICT = [
			'POST /token',
			'GET /auth',
			'POST /auth',
			'POST /par',
			'POST /reg',
			'POST /backchannel',
			'POST /device/auth',
			'GET /device',
			'POST /device',
			'POST /ui/:uid/login',
			'POST /ui/:uid/verification/resend',
			'POST /ui/:uid/registration',
			'POST /ui/:uid/forgot-password',
			'POST /ui/:uid/totp',
			'POST /ui/:uid/totp/enroll',
			// The passkey door (specs/139): verifies a signature.
			'POST /ui/:uid/passkey',
			// Pre-account passkey registration & self-service recovery (specs/145): unauthenticated mail/code/WebAuthn writes.
			'POST /ui/:uid/registration/passkey',
			'POST /ui/:uid/registration/passkey/code',
			'POST /ui/:uid/registration/passkey/create',
			'POST /ui/:uid/passkey-recovery',
			'POST /ui/:uid/passkey-recovery/totp',
			'POST /ui/:uid/passkey-recovery/create',
			'POST /verify-email',
			'POST /verify-email/code',
			'POST /verify-email/resend',
			'POST /reset-password',
			// A person's own two-step verification (specs/126): it mails a link and checks a code, and the
			// "This wasn't me" link removes a factor without a session.
			'POST /account/security',
			'POST /account/security/disown',
			// "This wasn't me" about an added passkey (specs/139): removes passkeys and sweeps the account without a session.
			'POST /account/security/passkey-disown',
			// Standalone administrator-sent passkey enrollment link (specs/145): unauthenticated TOTP/WebAuthn write.
			'POST /account/passkey-setup',
			// Signing out everywhere from Recent sign-ins (specs/135): it sweeps the account and may mail a reset.
			'POST /account/sign-ins',
			// "This wasn't me" from an email about a new sign-in (specs/138): it sweeps the account without a session.
			'POST /account/not-me',
			// Unauthenticated by construction — one is how the first super-admin comes to exist, the other
			// is how somebody invited into a group accepts. Both perform an account write.
			'POST /admin/api/setup',
			// Setup's confirmation that the keyring was stored: unauthenticated for the same reason (specs/116).
			'POST /admin/api/setup/keyring-confirmation',
			'POST /admin/api/invitations/accept'
		];

		// Cheap, public, and read by every client before it knows anything else about the deployment.
		const PUBLIC = [
			'GET /.well-known/openid-configuration',
			'GET /.well-known/oauth-authorization-server',
			/* Written out for the reason given on the CORS set: the inserted form is not a prefix. */
			'GET /.well-known/openid-configuration/:bucket',
			'GET /.well-known/oauth-authorization-server/:bucket',
			'GET /.well-known/oauth-protected-resource/mcp',
			'GET /.well-known/oauth-protected-resource/scim/v2',
			'GET /.well-known/oauth-protected-resource/:bucket/scim/v2',
			'GET /.well-known/security.txt',
			'GET /jwks',
			'GET /public',
			'GET /public/*',
			/*
			 * Readiness is metered where liveness is not, and the difference is the whole reason the two
			 * are separate routes: this one reaches storage, and an unmetered route that reaches storage
			 * is an unauthenticated amplifier onto the datastore.
			 */
			'GET /ready',
			/* An API's protected-resource metadata the project serves (specs/123 R5): unauthenticated and reaching storage. */
			'GET /verify/api/:checkId/metadata'
		];

		// The platform probes this every 30s. A refused health check takes the machine out of the proxy.
		// Exempt only because it touches nothing — see `GET /ready` above, which does and is not.
		//
		// SCIM is exempt from the per-origin limiter for the opposite reason: not because it is unmetered,
		// but because it is metered per connection inside its own plugin (IPSIE AL SCIM §4.3 asks for 25
		// requests a second per tenant; the ordinary class gives five per address).
		const EXEMPT = [
			'GET /health',
			...alsoBeneathBucket([
				'GET /scim/v2/ServiceProviderConfig',
				'GET /scim/v2/ResourceTypes',
				'GET /scim/v2/ResourceTypes/:resourceTypeId',
				'GET /scim/v2/Schemas',
				'GET /scim/v2/Schemas/:schemaId',
				'GET /scim/v2/Users',
				'POST /scim/v2/Users',
				'GET /scim/v2/Users/:userId',
				'PUT /scim/v2/Users/:userId',
				'PATCH /scim/v2/Users/:userId',
				'DELETE /scim/v2/Users/:userId',
				'GET /scim/v2/Groups',
				'POST /scim/v2/Groups',
				'GET /scim/v2/Groups/:groupId',
				'PUT /scim/v2/Groups/:groupId',
				'PATCH /scim/v2/Groups/:groupId',
				'DELETE /scim/v2/Groups/:groupId',
				/* Limited per app inside its plugin (specs/122 R3): one proxy's address carries a whole office. */
				'ALL /verify/:appId',
				/* The same for an API whose tokens the proxy checks, per API (specs/123 R11). */
				'ALL /verify/api/:checkId'
			])
		];

		it('declares no entry for a route the server does not serve', () => {
			const mountedKeys = new Set(mounted.map(key));

			const stale = rateRoutes
				.map((r) => key(r))
				.filter((k) => !mountedKeys.has(k));

			expect(stale).toEqual([]);
		});

		it('declares each route pattern only once', () => {
			const declared = rateRoutes.map((r) => key(r));

			expect(declared.length).toBe(new Set(declared).size);
		});

		it('applies the strict allowance to exactly the expensive unauthenticated surface', () => {
			const strict = mounted
				.filter(
					(route) => rateClassForPattern(route.method, route.path) === 'strict'
				)
				.map(key);

			expect(strict.sort()).toEqual(alsoBeneathBucket(STRICT).sort());
		});

		it('applies the loose allowance to exactly the cheap public surface', () => {
			const loose = mounted
				.filter(
					(route) => rateClassForPattern(route.method, route.path) === 'public'
				)
				.map(key);

			expect(loose.sort()).toEqual(alsoBeneathBucket(PUBLIC).sort());
		});

		it('exempts exactly the liveness probe', () => {
			const exempt = mounted
				.filter(
					(route) => rateClassForPattern(route.method, route.path) === 'exempt'
				)
				.map(key);

			expect(exempt.sort()).toEqual([...EXEMPT].sort());
		});

		it('classifies every other mounted route as ordinary', () => {
			const enumerated = new Set([
				...alsoBeneathBucket(STRICT),
				...alsoBeneathBucket(PUBLIC),
				...EXEMPT
			]);

			const misfiled = mounted
				.filter((route) => !enumerated.has(key(route)))
				.filter(
					(route) =>
						rateClassForPattern(route.method, route.path) !== 'ordinary'
				)
				.map(key);

			expect(misfiled).toEqual([]);
		});

		/*
		 * The request-level resolver, which the pattern-level one above cannot stand in for: a request
		 * arrives as `/public/app.js`, not as the `/public/*` pattern, and preflights never reach the
		 * route table at all.
		 */
		describe('resolving an incoming request', () => {
			it('reads a static asset path through the prefix rather than the pattern', () => {
				expect(rateClassForRequest('GET', '/public/admin.js')).toBe('public');
				expect(rateClassForRequest('GET', '/public/nested/app.css')).toBe(
					'public'
				);
			});

			it('matches a :param pattern segment-wise', () => {
				expect(rateClassForRequest('POST', '/ui/abc123/login')).toBe('strict');
				expect(rateClassForRequest('GET', '/ui/abc123/consent')).toBe(
					'ordinary'
				);
			});

			// A preflight is answered before routing and costs almost nothing. Charging it to the strict
			// class would halve a browser client's real allowance and refuse it for requests it never sent.
			it('treats every preflight as public, whatever it is preflighting', () => {
				expect(rateClassForRequest('OPTIONS', '/token')).toBe('public');
				expect(rateClassForRequest('OPTIONS', '/ui/abc123/login')).toBe(
					'public'
				);
				expect(rateClassForRequest('OPTIONS', '/anything-at-all')).toBe(
					'public'
				);
			});

			it('falls back to ordinary for a path no entry names', () => {
				expect(rateClassForRequest('GET', '/_not_a_mounted_route')).toBe(
					'ordinary'
				);
			});

			it('does not let a prefix entry swallow a deeper unrelated path', () => {
				expect(rateClassForRequest('GET', '/publicity')).toBe('ordinary');
			});
		});
	});

	/*
	 * Every mounted route is accounted for by at least one mechanism, and no mechanism names a route that is
	 * not mounted.
	 *
	 * Compared as a union rather than as a sum of the three sizes, which is what this asserted until the
	 * federated sign-in arrived. A sum assumes the three are disjoint, and they are not: the federation legs
	 * are gated *and* sit under the always-available `/ui` prefix, which is legitimate — gatedRoutes is
	 * consulted first, so the gate wins — and made the arithmetic overcount by exactly those two routes.
	 * The union form still fails on an unclassified route, which is the failure this test exists for, and it
	 * additionally fails on a declared route the server does not serve.
	 */
	it('covers the whole mounted surface between gated, individual and prefix entries', () => {
		const prefixed = mounted.filter((route) =>
			alwaysAvailablePrefixes.some(
				(prefix) => route.path === prefix || route.path.startsWith(`${prefix}/`)
			)
		);

		const classified = new Set([
			...gatedRoutes.map(key),
			...alwaysAvailableRoutes.map(key),
			...prefixed.map(key)
		]);
		const mountedKeys = new Set(mounted.map(key));

		expect([...mountedKeys].filter((k) => !classified.has(k))).toEqual([]);
		expect([...classified].filter((k) => !mountedKeys.has(k))).toEqual([]);
	});
});
