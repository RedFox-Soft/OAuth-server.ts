import type { ApplicationConfigType } from 'lib/configs/application.js';
import { routeNames } from './param_list.js';
import {
	BEHIND_PROXY_CHECK_BASE,
	BEHIND_PROXY_CHECK_ROUTE,
	BEHIND_PROXY_API_CHECK_ROUTE,
	BEHIND_PROXY_API_METADATA_ROUTE
} from './behind_proxy.js';
import {
	SCIM_BASE_PATH,
	SCIM_METADATA_BUCKET_ROUTE,
	SCIM_METADATA_ROUTE,
	SCIM_ROUTES
} from './scim.js';

export type FeatureFlagKey = keyof ApplicationConfigType;

export interface GatedRoute {
	readonly method: string;
	readonly path: string;
	readonly flag: FeatureFlagKey;
}

export interface AlwaysAvailableRoute {
	readonly method: string;
	readonly path: string;
}

const clientConfiguration = `${routeNames.registration}/:clientId`;

/*
 * Paths are written in Elysia's declaration form so they compare directly against `elysia.routes`,
 * which is what lets the drift guard verify this table in both directions. Sourced from
 * `routeNames` wherever one exists so a path rename lands in a single place.
 *
 * Matching is exact on (method, path) — never a prefix test. `POST /token` is always available
 * while `POST /token/introspect` and `POST /token/revocation` are gated, so a `startsWith('/token')`
 * would take down every grant flow. The same trap sits under `/device` and `/reg`.
 */

/*
 * Every route a named bucket serves beneath its address, classified exactly as its bare counterpart.
 *
 * Derived rather than listed. The rule is "a bucket's endpoints are the server's endpoints, at a
 * different address" — and a second hand-written table would state that rule in a form that can
 * disagree with the first. It would also have to be remembered: the four guards over this file all
 * enumerate the *mounted* route table, so a prefixed route nobody classified fails them, and the
 * obvious repair is to paste twenty more entries rather than to notice they are all the same entry.
 *
 * `/.well-known/…/:bucket` is the odd one out and is written out below, because RFC 8414 inserts the
 * well-known segment before the issuer's path instead of appending it — that shape cannot be derived
 * by prefixing.
 */
const BUCKET_PREFIX = '/:bucket';

/* Matches a scoped endpoint and anything beneath it — `/reg` scopes `/reg/:clientId` too, because an
 * endpoint's sub-resources live at the same address it does. */
function isBucketScoped(path: string, scoped: readonly string[]): boolean {
	return scoped.some((base) => path === base || path.startsWith(`${base}/`));
}

function beneathBucket<T extends { path: string }>(
	routes: readonly T[],
	paths: readonly string[]
): T[] {
	return routes
		.filter((route) => isBucketScoped(route.path, paths))
		.map((route) => ({ ...route, path: `${BUCKET_PREFIX}${route.path}` }));
}

/* The endpoints mounted beneath a bucket's address in lib/index.ts. Kept here so the classification
 * and the mounting can be read against each other; nothing derives one from the other, because the
 * mounting needs plugin instances and this needs paths. */
export const bucketScopedPaths: readonly string[] = [
	routeNames.jwks,
	routeNames.authorization,
	routeNames.token,
	routeNames.userinfo,
	routeNames.introspect,
	routeNames.revocation,
	routeNames.pushed_authorization_request,
	routeNames.device_authorization,
	routeNames.backchannel_authentication,
	routeNames.registration,
	routeNames.end_session,
	routeNames.end_session_confirm,
	'/.well-known/openid-configuration',
	'/.well-known/oauth-authorization-server',
	'/federation/callback',
	routeNames.federation_backchannel_logout,
	routeNames.code_verification,
	routeNames.global_token_revocation,
	SCIM_BASE_PATH,
	routeNames.account_apps,
	routeNames.account_apps_callback,
	routeNames.account_services,
	routeNames.account_services_callback,
	routeNames.account_services_link,
	routeNames.account_security,
	routeNames.account_security_link,
	routeNames.account_security_disown,
	routeNames.account_passkey_disown,
	routeNames.account_passkey_confirm,
	routeNames.account_passkey_setup,
	routeNames.account_sign_ins,
	routeNames.account_not_me,
	BEHIND_PROXY_CHECK_BASE
];

/* RFC 8414 §3 places the well-known segment before the issuer's path, so these two cannot be produced
 * by prefixing and are named. */
const INSERTED_METADATA_PATHS = [
	'/.well-known/openid-configuration/:bucket',
	'/.well-known/oauth-authorization-server/:bucket'
];

const bareGatedRoutes: readonly GatedRoute[] = [
	{
		method: 'POST',
		path: routeNames.pushed_authorization_request,
		flag: 'par.enabled'
	},
	{
		method: 'POST',
		path: routeNames.introspect,
		flag: 'introspection.enabled'
	},
	{ method: 'POST', path: routeNames.revocation, flag: 'revocation.enabled' },
	{
		method: 'POST',
		path: routeNames.registration,
		flag: 'registration.enabled'
	},
	// Reading one's own registration follows `registration`, not `registrationManagement`: the
	// registration response hands the client this URI, so refusing the read while registration is
	// on would break the capability that issued it. Management adds only the mutating methods.
	{ method: 'GET', path: clientConfiguration, flag: 'registration.enabled' },
	{
		method: 'PUT',
		path: clientConfiguration,
		flag: 'registrationManagement.enabled'
	},
	{
		method: 'DELETE',
		path: clientConfiguration,
		flag: 'registrationManagement.enabled'
	},
	{
		method: 'GET',
		path: routeNames.end_session,
		flag: 'rpInitiatedLogout.enabled'
	},
	{
		method: 'POST',
		path: routeNames.end_session,
		flag: 'rpInitiatedLogout.enabled'
	},
	{
		method: 'POST',
		path: routeNames.end_session_confirm,
		flag: 'rpInitiatedLogout.enabled'
	},
	{ method: 'GET', path: routeNames.userinfo, flag: 'userinfo.enabled' },
	{ method: 'POST', path: routeNames.userinfo, flag: 'userinfo.enabled' },
	{
		method: 'POST',
		path: routeNames.device_authorization,
		flag: 'deviceFlow.enabled'
	},
	{
		method: 'GET',
		path: routeNames.code_verification,
		flag: 'deviceFlow.enabled'
	},
	{
		method: 'POST',
		path: routeNames.code_verification,
		flag: 'deviceFlow.enabled'
	},
	{
		method: 'POST',
		path: routeNames.backchannel_authentication,
		flag: 'ciba.enabled'
	},

	/*
	 * The administrative MCP control plane, and the only gated routes whose subject is the admin plane
	 * rather than the OAuth surface.
	 *
	 * `/mcp` is gated rather than listed as always-available because the capability it exposes is
	 * administrative authority for an AI agent, and a deployment that has not switched it on must not
	 * serve it at all. Its metadata document is gated with it: RFC 9728 metadata describing an endpoint
	 * that is not served would advertise a resource a client then cannot reach, and leaving the document
	 * up while the endpoint is down is exactly the one-response fingerprint featureGate exists to avoid.
	 *
	 * Note these sit outside `/admin`, which is an alwaysAvailablePrefixes entry — the console itself is
	 * unconditional, and that asymmetry is deliberate: switching MCP off must not take the console with
	 * it (FR-030, FR-036).
	 */
	{ method: 'POST', path: routeNames.mcp, flag: 'mcp.enabled' },
	{ method: 'GET', path: routeNames.mcp, flag: 'mcp.enabled' },
	{ method: 'GET', path: routeNames.mcp_metadata, flag: 'mcp.enabled' },
	/*
	 * The three end-user legs of a federated sign-in — and the first gated routes to sit under `/ui`.
	 *
	 * That works because this table is consulted *before* alwaysAvailablePrefixes in both consumers
	 * (classifyRoutePattern and gatedFlagForRequest below). The prefix's comment — that the interaction
	 * surface is unconditional because a locked-out user cannot be asked to wait for a toggle — survives
	 * intact: with this flag off there is no provider button and nothing a user could have started, so these
	 * are paths that do not exist rather than paths closed mid-flow.
	 *
	 * The routes that *configure* providers are deliberately not here. They stay classified by the `/admin`
	 * prefix, so a provider can be prepared before the capability is switched on — and, the case that
	 * decides it, can still be deleted by a deployment that has just switched it off.
	 */
	{
		method: 'GET',
		path: '/ui/:uid/federation/:providerId/start',
		flag: 'federation.enabled'
	},
	{
		method: 'GET',
		path: '/ui/:uid/federation/complete',
		flag: 'federation.enabled'
	},
	{
		method: 'GET',
		path: '/federation/callback',
		flag: 'federation.enabled'
	},
	/*
	 * The same path by a second method, because one recognised provider requires the return to be posted
	 * and refuses the authorization request otherwise. Gated identically — with the flag off there is no
	 * provider button and nothing a user could have started, so this is a path that does not exist rather
	 * than one closed mid-flow.
	 */
	{
		method: 'POST',
		path: '/federation/callback',
		flag: 'federation.enabled'
	},
	{
		method: 'POST',
		path: routeNames.global_token_revocation,
		flag: 'globalTokenRevocation.enabled'
	},
	/*
	 * Inbound back-channel logout (specs/073) is gated with the rest of federation rather than by a flag of
	 * its own: with federation off there are no providers and nothing signed in through one, and Back-Channel
	 * Logout 1.0 is a final specification, so there is no deviation to isolate. The per-provider option is
	 * the opt-in.
	 */
	{
		method: 'POST',
		path: routeNames.federation_backchannel_logout,
		flag: 'federation.enabled'
	},
	/*
	 * SCIM provisioning, and its metadata document with it for the reason `/mcp`'s is: metadata describing
	 * an endpoint that is not served advertises a resource a client then cannot reach. The routes that
	 * *manage* connections stay under the `/admin` prefix, ungated, so a connection can be prepared before
	 * the capability is on and removed after it is switched off — federation's arrangement.
	 */
	...SCIM_ROUTES.map(({ method, path }) => ({
		method,
		path,
		flag: 'scim.enabled' as const
	})),
	{ method: 'GET', path: SCIM_METADATA_ROUTE, flag: 'scim.enabled' }

	/*
	 * The error store's read surface is deliberately NOT here, though `errorStore.enabled` exists and it
	 * would be mechanically possible: gatedFlagForRequest consults only this table, so an exact `/admin`
	 * entry would win over the alwaysAvailablePrefixes entry.
	 *
	 * It must not, because the admin operation set is invariant under capability switches — the policy
	 * this table's `/admin` prefix encodes and `test/mcp/capability_invariance.spec.ts` enforces. Gating
	 * an admin path also splits the console from the agent surface, which re-dispatches into the same
	 * routes without this plugin: the console would see 404 while the agent saw 403 for the same call.
	 *
	 * So the capability is expressed in the payload instead. The route answers, and says whether
	 * recording is on — which is what keeps "nothing is being recorded" distinguishable from "nothing has
	 * failed" without hiding the endpoint.
	 */
];

/* A capability switched off must take the bucket's copy of an endpoint with it, or a named bucket
 * would keep serving something the instance turned off. Derived, like the tables below. */
export const gatedRoutes: readonly GatedRoute[] = [
	...bareGatedRoutes,
	...beneathBucket(bareGatedRoutes, bucketScopedPaths),
	/* RFC 9728 §3.1 inserts the well-known segment before the bucket's path, so this one is named. */
	{ method: 'GET', path: SCIM_METADATA_BUCKET_ROUTE, flag: 'scim.enabled' }
];

/*
 * Unconditional by design. Enumerated rather than defaulted, so mounting a new protocol endpoint is
 * a deliberate choice between gating it and listing it here — and forgetting to choose fails the
 * drift guard instead of shipping an ungated endpoint.
 */
const bareAlwaysAvailableRoutes: readonly AlwaysAvailableRoute[] = [
	{ method: 'GET', path: '/health' },
	/*
	 * Unconditional for the same reason liveness is: an orchestrator cannot be asked to know which
	 * optional capabilities a deployment switched on before it can find out whether to route to it.
	 */
	{ method: 'GET', path: '/ready' },
	// RFC 9116 disclosure contact. Unconditional for the same reason discovery is: a researcher who
	// has found something must be able to read where to send it whatever the deployment has switched on.
	{ method: 'GET', path: '/.well-known/security.txt' },
	{ method: 'GET', path: '/.well-known/openid-configuration' },
	// RFC 8414 §5 anticipates a server publishing both metadata documents. Unconditional for the
	// reason discovery is: a plain OAuth client cannot determine what a deployment supports without
	// reading it, and it is the only document such a client knows to ask for.
	{ method: 'GET', path: '/.well-known/oauth-authorization-server' },
	{ method: 'GET', path: routeNames.jwks },
	{ method: 'GET', path: routeNames.authorization },
	{ method: 'POST', path: routeNames.authorization },
	{ method: 'POST', path: routeNames.token },
	/*
	 * The end-user connected-applications page (specs/095). Unconditional for the reason the sign-in screens
	 * are: a person must always be able to see, and take back, the access they gave — a capability toggle
	 * that could hide it would make every consent on this server one that cannot be withdrawn.
	 */
	{ method: 'GET', path: routeNames.account_apps },
	{ method: 'POST', path: routeNames.account_apps },
	{ method: 'GET', path: routeNames.account_apps_callback },
	{ method: 'GET', path: routeNames.account_services },
	{ method: 'POST', path: routeNames.account_services },
	{ method: 'GET', path: routeNames.account_services_callback },
	{ method: 'GET', path: routeNames.account_services_link },
	{ method: 'POST', path: routeNames.account_services_link },
	/*
	 * The person's own two-step verification (specs/126), unconditional for the same reason: a person must always be
	 * able to change or remove a factor they set up, and the "This wasn't me" link must work whatever is switched off.
	 */
	{ method: 'GET', path: routeNames.account_security },
	{ method: 'POST', path: routeNames.account_security },
	{ method: 'GET', path: routeNames.account_security_link },
	{ method: 'GET', path: routeNames.account_security_disown },
	{ method: 'POST', path: routeNames.account_security_disown },
	/* "This wasn't me" about an added passkey (specs/139): the owner must reach it whatever is switched off. */
	{ method: 'GET', path: routeNames.account_passkey_disown },
	{ method: 'POST', path: routeNames.account_passkey_disown },
	/* "Yes, this was me" about a passkey made after a password alone (specs/141), unconditional for the same reason. */
	{ method: 'GET', path: routeNames.account_passkey_confirm },
	{ method: 'POST', path: routeNames.account_passkey_confirm },
	/* Standalone administrator-sent passkey setup link (specs/145), unconditional so locked-out people can enroll. */
	{ method: 'GET', path: routeNames.account_passkey_setup },
	{ method: 'POST', path: routeNames.account_passkey_setup },
	/*
	 * Where a password manager manages a host's passkeys (specs/141). A file the browser and its password manager read
	 * about this host, unconditional as discovery is; it names a page and changes nothing.
	 */
	{ method: 'GET', path: '/.well-known/passkey-endpoints' },
	/*
	 * The person's own recent sign-ins (specs/135), unconditional too: a person who fears someone else is in their
	 * account must always be able to look and to sign out everywhere.
	 */
	{ method: 'GET', path: routeNames.account_sign_ins },
	/* "This wasn't me" from an email about a new sign-in (specs/138): a person in that moment must always reach it. */
	{ method: 'GET', path: routeNames.account_not_me },
	{ method: 'POST', path: routeNames.account_not_me },
	{ method: 'POST', path: routeNames.account_sign_ins },
	/*
	 * The check a proxy makes for an app behind it (specs/122 R4). No instance switch: the endpoint does nothing
	 * until a project declares an app, and a switch would only add a setting that protects nothing.
	 */
	{ method: 'ALL', path: BEHIND_PROXY_CHECK_ROUTE },
	/* The same for an API (specs/123), and the metadata the project serves for it: public, like any RFC 9728 document. */
	{ method: 'ALL', path: BEHIND_PROXY_API_CHECK_ROUTE },
	{ method: 'GET', path: BEHIND_PROXY_API_METADATA_ROUTE }
];

/*
 * The bare table above plus its bucket-scoped twins, derived rather than listed. The rule is "a
 * bucket's endpoints are the server's endpoints, at a different address", and a second hand-written
 * table would state that rule in a form able to disagree with the first.
 */
export const alwaysAvailableRoutes: readonly AlwaysAvailableRoute[] = [
	...bareAlwaysAvailableRoutes,
	...beneathBucket(bareAlwaysAvailableRoutes, bucketScopedPaths),
	...INSERTED_METADATA_PATHS.map((path) => ({ method: 'GET' as const, path }))
];

/*
 * Whole subtrees that are unconditional as a matter of design. A bare `/admin` and a bare
 * `/verify-email` are both mounted alongside their deeper paths, so the prefix test has to accept
 * the prefix itself — `startsWith('/admin/')` alone would leave `GET /admin` unclassified.
 */

export const alwaysAvailablePrefixes: readonly string[] = [
	'/ui',
	'/verify-email',
	// Self-service password reset. Part of the end-user interaction surface, which is unconditional by
	// design: a user locked out of their account cannot be asked to wait for a capability toggle.
	'/reset-password',
	'/admin',
	'/public'
];

function matchesPrefix(path: string): boolean {
	return alwaysAvailablePrefixes.some(
		(prefix) => path === prefix || path.startsWith(`${prefix}/`)
	);
}

export type CorsClass = 'open' | 'client-based' | 'none';

export interface CorsRoute {
	readonly method: string;
	readonly path: string;
	readonly cors: CorsClass;
}

/*
 * Which routes a browser may read cross-origin, and on whose authority. Same declaration form and
 * same two-way drift guard as gatedRoutes above: only `open` and `client-based` are enumerated, and
 * everything else is `none` — but the guard asserts the enumerated set is exactly these eight, so a
 * new endpoint cannot become readable cross-origin without an explicit edit here.
 *
 * `open` echoes any Origin (the data is public to anyone who can issue a request). `client-based`
 * echoes only an Origin listed on the calling client itself.
 */
const bareCorsRoutes: readonly CorsRoute[] = [
	// OIDC Discovery 1.0 §4 and §3: a JavaScript client cannot know a deployment in advance, so it
	// has to be able to fetch the metadata and the keys before it knows anything else.
	{
		method: 'GET',
		path: '/.well-known/openid-configuration',
		cors: 'open'
	},
	// RFC 8414 §3: same argument, different document. A browser client discovering a deployment it
	// was not built against reaches this path first of all.
	{
		method: 'GET',
		path: '/.well-known/oauth-authorization-server',
		cors: 'open'
	},
	{ method: 'GET', path: routeNames.jwks, cors: 'open' },

	{ method: 'POST', path: routeNames.token, cors: 'client-based' },
	{ method: 'GET', path: routeNames.userinfo, cors: 'client-based' },
	{ method: 'POST', path: routeNames.userinfo, cors: 'client-based' },
	{ method: 'POST', path: routeNames.revocation, cors: 'client-based' },
	{
		method: 'POST',
		path: routeNames.pushed_authorization_request,
		cors: 'client-based'
	},
	{
		method: 'POST',
		path: routeNames.device_authorization,
		cors: 'client-based'
	}
];

/* Same derivation, same reason — see `alwaysAvailableRoutes` above. */
export const corsRoutes: readonly CorsRoute[] = [
	...bareCorsRoutes,
	...beneathBucket(bareCorsRoutes, bucketScopedPaths),
	...INSERTED_METADATA_PATHS.map((path) => ({
		method: 'GET' as const,
		path,
		cors: 'open' as const
	}))
];

/*
 * Deliberate exclusions, recorded because Discovery §3's "and any other endpoints directly accessed
 * by Clients" could be read to include them:
 *
 * - `/auth` — the browser-based-apps BCP forbids CORS here, and a browser reaches it by navigation.
 * - `/reg` and `/reg/:clientId` — Discovery §3 names the DCR endpoint explicitly, but browser-side
 *   dynamic registration is not a flow this product supports. Revisit if it ever is.
 * - `/token/introspect` — called by resource servers, which are backends.
 * - `/backchannel` — CIBA is initiated by the client's backend by construction.
 * - `/device` (user-code verification) — reached by navigation, not by fetch.
 */
const corsClassByKey = new Map<string, CorsClass>(
	corsRoutes.map((route) => [`${route.method} ${route.path}`, route.cors])
);

export function corsClassForPattern(method: string, path: string): CorsClass {
	return corsClassByKey.get(`${method} ${path}`) ?? 'none';
}

/*
 * The methods a CORS-enabled path actually serves, for the preflight's Access-Control-Allow-Methods.
 * Derived from the same table rather than restated, so `/userinfo` cannot advertise a method it does
 * not implement.
 */
export function corsMethodsForPath(path: string): string[] {
	return corsRoutes
		.filter((route) => route.path === path)
		.map((route) => route.method);
}

/*
 * Resolves an incoming request path to its CORS class, matching the way gatedFlagForRequest does
 * (segment-wise, so a `:param` consumes exactly one segment). Returns the class and the declared
 * pattern, because the preflight needs the pattern to look the served methods up.
 */
export function corsRouteForRequest(
	pathname: string
): { readonly path: string; readonly cors: CorsClass } | undefined {
	for (const route of corsRoutes) {
		if (patternMatchesPath(route.path, pathname)) {
			return { path: route.path, cors: route.cors };
		}
	}
	return undefined;
}

export type RateClass = 'strict' | 'ordinary' | 'public' | 'exempt';

export interface RateRoute {
	readonly method: string;
	readonly path: string;
	readonly rate: RateClass;
}

export interface RatePrefix {
	readonly prefix: string;
	readonly rate: RateClass;
}

/*
 * How much traffic one origin may direct at a route before the per-origin limiter refuses it. The
 * third classification dimension over this same route set, declared the same way as the two above and
 * under the same two-way drift guard.
 *
 * WHY tiers rather than one blanket number. A single allowance tight enough to protect the token
 * endpoint refuses the admin console's asset burst; one loose enough for the assets barely protects
 * the token endpoint. The two cannot be reconciled by choosing a middle value — they are two different
 * questions about two different costs.
 *
 * WHY `ordinary` is the default rather than an unclassified-route failure, which is the opposite of
 * what gatedRoutes does. A route nobody classified must still be *limited*: making omission mean
 * "unlimited" would turn forgetting this table into opting out of protection, silently. The drift
 * guard still pins the three enumerated classes exactly, so the decision cannot be skipped — it just
 * fails in the direction of more protection rather than less.
 *
 * Only the non-ordinary routes are enumerated, for the same reason corsRoutes enumerates only the two
 * permissive classes: the list that must be read carefully is the short one.
 */
const bareRateRoutes: readonly RateRoute[] = [
	/*
	 * The platform probes this every 30 seconds (fly.toml). A refused health check is read by the proxy
	 * as an unhealthy machine and takes it out of rotation — the limiter causing the outage it exists to
	 * prevent. Exempt rather than merely generous, because no allowance is high enough to be safe here.
	 */
	{ method: 'GET', path: '/health', rate: 'exempt' },
	/*
	 * `public`, deliberately NOT `exempt` like the liveness route beside it. This one reaches storage,
	 * and an unmetered route that reaches storage is an unauthenticated amplifier onto the datastore —
	 * exactly what the exemption above is safe only because it avoids.
	 */
	{ method: 'GET', path: '/ready', rate: 'public' },

	/*
	 * Strict: unauthenticated, or expensive, or both. Everything an attacker can make the server do real
	 * work for without first proving anything — a signature, a password hash, an account write.
	 */
	{ method: 'POST', path: routeNames.token, rate: 'strict' },
	{ method: 'GET', path: routeNames.authorization, rate: 'strict' },
	{ method: 'POST', path: routeNames.authorization, rate: 'strict' },
	{
		method: 'POST',
		path: routeNames.pushed_authorization_request,
		rate: 'strict'
	},
	{ method: 'POST', path: routeNames.registration, rate: 'strict' },
	{
		method: 'POST',
		path: routeNames.backchannel_authentication,
		rate: 'strict'
	},
	{ method: 'POST', path: routeNames.device_authorization, rate: 'strict' },
	// User-code verification: a short, human-typed code is guessable by volume alone.
	{ method: 'GET', path: routeNames.code_verification, rate: 'strict' },
	{ method: 'POST', path: routeNames.code_verification, rate: 'strict' },
	// Every end-user door that verifies a secret or sends mail. Each already carries a per-identity
	// throttle; this is the origin-level layer in front of it, and neither replaces the other.
	{ method: 'POST', path: '/ui/:uid/login', rate: 'strict' },
	{ method: 'POST', path: '/ui/:uid/verification/resend', rate: 'strict' },
	{ method: 'POST', path: '/ui/:uid/registration', rate: 'strict' },
	{ method: 'POST', path: '/ui/:uid/registration/passkey', rate: 'strict' },
	{
		method: 'POST',
		path: '/ui/:uid/registration/passkey/code',
		rate: 'strict'
	},
	{
		method: 'POST',
		path: '/ui/:uid/registration/passkey/create',
		rate: 'strict'
	},
	{ method: 'POST', path: '/ui/:uid/forgot-password', rate: 'strict' },
	{ method: 'POST', path: '/ui/:uid/passkey-recovery', rate: 'strict' },
	{ method: 'POST', path: '/ui/:uid/passkey-recovery/totp', rate: 'strict' },
	{ method: 'POST', path: '/ui/:uid/passkey-recovery/create', rate: 'strict' },
	{ method: 'POST', path: '/ui/:uid/totp', rate: 'strict' },
	{ method: 'POST', path: '/ui/:uid/totp/enroll', rate: 'strict' },
	// The passkey door (specs/139): it verifies a signature, and has its own per-caller bound of failures behind this.
	{ method: 'POST', path: '/ui/:uid/passkey', rate: 'strict' },
	// The person's own page checks a code and sends mail (specs/126), and the disown link removes a factor.
	{ method: 'POST', path: routeNames.account_security, rate: 'strict' },
	{ method: 'POST', path: routeNames.account_security_disown, rate: 'strict' },
	// The passkey "This wasn't me" removes passkeys, signs the account out everywhere and may send a reset mail.
	{ method: 'POST', path: routeNames.account_passkey_disown, rate: 'strict' },
	// Standalone administrator-sent passkey setup link checks TOTP and verifies attestation (specs/145).
	{ method: 'POST', path: routeNames.account_passkey_setup, rate: 'strict' },
	// Signing out everywhere sweeps every record of the account and may send a reset mail (specs/135).
	{ method: 'POST', path: routeNames.account_sign_ins, rate: 'strict' },
	// "This wasn't me" sweeps every record of the account like it (specs/138).
	{ method: 'POST', path: routeNames.account_not_me, rate: 'strict' },
	{ method: 'POST', path: '/verify-email', rate: 'strict' },
	{ method: 'POST', path: '/verify-email/code', rate: 'strict' },
	{ method: 'POST', path: '/verify-email/resend', rate: 'strict' },
	{ method: 'POST', path: '/reset-password', rate: 'strict' },
	/*
	 * The admin routes that are not ordinary. Each is unauthenticated by construction — one is how
	 * the first super-admin comes to exist, the other is how somebody invited into a group accepts —
	 * so they are the admin doors an attacker can knock on freely.
	 *
	 * The invitation token is 256 bits of randomness looked up by digest, so guessing one is not the
	 * threat; the cost of the account write behind it is, and that is what an origin limit bounds.
	 */
	{ method: 'POST', path: '/admin/api/setup', rate: 'strict' },
	/* Setup's own confirmation that the keyring was stored (specs/116): unauthenticated for the same reason. */
	{
		method: 'POST',
		path: '/admin/api/setup/keyring-confirmation',
		rate: 'strict'
	},
	{ method: 'POST', path: '/admin/api/invitations/accept', rate: 'strict' },

	/*
	 * Public: cheap, cacheable, and fetched by every client before it knows anything else about the
	 * deployment. Limiting these tightly would break discovery for a whole NAT before it protected
	 * anything — the response is a static document either way.
	 */
	{
		method: 'GET',
		path: '/.well-known/openid-configuration',
		rate: 'public'
	},
	{
		method: 'GET',
		path: '/.well-known/oauth-authorization-server',
		rate: 'public'
	},
	{ method: 'GET', path: '/.well-known/security.txt', rate: 'public' },
	{ method: 'GET', path: routeNames.mcp_metadata, rate: 'public' },
	{ method: 'GET', path: routeNames.jwks, rate: 'public' },
	/* @elysiajs/static 1.4.12 mounts the bare directory beside its wildcard. */
	{ method: 'GET', path: '/public', rate: 'public' },
	{ method: 'GET', path: '/public/*', rate: 'public' },
	{ method: 'GET', path: SCIM_METADATA_ROUTE, rate: 'public' },
	/*
	 * Exempt from the per-origin limiter, and limited instead inside the SCIM plugin per connection
	 * (lib/scim/rate_limit.ts). The ordinary class is five requests a second per address; IPSIE AL SCIM
	 * §4.3 requires at least 25 per tenant, and Entra and Okta send many tenants' traffic from a few
	 * addresses. Not unmetered: an unauthenticated request is charged per origin there with the strict
	 * bounds, so the exemption moves the limit rather than removing it.
	 */
	...SCIM_ROUTES.map(({ method, path }) => ({
		method,
		path,
		rate: 'exempt' as const
	})),
	/*
	 * Exempt for SCIM's reason (specs/122 R3): every person behind one proxy reaches this from the proxy's one
	 * address, so a per-origin allowance would refuse a whole office at once. Limited per app inside the plugin.
	 */
	{ method: 'ALL', path: BEHIND_PROXY_CHECK_ROUTE, rate: 'exempt' },
	/* For the same reason, limited per API inside the plugin (specs/123 R11). */
	{ method: 'ALL', path: BEHIND_PROXY_API_CHECK_ROUTE, rate: 'exempt' },
	/* Unauthenticated and reaching storage, like `/ready`: public, never exempt. */
	{ method: 'GET', path: BEHIND_PROXY_API_METADATA_ROUTE, rate: 'public' }
];

/* Same derivation, same reason. */
export const rateRoutes: readonly RateRoute[] = [
	...bareRateRoutes,
	...beneathBucket(bareRateRoutes, bucketScopedPaths),
	{ method: 'GET', path: SCIM_METADATA_BUCKET_ROUTE, rate: 'public' },
	...INSERTED_METADATA_PATHS.map((path) => ({
		method: 'GET' as const,
		path,
		rate: 'public' as const
	}))
];

/*
 * Prefix rules for the request-level resolver. `/public/*` is one mounted route but arrives as
 * `/public/admin.js`, and patternMatchesPath compares segment-wise against `:param` — it has no
 * wildcard case, deliberately. A prefix entry is how a wildcard mount is resolved without teaching
 * that function a second matching language.
 */
export const ratePrefixes: readonly RatePrefix[] = [
	{ prefix: '/public', rate: 'public' }
];

const rateClassByKey = new Map<string, RateClass>(
	rateRoutes.map((route) => [`${route.method} ${route.path}`, route.rate])
);

/*
 * Compares a route *pattern* against the table, for the drift guard. Never returns undefined: an
 * unenumerated route is `ordinary`, which is the whole point of the default documented above.
 */
export function rateClassForPattern(method: string, path: string): RateClass {
	const exact = rateClassByKey.get(`${method} ${path}`);
	if (exact !== undefined) {
		return exact;
	}
	for (const entry of ratePrefixes) {
		if (path === entry.prefix || path.startsWith(`${entry.prefix}/`)) {
			return entry.rate;
		}
	}
	return 'ordinary';
}

/*
 * Resolves an incoming request to its allowance class. Called on every request ahead of routing, so it
 * stays allocation-light and returns on the first match.
 */
export function rateClassForRequest(
	method: string,
	pathname: string
): RateClass {
	/*
	 * Checked before the table, and on the method alone. A preflight never reaches the route table —
	 * corsPreflight answers it by short-circuiting onRequest — and it costs almost nothing to answer.
	 * Charging one to the class of the request it precedes would halve a browser client's real
	 * allowance and refuse it for requests it never actually sent.
	 */
	if (method === 'OPTIONS') {
		return 'public';
	}

	for (const route of rateRoutes) {
		if (
			methodMatches(route.method, method) &&
			patternMatchesPath(route.path, pathname)
		) {
			return route.rate;
		}
	}
	for (const entry of ratePrefixes) {
		if (pathname === entry.prefix || pathname.startsWith(`${entry.prefix}/`)) {
			return entry.rate;
		}
	}
	return 'ordinary';
}

/*
 * Compares a route *pattern* (as Elysia declares it) against the table. Used by the drift guard,
 * which asks "is this mounted route classified?" — not by the request path, which needs
 * gatedFlagForRequest below.
 */
export function classifyRoutePattern(
	method: string,
	path: string
): 'gated' | 'always' | undefined {
	if (gatedRoutes.some((r) => r.method === method && r.path === path)) {
		return 'gated';
	}
	if (
		alwaysAvailableRoutes.some((r) => r.method === method && r.path === path) ||
		matchesPrefix(path)
	) {
		return 'always';
	}
	return undefined;
}

/* A route mounted with `.all` is declared under Elysia's `ALL` and answers every method. */
function methodMatches(declared: string, method: string): boolean {
	return declared === method || declared === 'ALL';
}

/*
 * Segment-wise comparison rather than a prefix or regex test: a `:param` consumes exactly one
 * segment, so `/reg/:clientId` matches `/reg/abc` and nothing deeper. A future
 * `/reg/:clientId/secret` therefore cannot be swept in by an existing entry.
 */
function patternMatchesPath(pattern: string, pathname: string): boolean {
	if (pattern === pathname) {
		return true;
	}
	if (!pattern.includes(':')) {
		return false;
	}

	const patternSegments = pattern.split('/');
	const pathSegments = pathname.split('/');
	if (patternSegments.length !== pathSegments.length) {
		return false;
	}

	return patternSegments.every((segment, i) => {
		const actual = pathSegments[i];
		return (segment.startsWith(':') && actual.length > 0) || segment === actual;
	});
}

/*
 * Resolves an incoming request to the flag governing it, or undefined when the request is not for a
 * gated route. Called on every request, so it stays allocation-light for the common miss.
 */
export function gatedFlagForRequest(
	method: string,
	pathname: string
): FeatureFlagKey | undefined {
	for (const route of gatedRoutes) {
		if (route.method === method && patternMatchesPath(route.path, pathname)) {
			return route.flag;
		}
	}
	return undefined;
}
