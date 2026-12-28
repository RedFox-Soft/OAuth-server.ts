import { instancePlaneOnly } from 'lib/plugins/instancePlane.js';
import { MAX_REQUEST_BODY_BYTES } from 'lib/consts/request_limits.js';
import { eventBus } from './event_bus.ts';
import * as errors from './helpers/errors.ts';
import * as interactionPolicy from './helpers/interaction_policy/index.ts';
// The CIBA counterpart to the triggerAuthenticationDevice addon: exported here because completing a
// backchannel request is something the deployment does, not the server.
import { backchannelResult } from './actions/authorization/backchannel_result.ts';

export default eventBus;
export { backchannelResult, errors, eventBus, interactionPolicy };
// What a deployment's subscriber codes against: every event name and the arguments it carries.
export type {
	ServerEvents,
	ServerEventName,
	ServerListener
} from './event_bus.ts';

import { Elysia } from 'elysia';
import { staticPlugin } from '@elysiajs/static';

import { errorHandler } from './shared/authorization_error_handler.js';
import { nocache } from './plugins/noCache.js';
import { securityHeaders } from './plugins/securityHeaders.js';
import {
	authGet,
	authPost,
	par
} from './actions/authorization/authorization.js';
import { tokenAction } from './actions/token.js';
import { ui } from './interactions/index.js';
import { discovery } from './actions/discovery.js';
import { userinfo } from './actions/userinfo.js';
import { backchannelAuth, deviceAuth } from './actions/authorization/device.js';
import { codeVerification } from './actions/code_verification.js';
import { introspect } from './actions/introspection.js';
import {
	logoutAction,
	logoutConfirmAction,
	logoutPostAction
} from './actions/end_session.js';
import { revocation } from './actions/revocation.js';
import { jwks } from './actions/jwks.js';
import { registration } from './actions/registration.js';
import { healthCheck } from './actions/health.js';
import { readyCheck } from './actions/ready.js';
import { assertMigrationsCurrent } from './migrations/gate.js';
import { assertKeyring } from './sealing/startup.js';
import { activeKeyring } from './sealing/keyring.js';
import { startPassSoon } from './sealing/pass.js';
import { getKeyringStateStore } from './adapters/index.js';
import { securityTxt } from './actions/security_txt.js';
import { featureGate } from './plugins/featureGate.js';
import { rateLimit } from './plugins/rateLimit.js';
import { corsPreflight } from './plugins/cors.js';
import { InvalidDpopProof, UseDpopNonce } from './helpers/validate_dpop.js';
import { adminApp } from './admin/index.js';
import { mcpApp } from './mcp/index.js';
import { scimApp, scimMetadataApp } from './scim/index.js';
import { federationBackChannelLogout } from './upstream_signals/back_channel_logout.js';
import { accountPageRoutes } from './account_page/routes.js';
import { accountServicesRoutes } from './account_page/services_routes.js';
import { accountSecurityRoutes } from './account_page/security_routes.js';
import { passkeySetupRoutes } from './account_page/passkey_setup_routes.js';
import { accountNotMeRoutes } from './account_page/not_me_routes.js';
import { accountSignInsRoutes } from './account_page/sign_ins_routes.js';
import { accountLinkRoutes } from './account_page/link_routes.js';
import { passkeyEndpointsRoutes } from './passkeys/endpoints_route.js';
import { behindProxyRoutes } from './behind_proxy/routes.js';
import { globalTokenRevocation } from './upstream_signals/global_token_revocation.js';
import { verificationRoutes } from './routes/verification.js';
import { passwordResetRoutes } from './routes/password_reset.js';
/* Its own top-level instance because it cannot satisfy the `ui` guard: see lib/federation/routes.ts. */
import { federationRoutes } from './federation/routes.js';
import { ApplicationConfig } from './configs/application.js';
import { initSentry } from './sentry/client.js';
import { reportStartupFailure } from './sentry/startup.js';
import { rootKeys } from './keys/issuer_keys.js';
import { startCloser } from './activity/closer.js';
import { startBucketPurger } from './admin/buckets/purge_pass.js';
import { startKeepAlive } from './connected_services/keep_alive.js';
import { startTelemetry } from './telemetry/scheduler.js';
import { reportingState } from './telemetry/status.js';
import { startAttackReports } from './attack_reports/scheduler.js';
import { startAttackerList } from './attacker_list/scheduler.js';
import { startNetworkFacts } from './network_facts/scheduler.js';
import { startPersonActivity } from './person_activity/flush.js';
import { startSecurityTallies } from './security_tally/scheduler.js';
import { attackReportsState } from './attack_reports/status.js';
import { selectBackend } from './adapters/selectBackend.js';

/*
 * Armed before the app is built, and deliberately not as a plugin.
 *
 * Nothing about the integration is mounted into Elysia: it registers no lifecycle hook, adds no
 * header, and sees no request. Faults reach it after the fact, from the one place the error store
 * records them. That is what keeps responses byte-identical and adds no latency — there is no code
 * on the request path to do either.
 *
 * It is armed here rather than lazily so that a fault raised while the routes below are being
 * constructed still has somewhere to go.
 */
if (ApplicationConfig['sentry.enabled']) {
	await initSentry();
}

export const elysia = new Elysia({ strictPath: true, normalize: false })
	.error({
		invalid_request: errors.InvalidRequest,
		invalid_client: errors.InvalidClient,
		invalid_client_auth: errors.InvalidClientAuth,
		invalid_client_metadata: errors.InvalidClientMetadata,
		invalid_token: errors.InvalidToken,
		invalid_scope: errors.InvalidScope,
		insufficient_scope: errors.InsufficientScope,
		invalid_grant: errors.InvalidGrant,
		invalid_redirect_uri: errors.InvalidRedirectUri,
		invalid_header_authorization: errors.InvalidHeaderAuthorization,
		invalid_request_object: errors.InvalidRequestObject,
		invalid_request_uri: errors.InvalidRequestUri,
		invalid_target: errors.InvalidTarget,
		invalid_authorization_details: errors.InvalidAuthorizationDetails,
		invalid_binding_message: errors.InvalidBindingMessage,
		invalid_user_code: errors.InvalidUserCode,
		invalid_software_statement: errors.InvalidSoftwareStatement,
		unapproved_software_statement: errors.UnapprovedSoftwareStatement,
		not_supported: errors.NotSupportedError,
		session_not_found: errors.SessionNotFound,
		unknown_bucket: errors.UnknownBucket,
		access_denied: errors.AccessDenied,
		authorization_pending: errors.AuthorizationPending,
		consent_required: errors.ConsentRequired,
		expired_login_hint_token: errors.ExpiredLoginHintToken,
		expired_token: errors.ExpiredToken,
		interaction_required: errors.InteractionRequired,
		login_required: errors.LoginRequired,
		missing_user_code: errors.MissingUserCode,
		request_uri_not_supported: errors.RequestUriNotSupported,
		slow_down: errors.SlowDown,
		temporarily_unavailable: errors.TemporarilyUnavailable,
		transaction_failed: errors.TransactionFailed,
		unauthorized_client: errors.UnauthorizedClient,
		unknown_user_id: errors.UnknownUserId,
		unmet_authentication_requirements: errors.UnmetAuthenticationRequirements,
		unsupported_grant_type: errors.UnsupportedGrantType,
		unsupported_response_mode: errors.UnsupportedResponseMode,
		unsupported_response_type: errors.UnsupportedResponseType,
		use_dpop_nonce: UseDpopNonce,
		invalid_dpop_proof: InvalidDpopProof,
		rate_limited: errors.RateLimited,
		upstream_keys_unavailable: errors.UpstreamKeysUnavailable,
		upstream_not_permitted: errors.UpstreamNotPermitted,
		unknown_subject: errors.UnknownSubject,
		upstream_sweep_incomplete: errors.UpstreamSweepIncomplete
	})
	.onError(errorHandler)
	.use(healthCheck)
	.use(readyCheck)
	.use(securityTxt)
	.use(staticPlugin({ assets: 'public' }))
	.use(nocache)
	.use(securityHeaders)
	// Must follow nocache and securityHeaders so 413 oversize-body and tenant-host 404 refusals carry
	// baseline hardening and no-store headers, and must precede rateLimit so callerAddressOf settles
	// the address before rate limiting runs.
	.use(instancePlaneOnly)
	// Must follow nocache and securityHeaders for the same reason featureGate does, and must PRECEDE
	// featureGate — which is the ordering that looks like a performance detail and is actually a
	// correctness one. Were the gate to run first, a capability-disabled endpoint would answer 404
	// without ever being counted, while an unserved path would be counted and answer 429 under load:
	// the two become distinguishable, which is precisely the fingerprint featureGate exists to
	// eliminate. Counted first, both answer identically in both states.
	.use(rateLimit)
	// Must follow nocache and securityHeaders: onRequest hooks run in registration order and a gate
	// refusal throws, so gating first would skip the no-store and hardening headers every other
	// response carries.
	.use(featureGate)
	// Must follow both: it answers preflights by short-circuiting, which ends the onRequest chain, so
	// mounting it before nocache would omit no-store from the 204 and before featureGate would confirm
	// an endpoint whose capability is switched off.
	.use(corsPreflight)
	.use(discovery)
	.use(jwks)
	.use(authGet)
	.use(authPost)
	.use(deviceAuth)
	.use(codeVerification)
	.use(backchannelAuth)
	.use(par)
	.use(introspect)
	.use(revocation)
	.use(tokenAction)
	.use(registration)
	.use(logoutAction)
	.use(logoutPostAction)
	.use(logoutConfirmAction)
	.use(userinfo)
	.use(ui)
	.use(verificationRoutes)
	.use(passwordResetRoutes)
	.use(federationRoutes)
	.use(adminApp)
	.use(mcpApp)
	/*
	 * The same routes again, beneath a bucket's address.
	 *
	 * Every route above is the default bucket's: its issuer is this server's own and its endpoints are
	 * the bare paths every client integrated before tenancy already uses. A named bucket serves the same
	 * endpoints beneath its own segment, and mounting the same plugins a second time is what keeps the
	 * two from drifting — one declaration, two addresses, rather than a parallel route table that would
	 * disagree on the first change.
	 *
	 * Measured against elysia 1.4.30 before relying on it: the same plugin instance mounts twice, both
	 * routes register and answer, and a *static* route wins over a dynamic first segment — so nothing
	 * here can shadow `/auth`, `/token` or any other endpoint above. The reserved-slug list is what
	 * stops an operator choosing a confusing address, not what makes this correct.
	 *
	 * Instance-wide surfaces are deliberately absent: the management surface, the console and static
	 * assets belong to the server rather than to a population, and each of their first segments is a
	 * name a bucket may not take. The key set is not among them: a bucket is its own issuer and signs
	 * with keys of its own.
	 */
	.group('/:bucket', (bucketScoped) =>
		bucketScoped
			.use(jwks)
			.use(authGet)
			.use(authPost)
			.use(tokenAction)
			.use(userinfo)
			.use(introspect)
			.use(revocation)
			.use(par)
			.use(deviceAuth)
			.use(backchannelAuth)
			.use(registration)
			.use(logoutAction)
			.use(logoutPostAction)
			.use(logoutConfirmAction)
			/*
			 * A bucket's upstream providers return to a callback beneath its own address. The provider
			 * record already carried its bucket; only the address was global, which left every bucket's
			 * federated sign-in landing on one route that then had to work out whose it was.
			 */
			.use(federationRoutes)
			.use(codeVerification)
	);

/*
 * SCIM provisioning: the default bucket's, and any host-addressed bucket's, at the bare `/scim/v2`, and a
 * path-addressed bucket's beneath its segment. The metadata documents are mounted once — RFC 9728 inserts
 * the well-known segment before the bucket's path, so neither form is produced by prefixing.
 *
 * Statements of their own rather than links in the chain above, because `.use` mutates the instance: the
 * routes register exactly as a chained mount would, while the exported app's inferred type — which the
 * chain had already brought to TypeScript's instantiation limit (TS2589 once these were added) — does not
 * grow. Nothing reads SCIM routes off that type; SCIM is driven over plain HTTP.
 */
elysia.use(scimApp).use(scimMetadataApp);
elysia.group('/:bucket', (bucketScoped) => bucketScoped.use(scimApp));

/*
 * Global token revocation (specs/072), bare and beneath a bucket's segment, as statements of their own for the
 * reason SCIM's are: the chain above is at TypeScript's instantiation limit, and nothing reads these routes off
 * the app's type.
 */
elysia.use(globalTokenRevocation);
elysia.group('/:bucket', (bucketScoped) =>
	bucketScoped.use(globalTokenRevocation)
);

/*
 * Inbound back-channel logout from upstream providers (specs/073), the same way and for the same reason.
 */
elysia.use(federationBackChannelLogout);
elysia.group('/:bucket', (bucketScoped) =>
	bucketScoped.use(federationBackChannelLogout)
);

/*
 * The end-user connected-applications page (specs/095), bare and beneath a bucket's segment, the same way and
 * for the same reason.
 */
elysia.use(accountPageRoutes);
elysia.group('/:bucket', (bucketScoped) => bucketScoped.use(accountPageRoutes));
// The person's connected services (specs/117), beside it and mounted the same way.
elysia.use(accountServicesRoutes);
elysia.group('/:bucket', (bucketScoped) =>
	bucketScoped.use(accountServicesRoutes)
);
// The person's own two-step verification (specs/126), the same way.
elysia.use(accountSecurityRoutes);
elysia.group('/:bucket', (bucketScoped) =>
	bucketScoped.use(accountSecurityRoutes)
);
// Standalone administrator-sent passkey setup links (specs/145 S14), bare and beneath a bucket's segment.
elysia.use(passkeySetupRoutes);
elysia.group('/:bucket', (bucketScoped) =>
	bucketScoped.use(passkeySetupRoutes)
);
// The person's own recent sign-ins and "Sign out everywhere" (specs/135), the same way.
elysia.use(accountSignInsRoutes);
elysia.group('/:bucket', (bucketScoped) =>
	bucketScoped.use(accountSignInsRoutes)
);
// "This wasn't me" from the email about a new sign-in (specs/138), the same way.
elysia.use(accountNotMeRoutes);
elysia.group('/:bucket', (bucketScoped) =>
	bucketScoped.use(accountNotMeRoutes)
);
// Where an agent's connect link leads (specs/119), the same way.
elysia.use(accountLinkRoutes);
elysia.group('/:bucket', (bucketScoped) => bucketScoped.use(accountLinkRoutes));
/*
 * Where a password manager manages a site's passkeys (specs/141), as a statement of its own for the account routes'
 * reason, and bare only: the file belongs to a host, and a path segment names no host.
 */
elysia.use(passkeyEndpointsRoutes);
/*
 * The check a reverse proxy makes before passing a request to an app behind it (specs/122), the same way: the
 * project is named by the address, as at every other endpoint, and never by the forwarded host.
 */
elysia.use(behindProxyRoutes);
elysia.group('/:bucket', (bucketScoped) => bucketScoped.use(behindProxyRoutes));

/*
 * Binding the port, and the one startup failure this module can report.
 *
 * The error is re-thrown, so what an operator sees on a failed boot is exactly what they saw before
 * this feature existed — the report is an addition to that, never a replacement for it, and nothing
 * here swallows or delays the failure beyond the reporter's own bounded flush.
 *
 * Deliberately not a process-level `uncaughtException` handler, which would have caught more. Adding
 * one stops the runtime terminating on an uncaught error, so the server would survive a boot failure
 * it used to die on — a change to startup behaviour the requirement forbids, traded for a wider net.
 *
 * The limit is worth stating: a failure raised while this module's *imports* evaluate — an
 * unusable configuration, an unreachable datastore — happens before this line and cannot be reported
 * from here. Those still surface only in the process output, as they always have.
 */
/*
 * The migration gate, before anything listens.
 *
 * Here rather than in a module the models import: a migration check reaches the adapters, and an
 * await in that graph reorders module evaluation and trips the `base_model → provider → models`
 * cycle — the trap `lib/configs/keystore.ts` documents. It is also the right place for a second
 * reason: a server that cannot safely write should not first accept a request and then discover it.
 */
await assertMigrationsCurrent();

/*
 * The keyring against the fingerprints the database recorded (specs/116). The stores already wait for this
 * before their first seal or open; awaiting it here as well makes a refused keyring stop the start even when
 * nothing has been opened yet.
 */
await assertKeyring();

/*
 * The root issuer's keys, loaded — and on a fresh store the first one created — only now: before the gate
 * a database whose root keys still await migration would be handed a second signer. Every signing path
 * reaches the same set through keysFor, cached and reloaded from the store, so this only warms it and the
 * algorithm lists that read its mirror.
 */
await rootKeys();

/*
 * Freezes ended months' and days' active-user figures every hour (lib/activity/closer.ts). Started here, where
 * importing the application is what boots it, rather than beside the PostgreSQL sweeper in
 * lib/adapters/index.ts: the closer reads the bucket store, and starting it from inside the adapter module
 * would make that module import a consumer of itself. Not under test, where a case closes periods itself on
 * a clock it controls.
 */
if (process.env.NODE_ENV !== 'test') {
	startCloser();
	/*
	 * Destroys buckets whose thirty days of scheduled deletion ran out (specs/090), hourly, for the same
	 * reasons and under the same guard as the closer: a case runs a pass itself, on a clock it controls.
	 */
	startBucketPurger();
	/*
	 * Refreshes connected accounts an agent still uses before their provider discards the refresh token (specs/118
	 * R11), hourly, under the same guard: a case runs a pass itself, on a clock it controls.
	 */
	startKeepAlive();
	/*
	 * FoxTrust's network facts (specs/129), on every backend: they are a feature a project's conditions rely on, not a
	 * report. The tick does nothing while the download is off.
	 */
	startNetworkFacts();
	/*
	 * People's activity (specs/133), on every backend: written once a minute and on a stop. Under the same guard, so
	 * a case writes when it asks (`flushPersonActivityNow`) and never on a timer of its own.
	 */
	startPersonActivity();
	/*
	 * Daily non-PII security and FoxTrust threat tallies (specs/154), on every backend so local attack detections
	 * populate the Security dashboard even without outbound reporting or a persistent datastore.
	 */
	startSecurityTallies();
	/*
	 * The daily usage report (specs/113). Not on the in-memory backend: its identifier would be new at every
	 * start and its counts mean nothing, so this guard, not the report pass, is what keeps such an instance
	 * from reporting. The one line below is the notice FR-018 promises, printed only while reporting is on.
	 */
	if (selectBackend(process.env) !== 'memory') {
		startTelemetry();
		if (reportingState().enabled) {
			console.log(
				'usage reporting: on. A daily anonymous report goes to FoxTrust; turn it off in ' +
					'Settings → Integrations. Every field: https://foxauth.dev/docs/reference/telemetry/'
			);
		}
		/*
		 * The hourly attack report (specs/114), under the same guards and for the same reasons. Its own line,
		 * because it is its own switch and it sends addresses, which the usage report never does (FR-021).
		 */
		startAttackReports();
		if (attackReportsState().enabled) {
			console.log(
				'attack reporting: on. Addresses that attack this server go to FoxTrust hourly; turn it off in ' +
					'Settings → Integrations. Every field: https://foxauth.dev/docs/reference/attack-reports/'
			);
		}
		/*
		 * FoxTrust's attacker list (specs/125), under the same guards: it is taken only where reports are sent, and
		 * an in-memory instance sends none. The tick does nothing while the list is off.
		 */
		startAttackerList();
	}
}

/*
 * Not under test either: every case drives the app through `elysia.handle`, and a test run that bound the
 * port took requests meant for a server started beside it. On Windows a second process binds :3000 with no
 * error and the two then share incoming connections, so a browser talking to a local server while
 * `bun test` ran was answered at random by the test process, whose stores hold none of that server's
 * clients, sessions or interactions.
 */
if (process.env.NODE_ENV !== 'test') {
	try {
		// Bun reads up to 128 MB by default; refused here, chunked bodies included (specs/103).
		elysia.listen({ port: 3000, maxRequestBodySize: MAX_REQUEST_BODY_BYTES });
	} catch (error) {
		await reportStartupFailure(
			error instanceof Error ? error.name : 'unknown',
			'listen'
		);
		throw error;
	}
	/*
	 * Seals what is still plaintext, and moves values to the write key after a rotation, ten minutes from now:
	 * the previous release may still be reading the database (research R8). Without a keyring it only counts
	 * values sealed under keys this process lacks, when there are any.
	 */
	if (activeKeyring() || (await getKeyringStateStore().read())) {
		startPassSoon();
	}
}
