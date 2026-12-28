/*
 * Type-only, and load-bearing that it stays so. `configs/application.ts` reads the config store at
 * module scope, which reaches the adapters and from there a db module that connects at import time.
 * This module is imported by `lib/admin/settings/schema.ts`, which `lib/mcp/catalogue.ts` imports —
 * a value import here would put that connection on the MCP catalogue's import path.
 */
import type { ApplicationConfig } from '../../configs/application.js';

export type SettingType =
	| 'boolean'
	| 'string'
	| 'enum'
	| 'number'
	| 'string-array'
	// A structured JSON value edited as text. The route validates only that it is an object; its real
	// rules belong to validateConfiguration, so boot and the admin PUT cannot disagree.
	| 'json';

/*
 * Which pane of the console a setting appears on.
 *
 * A closed union rather than a free string, because the sub-nav is built from SETTING_DOMAINS below
 * and a typo would file a setting onto a pane that does not exist — reachable through the API and
 * invisible in the UI, which is the worst of both. test/admin/settings_metadata.spec.ts pins that
 * every declared domain holds at least one setting and every setting names a declared domain.
 */
export type SettingDomain =
	| 'grants'
	| 'request-security'
	| 'endpoints'
	| 'signin-abuse'
	| 'diagnostics'
	| 'integrations'
	| 'plans';

/*
 * The sub-nav, in order. Lives here rather than in the console so the panes cannot disagree with the
 * settings filed onto them: one list, read by both.
 */
export const SETTING_DOMAINS: {
	id: SettingDomain;
	label: string;
	blurb: string;
}[] = [
	{
		id: 'grants',
		label: 'Grants & flows',
		blurb: 'Which OAuth and OpenID flows this server issues tokens through.'
	},
	{
		id: 'request-security',
		label: 'Request security',
		blurb: 'How an authorization request is proven, bound and protected.'
	},
	{
		id: 'endpoints',
		label: 'Endpoints & discovery',
		blurb: 'Which protocol endpoints are served, and what discovery advertises.'
	},
	{
		id: 'signin-abuse',
		label: 'Sign-in & abuse',
		blurb: 'End-user sign-in, and the limits that keep it from being abused.'
	},
	{
		id: 'diagnostics',
		label: 'Diagnostics',
		blurb: 'What this server records when something fails, and where it goes.'
	},
	{
		id: 'integrations',
		label: 'Integrations',
		blurb: 'Outbound services, and machine access to this console.'
	},
	{
		id: 'plans',
		label: 'Plans & limits',
		blurb:
			'What each project’s plan lets its team create, and the plan catalogue.'
	}
];

export interface SettingDescriptor {
	key: keyof typeof ApplicationConfig;
	/* Which console pane this setting appears on. */
	domain: SettingDomain;
	/* The card this setting appears in, within its pane. */
	group: string;
	label: string;
	/*
	 * One line, shown beside the control while an operator is scanning. The `description` below is the
	 * long form, shown only once they stop on this row.
	 *
	 * The split exists because the descriptions here are genuinely long — several run past a hundred
	 * words, and rightly so — and rendering all of them at once made the prose most of the page. A
	 * bound on this field (100 characters, pinned by test) is what stops the two from collapsing back
	 * into one wall of text.
	 */
	summary: string;
	description: string;
	type: SettingType;
	options?: string[];
	/*
	 * The suffix rendered inside a numeric input: 'seconds', 'days', 'requests', 'faults'. Required on
	 * every `number` and refused on everything else.
	 *
	 * Deliberately a string and not a union. The vocabulary is one word per quantity and each is used
	 * once or twice, so a union would enumerate fourteen members to buy nothing — what matters is that
	 * a number never renders without a unit, and that is an invariant about presence, not spelling.
	 */
	unit?: string;
	dependsOn?: keyof typeof ApplicationConfig;
	/*
	 * Changing this setting has a security consequence in at least one direction, so the console tags
	 * it and makes saving it a confirmed action rather than a click.
	 *
	 * One value, not a taxonomy. "Weakens the server" and "incident kill switch" would render the same
	 * tag and require the same confirmation, and the difference between them is already explained in
	 * the descriptions — a second value would only be a thing to classify wrongly. The set of flagged
	 * keys is pinned by test/admin/settings_metadata.spec.ts, because a setting silently losing its
	 * flag is precisely the regression that matters here.
	 */
	risk?: 'security';
	/*
	 * The setting enables a feature implemented from a draft spec, so its behaviour can change in a
	 * way a finalised one would not. Purely informational — it tells an operator what they are
	 * turning on, and nothing in the server behaves differently because of it.
	 *
	 * No entry sets this today: RAR was the last one, and it now tracks published RFC 9396. Kept
	 * because it is catalog vocabulary rather than dead code — the next feature tracked from a draft
	 * needs it, and this comment is the only place the concept is explained.
	 */
	experimental?: boolean;
	/*
	 * The setting cannot be applied to a running server, so it takes effect at the next start.
	 *
	 * Absence is the permissive case, and that direction is deliberate: every read of every setting on
	 * this server happens at the point of use, so a new setting applies when it is saved unless
	 * somebody argues otherwise — and `restartReason` is where that argument is written. Sixty-odd
	 * explicit "this one is normal" lines would bury the one that is not.
	 *
	 * No entry sets this today. The audit behind it (specs/046) found a mechanical answer for both
	 * candidates: the per-origin counter store is resized rather than rebuilt, and the outbound
	 * monitoring client is re-armed. Kept because it is the vocabulary the next setting needs, and
	 * because the console cannot tell an operator what interrupts service without it.
	 */
	apply?: 'restart';
	/*
	 * What about this setting cannot be applied to a running server. Required whenever `apply` is set
	 * and refused otherwise — a warning without its argument is the thing an operator learns to ignore.
	 */
	restartReason?: string;
}

const CLIENT_AUTH_METHODS = [
	'client_secret_basic',
	'client_secret_jwt',
	'client_secret_post',
	'private_key_jwt',
	'none'
];

// Single source of truth for the editable settings: drives the API whitelist,
// server-side validation, and the UI form. Descriptions are condensed from the
// doc-comments in lib/configs/application.ts.
export const SETTINGS_CATALOG: SettingDescriptor[] = [
	{
		key: 'authorization.allowOmittingSingleRegisteredRedirectUri',
		domain: 'grants',
		group: 'Authorization',
		label: 'Allow omitting a single registered redirect_uri',
		summary:
			'Let a client with one registered redirect_uri omit it from requests',
		type: 'boolean',
		risk: 'security',
		description:
			'When a client has exactly one registered redirect_uri, allow authorization and token requests to omit redirect_uri and resolve it to that single value. Off by default (secure).'
	},

	{
		key: 'pkce.required',
		domain: 'request-security',
		group: 'PKCE',
		label: 'Require a PKCE code challenge',
		summary: 'Demand proof of possession on every authorization request',
		type: 'boolean',
		risk: 'security',
		description:
			'On by default, and it governs only clients that authenticate at the token endpoint: a client registered with no client authentication is always required to send a code_challenge, and no setting here changes that. Turning this off is your assertion that your authenticating clients implement the OpenID Connect nonce mechanism correctly — OAuth 2.1 permits dropping the demand only for a confidential client and only where the authorization server has that assurance. Prefer leaving it on: a code challenge is the stronger protection, because it lets this server refuse an injected authorization code before issuing any token, where nonce leaves the client to reject an ID token afterwards. The reason to turn it off is OpenID Connect Basic certification, whose test suite sends a challenge in one module of thirty-five.'
	},

	{
		key: 'par.enabled',
		domain: 'request-security',
		group: 'PAR',
		label: 'Enable PAR (RFC 9126)',
		summary: 'Serve the pushed_authorization_request endpoint',
		type: 'boolean',
		description: 'Enables the pushed_authorization_request endpoint.'
	},
	{
		key: 'par.allowUnregisteredRedirectUris',
		domain: 'request-security',
		group: 'PAR',
		label: 'Allow unregistered redirect_uris via PAR',
		summary:
			'Let authenticated PAR clients use redirect_uris they never registered',
		type: 'boolean',
		dependsOn: 'par.enabled',
		risk: 'security',
		description:
			'Lets authenticated PAR clients use unregistered redirect_uri values (no sector_identifier_uri).'
	},

	{
		key: 'dpop.enabled',
		domain: 'request-security',
		group: 'DPoP',
		label: 'Enable DPoP (RFC 9449)',
		summary:
			'Sender-constrain tokens with application-layer proof-of-possession',
		type: 'boolean',
		description:
			'Sender-constrains tokens via application-layer proof-of-possession.'
	},
	/*
	 * `dpop.nonceSecret` is deliberately absent, and this is the record of why.
	 *
	 * It is server-provisioned state, not an operator setting: the server generates a 32-byte secret at
	 * startup when its store holds none, and replaces a stored one that reads back unusable
	 * (configs/nonceSecret.ts). An operator never supplies, sees, or rotates it — so there is nothing
	 * here to edit, and its absence from this catalog is what makes the settings API unable to reach it.
	 * Pinned in both directions by test/admin/settings_catalog.spec.ts.
	 *
	 * Turning the setting below on therefore has no prerequisite an operator can fail to meet. Before
	 * this was true, arming it with no secret in place was accepted and answered every DPoP-bearing
	 * request with a 500 after the next restart.
	 */
	{
		key: 'dpop.requireNonce',
		domain: 'request-security',
		group: 'DPoP',
		label: 'Require DPoP nonce',
		summary: 'Require a server-issued nonce in every DPoP proof',
		type: 'boolean',
		dependsOn: 'dpop.enabled',
		description:
			'Requires a server-provided DPoP nonce. The secret the nonces are derived from is managed by the server; there is nothing to supply.'
	},
	/*
	 * `dpop.allowReplay` is deliberately absent, and this is the record of why.
	 *
	 * It disables DPoP proof replay detection: with it on, validateReplay skips the uniqueness check
	 * on the proof's `jti` entirely (helpers/validate_dpop.ts), so one proof can be presented any
	 * number of times. That removes the property DPoP exists to provide — an intercepted access token
	 * and proof become replayable — while discovery goes on advertising DPoP support.
	 *
	 * So there is no question an operator could answer to set it. Every direction of it removes a
	 * check, and the only callers that want it are a conformance suite replaying one proof on purpose
	 * and a person repeating a request while diagnosing something. Neither is administration, and
	 * neither reaches for a web console: both set it at startup.
	 *
	 * Hence boot configuration rather than a constant. The key stays in ApplicationConfig and
	 * validate_dpop.ts reads it unchanged, so those two uses still work and
	 * test/configuration/configuration.spec.ts still exercises both values. What its absence here
	 * removes is the console and the MCP surface: the admin PUT filters submissions against this
	 * catalog, so a key with no descriptor cannot be written through the API at all. Same technique,
	 * and the same reason, as `dpop.nonceSecret` above and `sentry.dsn` below.
	 *
	 * It was catalogued until the settings audit of 2026-09-02, where it was the one entry of
	 * sixty-two that failed the criterion recorded in sentry/dispatch.ts. Pinned in both directions by
	 * test/admin/settings_catalog.spec.ts.
	 */

	{
		key: 'introspection.enabled',
		domain: 'endpoints',
		group: 'Introspection',
		label: 'Enable Token Introspection (RFC 7662)',
		summary: 'Serve token introspection for opaque access and refresh tokens',
		type: 'boolean',
		description:
			'Enables introspection for opaque access tokens and refresh tokens.'
	},
	{
		key: 'jwtIntrospection.enabled',
		domain: 'endpoints',
		group: 'Introspection',
		label: 'JWT introspection responses (RFC 9701)',
		summary: 'Return introspection results as a signed JWT',
		type: 'boolean',
		dependsOn: 'introspection.enabled',
		description:
			'JWT responses for introspection. Requires Introspection enabled.'
	},

	{
		key: 'responseMode.jwt.enabled',
		domain: 'request-security',
		group: 'JWT Response Modes',
		label: 'Enable JARM',
		summary: 'Return authorization responses as a signed JWT (JARM)',
		type: 'boolean',
		description: 'Enables JWT Secured Authorization Responses.'
	},

	{
		key: 'fapi.enabled',
		domain: 'request-security',
		group: 'FAPI',
		label: 'Enable FAPI behaviours',
		summary:
			'Apply the extra Authorization Server behaviours of the FAPI profile',
		type: 'boolean',
		description:
			'Extra Authorization Server behaviours defined in the FAPI profile. While on, a client assertion must name this server’s issuer identifier as its only audience, sent as a string — the issuer-only rule below, made stricter. The IPSIE SL1 profile applies the same string rule.'
	},

	{
		key: 'ipsieSl1.enabled',
		domain: 'request-security',
		group: 'IPSIE SL1',
		label: 'Enforce the IPSIE SL1 profile',
		summary:
			'Apply the IPSIE SL1 rules that cannot be defaults without breaking other clients',
		type: 'boolean',
		risk: 'security',
		description:
			'Applies the OpenID Provider rules of the IPSIE SL1 profile (draft-openid-ipsie-sl1-profile §3.2.1 and the IPSIE Common Requirements §3.3). While on: redirect URIs must not use http, loopback included; a client exists only when an administrator registered it or it registered with an initial access token, and a client id that is a URL is served only from a record an administrator stored under it, never from a fetched document; only response_type=code is accepted; every access token is bound to the client’s DPoP key, at every grant; everything signed uses PS256, ES256 or EdDSA, a client that registered no algorithm is signed for PS256 and gets PS256 written when it is next saved, and client_secret_jwt is refused; acr_values is binding, so a request the sign-in cannot satisfy ends in unmet_authentication_requirements; and a client assertion’s audience must be the issuer, as a string. What it breaks: native apps on a loopback http redirect, anonymous and metadata-document registration, clients registered for RS256 or HS256, clients using client_secret_jwt or certificate-bound tokens, and relying parties that treated acr_values as a hint. Turning it on is refused until DPoP, PKCE and encryption are on, registration requires an initial access token, PAR accepts no unregistered redirect URI, and every issuer holds a PS256 signing key — check readiness first, which also lists every client the profile would refuse. A second factor on request, which SL1 also asks for, is met for people who sign in with a password and have set up an authenticator app, and for people who sign in with a passkey where the project accepts passkeys, and an application can require it with its own setting; people who sign in through a provider cannot meet it yet, and readiness lists the projects where nobody new can. The administrators’ project, account pages and SCIM connections keep working under it.'
	},

	{
		key: 'clientAuth.issuerOnlyAudience',
		domain: 'request-security',
		group: 'Client authentication',
		label: 'Accept client assertions audienced at the issuer only',
		summary:
			'Refuse a signed client credential that names anything but this issuer',
		type: 'boolean',
		risk: 'security',
		description:
			'Accepts a client assertion (private_key_jwt, client_secret_jwt) only when its audience is this server’s issuer identifier and nothing else. RFC 10070 requires this: it closes the audience-injection attack (CVE-2025-27370 and CVE-2025-27371), in which an assertion a client wrote for a malicious server, audienced at this server’s token endpoint, is spent here. On by default. While on, every client that puts the token endpoint URL, another endpoint’s URL or several values in the audience is refused with invalid_client, including CIBA clients that follow CIBA Core §7.1, which RFC 10070 did not change. Turn it off only for clients that cannot yet change, and only until they do: off, the server also accepts the token endpoint URL and the receiving endpoint’s URL, which RFC 10070 forbids, and the attack is open again. Always in force while FAPI or the IPSIE SL1 profile is on, both of which also require the audience as a string.'
	},

	{
		key: 'clientCredentials.enabled',
		domain: 'grants',
		group: 'Client Credentials',
		label: 'Enable client_credentials grant',
		summary: 'Accept grant_type=client_credentials at the token endpoint',
		type: 'boolean',
		description: 'Enables grant_type=client_credentials on the token endpoint.'
	},

	{
		key: 'tokenExchange.enabled',
		domain: 'grants',
		group: 'Token Exchange (ID-JAG)',
		label: 'Enable token exchange for ID-JAG',
		summary:
			'Let projects vouch for their people to outside authorization servers',
		type: 'boolean',
		risk: 'security',
		experimental: true,
		description:
			'Accepts grant_type=urn:ietf:params:oauth:grant-type:token-exchange for one purpose: an application holding a person’s ID token or refresh token gets an identity assertion (ID-JAG) for an outside authorization server, which trades it for its own access token with no browser and no consent screen. This is how an agent your people signed in to reaches MCP servers run by others. Nothing is issued until a project connects an outside server and says who may get what there. Turn it on when a project needs to act as its people’s identity provider for MCP; turning it off stops every new assertion at once, while assertions already issued live out their few minutes. The profile is an IETF draft, so its details may still change.'
	},
	{
		key: 'tokenExchange.idJagLifetime',
		domain: 'grants',
		group: 'Token Exchange (ID-JAG)',
		label: 'ID-JAG lifetime in seconds',
		summary: 'How long an identity assertion this server issues stays valid',
		type: 'number',
		unit: 'seconds',
		dependsOn: 'tokenExchange.enabled',
		description:
			'How long an identity assertion issued here stays valid, from 30 to 600 seconds. The outside server may present the same assertion again for a fresh access token until it expires, so this is the longest a person’s access, once ended here, can still be renewed elsewhere. Shorter means faster revocation and more exchanges; the five-minute default is what the specification’s own examples use.'
	},
	{
		key: 'jwtBearer.enabled',
		domain: 'grants',
		group: 'JWT Bearer (assertions)',
		label: 'Enable the JWT bearer grant',
		summary: 'Accept signed assertions about a person from trusted providers',
		type: 'boolean',
		risk: 'security',
		experimental: true,
		description:
			'Accepts grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer (and its DPoP-bound form, jwt-dpop): an application presents a signed assertion about a person from a sign-in provider the project trusts for it, and gets an access token for one of the project’s APIs. This is the receiving side of MCP enterprise-managed authorization — an enterprise identity provider issues the assertion (ID-JAG) and your project honours it without a browser or a consent screen. Nothing is accepted until a project marks a provider as trusted for assertions. Turning it off refuses every new presentation at once; access tokens already issued live until they expire. The ID-JAG profile is an IETF draft.'
	},
	{
		key: 'jwtBearer.maxAssertionLifetime',
		domain: 'grants',
		group: 'JWT Bearer (assertions)',
		label: 'Longest accepted assertion in seconds',
		summary: 'Refuse assertions that claim to live longer than this',
		type: 'number',
		unit: 'seconds',
		dependsOn: 'jwtBearer.enabled',
		description:
			'The longest lifetime, from issue to expiry, an assertion presented to the JWT bearer grant may claim — 60 to 3600 seconds. An assertion that claims to live longer is refused even if its signature is good, so a provider cannot hand an agent what amounts to a standing credential. The ten-minute default leaves room for the five-minute assertions identity providers usually issue plus clock skew; raise it only for a provider that genuinely issues longer ones.'
	},
	{
		key: 'refreshToken.idleTtlSeconds',
		domain: 'grants',
		group: 'Refresh tokens',
		label: 'Offline access inactivity window',
		summary:
			'How long an unused offline-access grant stays valid before expiring',
		type: 'number',
		unit: 'seconds',
		risk: 'security',
		description:
			'Inactivity timeout for active offline_access grants and refresh tokens, from 86400 (1 day) to 7776000 (90 days), default 1209600 (14 days). Each active refresh advances the grant and rotated token by this window up to refreshToken.maxTtlSeconds, so daily agents stay signed in while unused sessions time out. Must not exceed refreshToken.maxTtlSeconds.'
	},
	{
		key: 'refreshToken.maxTtlSeconds',
		domain: 'grants',
		group: 'Refresh tokens',
		label: 'Maximum offline access lifetime',
		summary: 'Hard ceiling from sign-in past which no offline grant may renew',
		type: 'number',
		unit: 'seconds',
		risk: 'security',
		description:
			'Absolute maximum lifetime from initial authorization for offline_access grants and refresh-token chains, from 1209600 (14 days) to 31536000 (365 days), default 7776000 (90 days). Active refreshes stop extending the grant once this ceiling is reached, guaranteeing every authorization stays finite. Tightening it enforces the shorter limit on existing grants at their next refresh.'
	},
	{
		key: 'refreshToken.browserMaxTtlSeconds',
		domain: 'grants',
		group: 'Refresh tokens',
		label: 'Browser SPA refresh token limit',
		summary: 'Maximum lifetime for public browser apps without sender binding',
		type: 'number',
		unit: 'seconds',
		risk: 'security',
		description:
			'Maximum refresh-token chain lifetime from initial sign-in for unauthenticated web applications without DPoP or mTLS key binding, from 86400 (1 day) to 7776000 (90 days), default 1209600 (14 days). Keeps browser XSS-exposed chains fixed rather than sliding; operator-permitted administrative MCP agents keep the sliding offline-access window instead. Must not exceed refreshToken.maxTtlSeconds.'
	},

	{
		key: 'backchannelLogout.enabled',
		domain: 'endpoints',
		group: 'Back-Channel Logout',
		label: 'Enable Back-Channel Logout',
		summary: 'Notify clients of sign-out over a back channel',
		type: 'boolean',
		description: 'Enables OIDC Back-Channel Logout features.'
	},

	{
		key: 'encryption.enabled',
		domain: 'request-security',
		group: 'Encryption',
		label: 'Enable encryption features',
		summary: 'Allow encrypted UserInfo, ID Tokens and Request Objects',
		type: 'boolean',
		description:
			'Encrypted UserInfo/ID Tokens and signed/encrypted Request Objects.'
	},

	{
		key: 'userinfo.enabled',
		domain: 'endpoints',
		group: 'UserInfo',
		label: 'Enable the UserInfo endpoint',
		summary: 'Serve the UserInfo endpoint',
		type: 'boolean',
		description: 'Enables the UserInfo endpoint.'
	},
	{
		key: 'jwtUserinfo.enabled',
		domain: 'endpoints',
		group: 'UserInfo',
		label: 'JWT UserInfo responses',
		summary: 'Return UserInfo as a signed JWT',
		type: 'boolean',
		dependsOn: 'userinfo.enabled',
		description: 'JWT responses for UserInfo. Requires UserInfo enabled.'
	},

	{
		key: 'revocation.enabled',
		domain: 'endpoints',
		group: 'Revocation',
		label: 'Enable Token Revocation (RFC 7009)',
		summary: 'Serve the token revocation endpoint',
		type: 'boolean',
		description: 'Enables Token Revocation.'
	},

	{
		key: 'globalTokenRevocation.enabled',
		domain: 'endpoints',
		group: 'Global Token Revocation',
		label: 'Enable Global Token Revocation (Okta Universal Logout)',
		summary:
			'Let an upstream identity provider sign its users out of everything here',
		type: 'boolean',
		risk: 'security',
		description:
			'Serves <issuer>/global-token-revocation at each project. An upstream identity provider of the project that you opted in (on its federation provider) can then end everything one of its users holds here: every session, refresh token and access token this server can revoke, with relying parties told by back-channel logout. The account is not deactivated; the user can sign in again. Switch it on when a project federates to Okta and you want Okta Universal Logout (Identity Threat Protection) to reach this server. The request must be a JWT signed by the provider’s own published keys; unsigned or shared-secret requests are always refused. This implements an expired individual Internet-Draft (draft-parecki-oauth-global-token-revocation-06, expired 2026-08-28) in the shape Okta sends, so its format may change. Off: the path is not served and discovery does not advertise it.'
	},

	{
		key: 'rpInitiatedLogout.enabled',
		domain: 'endpoints',
		group: 'RP-Initiated Logout',
		label: 'Enable RP-Initiated Logout',
		summary: 'Let a client start sign-out and return the user to itself',
		type: 'boolean',
		description: 'Enables OIDC RP-Initiated Logout.'
	},

	{
		key: 'claimsParameter.enabled',
		domain: 'request-security',
		group: 'Claims Parameter',
		label: 'Enable the claims parameter',
		summary: 'Accept and validate the claims request parameter',
		type: 'boolean',
		description: 'Enables use and validation of the claims parameter.'
	},

	{
		key: 'mTLS.enabled',
		domain: 'request-security',
		group: 'mTLS',
		label: 'Enable mTLS features (RFC 8705)',
		summary: 'Authenticate clients by TLS certificate',
		type: 'boolean',
		description:
			'Enables Mutual TLS client authentication / certificate-bound tokens. TLS ends at the proxy in front of this server, so the client certificate arrives in a header the proxy sets; see "Trust the proxy’s certificate header".'
	},
	{
		key: 'mTLS.trustProxyCertificateHeader',
		domain: 'request-security',
		group: 'mTLS',
		label: 'Trust the proxy’s certificate header',
		summary: 'Read the client certificate from the header the proxy sets',
		type: 'boolean',
		dependsOn: 'mTLS.enabled',
		risk: 'security',
		description:
			'Whether the client certificate is read from the `Client-Cert` header (RFC 9440) or, failing that, a base64 `x-client-cert`. This one has a wrong answer in each direction. Turn it ON only when the TLS-terminating proxy in front of this server verifies the client certificate, sets the header, and removes or overwrites any copy an incoming request already carries: with it on and a proxy that passes the header through, anyone can send a certificate — which is public — and authenticate as a self-signed TLS client or present a stolen certificate-bound token. Leave it OFF and no certificate is ever read, so the mTLS methods and certificate binding cannot succeed.'
	},
	{
		key: 'mTLS.certificateBoundAccessTokens',
		domain: 'request-security',
		group: 'mTLS',
		label: 'Certificate-bound access tokens',
		summary: 'Bind issued access tokens to the client certificate',
		type: 'boolean',
		dependsOn: 'mTLS.enabled',
		description: 'Requires mTLS enabled.'
	},
	{
		key: 'mTLS.selfSignedTlsClientAuth',
		domain: 'request-security',
		group: 'mTLS',
		label: 'self_signed_tls_client_auth method',
		summary: 'Accept the self_signed_tls_client_auth method',
		type: 'boolean',
		dependsOn: 'mTLS.enabled',
		description: 'Requires mTLS enabled.'
	},
	{
		key: 'mTLS.tlsClientAuth',
		domain: 'request-security',
		group: 'mTLS',
		label: 'tls_client_auth method',
		summary: 'Accept the tls_client_auth method',
		type: 'boolean',
		dependsOn: 'mTLS.enabled',
		description: 'Requires mTLS enabled.'
	},

	{
		key: 'deviceFlow.enabled',
		domain: 'grants',
		group: 'Device Flow',
		label: 'Enable Device Authorization Grant (RFC 8628)',
		summary:
			'Serve the device authorization grant for input-constrained devices',
		type: 'boolean',
		description: 'Enables the Device Authorization Grant.'
	},
	{
		key: 'deviceFlow.charset',
		domain: 'grants',
		group: 'Device Flow',
		label: 'User-code charset',
		summary: 'Which characters generated user codes are drawn from',
		type: 'enum',
		options: ['base-20', 'digits'],
		dependsOn: 'deviceFlow.enabled',
		description:
			'Character set for generated user codes. "digits" suits a device paired from a numeric keypad or a TV remote; "base-20" packs more entropy into the same number of characters.'
	},
	{
		key: 'deviceFlow.mask',
		domain: 'grants',
		group: 'Device Flow',
		label: 'User-code mask',
		summary: 'The shape of a generated user code',
		type: 'string',
		dependsOn: 'deviceFlow.enabled',
		description:
			'Template for user codes; * is replaced by a random charset char. Every * is one character of entropy, so shortening the template to spare the person typing it also shortens what an attacker has to guess.'
	},

	{
		key: 'ciba.enabled',
		domain: 'grants',
		group: 'CIBA',
		label: 'Enable CIBA flow',
		summary: 'Serve the client-initiated backchannel authentication flow',
		type: 'boolean',
		description: 'Enables Core CIBA flow.'
	},
	{
		key: 'ciba.deliveryModes',
		domain: 'grants',
		group: 'CIBA',
		label: 'Token delivery modes',
		summary: 'How a client collects a CIBA token once the user approves',
		type: 'string-array',
		options: ['poll', 'ping'],
		dependsOn: 'ciba.enabled',
		description: 'Supported CIBA token delivery modes.'
	},

	{
		key: 'projects.addressForms',
		domain: 'endpoints',
		group: 'Project addresses',
		label: 'Address forms',
		summary: 'Whether teams give projects a path, a subdomain, or either',
		type: 'enum',
		options: ['path', 'subdomain', 'both'],
		risk: 'security',
		description:
			'Which address a team may give a project. "path" serves it beneath this instance (https://auth.example.com/acme); "subdomain" serves it on a subdomain of this instance’s host (https://acme.auth.example.com), so every project has an origin of its own; "both" lets the team choose, with the subdomain offered first. Turn subdomains on only after you have pointed a wildcard DNS record and a wildcard TLS certificate for *.<this instance’s host> at the server: the server cannot see DNS or certificates, and without them a subdomain project is unreachable. Super administrators may always give any form, including a hostname of its own. Changing this never moves an existing project: one whose form is no longer offered keeps its address, and its team can still move it to a form that is.'
	},
	{
		key: 'projects.reservedHostnames',
		domain: 'endpoints',
		group: 'Project addresses',
		label: 'Reserved hostnames',
		summary: 'Names in your domain that no project may be given',
		type: 'string-array',
		risk: 'security',
		description:
			'Hostnames beneath this deployment’s domain that no project may be assigned. The deployment’s own canonical host is always refused and does not need listing; this is for everything else you run under the same domain — a marketing site, a status page, a staging instance — which this server has no way to discover. Empty by default, deliberately: a guess would either refuse a name you meant to use for a tenant or admit one that shadows something you already serve. Names are compared in normalised form, so case and a trailing dot do not matter. A project subdomain is refused when its full name is listed here.'
	},

	{
		key: 'plans.enabled',
		domain: 'plans',
		group: 'Enforce plans',
		label: 'Enforce plans',
		summary: 'Limit what each team may create by its project’s plan',
		type: 'boolean',
		description:
			'Turns on the limits of each project’s plan: how many projects an administrator may own, how many applications and APIs a project may hold, whether it may use enterprise sign-in or name its own address, and the monthly active users at which it stops accepting new self-service sign-ups. Turn it on for a public instance where anyone may register as an administrator; leave it off for your own organisation’s instance. Limits apply only to a new creation, and never to a super administrator or a System project: nothing that already exists is switched off, and no existing user is ever refused a sign-in. Every project already records its plan, so turning this on changes no data, and turning it off keeps every assignment and the catalogue for next time.'
	},
	{
		key: 'plans.regularTeamsPerAdministrator',
		domain: 'plans',
		group: 'Enforce plans',
		label: 'Teams per administrator',
		summary: 'How many regular teams one administrator may own',
		type: 'number',
		unit: 'teams',
		dependsOn: 'plans.enabled',
		description:
			'The number of regular teams one administrator may own while plans are on, counted over every team in which they have the owner role. Their personal team never counts. A team has no plan of its own, so this is one number for the whole instance rather than a plan limit. Lowering it removes nobody from a team they already own; it only refuses the next team, or the next time someone would make them an owner.'
	},

	{
		key: 'requestObjects.enabled',
		domain: 'request-security',
		group: 'Request Objects',
		label: 'Enable Request Objects (JAR)',
		summary: 'Accept authorization parameters inside a signed request object',
		type: 'boolean',
		description: 'Enables the request (Request Object) parameter.'
	},
	{
		key: 'requestObjects.requireSignedRequestObject',
		domain: 'request-security',
		group: 'Request Objects',
		label: 'Require signed request objects',
		summary:
			'Refuse authorization requests that are not signed request objects',
		type: 'boolean',
		dependsOn: 'requestObjects.enabled',
		description:
			'Requires signed request objects for all authorization requests.'
	},

	{
		key: 'resourceIndicators.enabled',
		domain: 'request-security',
		group: 'Resource Indicators',
		label: 'Enable Resource Indicators (RFC 8707)',
		summary: 'Let a client name the resource server a token is meant for',
		type: 'boolean',
		description: 'Enables Resource Indicators features.'
	},

	{
		key: 'richAuthorizationRequests.enabled',
		domain: 'request-security',
		group: 'Rich Authorization Requests',
		label: 'Enable RAR (RFC 9396)',
		summary: 'Accept fine-grained authorization_details on a request',
		type: 'boolean',
		description:
			'Enables the authorization_details parameter, per RFC 9396 (published May 2023). Requires at least one authorization details type below, and requires Resource Indicators — details are only assigned to an access token bound to a resource server.'
	},
	{
		key: 'richAuthorizationRequests.types',
		domain: 'request-security',
		group: 'Rich Authorization Requests',
		label: 'Authorization details types',
		summary: 'The authorization details types this server accepts',
		type: 'json',
		dependsOn: 'richAuthorizationRequests.enabled',
		description:
			'The authorization details types this server accepts, as a map of type identifier to a descriptor: {"https://scheme.example/payment":{"label":"Initiate a payment","fields":{"actions":{"required":true,"allowed":["initiate"]}},"allowUnknownFields":false}}. `label` is what the consent screen shows. Constraints may only name the RFC 9396 §2 common fields (actions, locations, datatypes, privileges, identifier); `identifier` is single-valued so it takes `required` only. Unknown fields are refused unless a type opts in.'
	},

	{
		key: 'cors.enabled',
		domain: 'signin-abuse',
		group: 'CORS',
		label: 'Enable cross-origin access for browser clients',
		summary: 'Let browser apps read responses from this server',
		type: 'boolean',
		risk: 'security',
		description:
			'Lets browser-based apps read responses from the metadata and key endpoints, and from the endpoints listed on an application’s browser origins. Closure normally comes from data — an application with no origins grants nothing — so this is an incident kill switch rather than the usual control.'
	},

	{
		key: 'clientAddress.source',
		domain: 'signin-abuse',
		group: 'Caller address',
		label: 'How this server is reached',
		summary: 'Where the caller’s address comes from',
		type: 'enum',
		options: ['automatic', 'direct', 'fly', 'cloudflare', 'listed'],
		risk: 'security',
		description:
			'Decides the one address every request is attributed to, which the rate limits, the mail limit and the error store all use. A proxy header such as X-Forwarded-For is believed only when the connection comes from a proxy this choice trusts, because anyone can write one. "automatic" fits a server reached directly and a server behind nginx, a container ingress or a cloud load balancer on a private network: it trusts private-network connections and reads the address the nearest one recorded. "direct" believes no header. "fly" is for Fly.io, whose edge sets Fly-Client-IP; under "automatic" every Fly caller would look like one address and be refused together. "cloudflare" is for Cloudflare in front, directly or before your own proxy. "listed" trusts the proxy addresses you list below. A wrong choice either lets a caller pick its own address and escape every limit, or puts all callers into one allowance; the check below this setting shows what the server sees for you.'
	},
	{
		key: 'clientAddress.trustedProxies',
		domain: 'signin-abuse',
		group: 'Caller address',
		label: 'Trusted proxy addresses',
		summary: 'Proxy addresses or ranges trusted under “listed”',
		type: 'string-array',
		risk: 'security',
		description:
			'Only for "listed": the addresses or ranges (203.0.113.10, 203.0.113.0/24, 2001:db8::/32) of the proxies in front of this server that have public addresses. Private-network proxies are trusted without listing. List only machines you run or pay for: a listed address can name any caller it likes. At most 64 entries.'
	},

	{
		key: 'rateLimit.enabled',
		domain: 'signin-abuse',
		group: 'Rate limiting',
		label: 'Refuse a calling origin that exceeds its request allowance',
		summary: 'Refuse a caller that exceeds its request allowance',
		type: 'boolean',
		risk: 'security',
		description:
			'Refuses requests from one origin past its allowance inside a window, before the endpoint does any work. Allowances are tiered by route class, so the token endpoint and a static asset are not held to the same number. On by default; turn it off as an incident kill switch if it starts refusing traffic it should not.'
	},
	{
		key: 'rateLimit.maxTrackedOrigins',
		domain: 'signin-abuse',
		group: 'Rate limiting',
		label: 'Origins remembered per route class',
		summary: 'How many callers each route class tracks at once',
		type: 'number',
		unit: 'origins',
		dependsOn: 'rateLimit.enabled',
		description:
			'How many distinct origins each class tracks at once, capping the limiter’s own memory. Bounded on purpose: the key comes from the caller, so an unbounded tally would itself become the memory-exhaustion vector this feature exists to prevent. Past the bound the least recently seen origin is forgotten and gets a fresh allowance. Lower it on a small machine.'
	},
	{
		key: 'rateLimit.strict.max',
		domain: 'signin-abuse',
		group: 'Rate limiting',
		label: 'Strict allowance — requests per window',
		summary: 'Allowance for token, authorization and other costly routes',
		type: 'number',
		unit: 'requests',
		dependsOn: 'rateLimit.enabled',
		description:
			'Applies to the unauthenticated and expensive surface: token issuance, authorization, dynamic registration, device and CIBA, and every end-user door that checks a secret or sends mail. Raise it if a legitimate server-to-server integration behind a single address, or many users behind one corporate NAT, start seeing refusals.'
	},
	{
		key: 'rateLimit.strict.windowSeconds',
		domain: 'signin-abuse',
		group: 'Rate limiting',
		label: 'Strict allowance — window length in seconds',
		summary: 'Window the strict allowance is measured over',
		type: 'number',
		unit: 'seconds',
		dependsOn: 'rateLimit.enabled',
		description:
			'The period the strict allowance is measured over. A caller timing requests around the boundary can send close to twice the allowance across two adjacent windows; that is normal for this kind of limit and not a defect.'
	},
	{
		key: 'rateLimit.ordinary.max',
		domain: 'signin-abuse',
		group: 'Rate limiting',
		label: 'Ordinary allowance — requests per window',
		summary: 'Allowance for userinfo, admin and other ordinary routes',
		type: 'number',
		unit: 'requests',
		dependsOn: 'rateLimit.enabled',
		description:
			'Applies to everything not classified strict or public: userinfo, introspection, revocation, the administration API, the MCP surface, and the rest of the end-user screens. Any endpoint added without an explicit classification lands here, so it is sized for a mixed session rather than for one endpoint.'
	},
	{
		key: 'rateLimit.ordinary.windowSeconds',
		domain: 'signin-abuse',
		group: 'Rate limiting',
		label: 'Ordinary allowance — window length in seconds',
		summary: 'Window the ordinary allowance is measured over',
		type: 'number',
		unit: 'seconds',
		dependsOn: 'rateLimit.enabled',
		description: 'The period the ordinary allowance is measured over.'
	},
	{
		key: 'rateLimit.public.max',
		domain: 'signin-abuse',
		group: 'Rate limiting',
		label: 'Public allowance — requests per window',
		summary: 'Allowance for assets, discovery and the key set',
		type: 'number',
		unit: 'requests',
		dependsOn: 'rateLimit.enabled',
		description:
			'Applies to the cheap public surface — static assets, the discovery document, the key set — and to every cross-origin preflight. Sized to clear the administration console’s full page-and-asset load from one address. Raise it if the console stutters while loading.'
	},
	{
		key: 'rateLimit.public.windowSeconds',
		domain: 'signin-abuse',
		group: 'Rate limiting',
		label: 'Public allowance — window length in seconds',
		summary: 'Window the public allowance is measured over',
		type: 'number',
		unit: 'seconds',
		dependsOn: 'rateLimit.enabled',
		description: 'The period the public allowance is measured over.'
	},

	/*
	 * Three numbers and no switch. `dependsOn` is deliberately unset on all three: there is nothing to
	 * depend on, because the throttle has no `enabled` key — it is a security boundary, and an
	 * incident kill switch for it is a switch that reopens the vulnerability. Out-of-range values are
	 * refused by the same validator the server boots through, so the console cannot save a setting the
	 * server would not start with.
	 */
	{
		key: 'loginThrottle.failureCap',
		domain: 'signin-abuse',
		group: 'Login throttle',
		label: 'Failed password attempts allowed per window',
		summary: 'Wrong passwords one address may try before sign-in shuts',
		type: 'number',
		unit: 'attempts',
		description:
			'How many wrong passwords one address may submit before the sign-in door shuts for that address. Once shut it refuses every attempt, including one with the correct password, until the window ends — and the refusal looks exactly like an ordinary wrong password, so it tells an attacker nothing. Raising this hands a guessing attack proportionally more tries; lowering it locks out people who mistype. Matches the verification code’s attempt cap by default.'
	},
	{
		key: 'loginThrottle.windowSeconds',
		domain: 'signin-abuse',
		group: 'Login throttle',
		label: 'First lockout length in seconds',
		summary: 'How long sign-in shuts the first time an address runs out',
		type: 'number',
		unit: 'seconds',
		description:
			'How long the door stays shut the first time an address runs out of attempts, and the length each further lockout doubles from. This is also the shortest wait an honest user who trips the throttle will face, so it is the number to lower if legitimate lockouts are the complaint. A project that requires a one-time code stays at this length however often it is tripped, because a guessed password there does not sign anyone in.'
	},
	{
		key: 'loginThrottle.windowCeilingSeconds',
		domain: 'signin-abuse',
		group: 'Login throttle',
		label: 'Longest lockout length in seconds',
		summary: 'The longest sign-in will ever shut for one address',
		type: 'number',
		unit: 'seconds',
		description:
			'The longest the door will ever shut, however many times one address has run out of attempts. With the defaults the lockouts run 15 → 30 → 60 minutes, which holds a sustained attack to roughly 120 guesses a day. Cannot be shorter than the first lockout, and cannot exceed 24 hours — beyond that the counter would be forgotten before its own lockout ended, which would reopen the door. Someone locked out this long can still get straight back in by completing a password reset.'
	},
	{
		key: 'mail.requestsPerCallerPerHour',
		domain: 'signin-abuse',
		group: 'Mail',
		label: 'Mail requests per caller per hour',
		summary:
			'How many emails one caller can ask this server to send in an hour',
		type: 'number',
		unit: 'requests',
		risk: 'security',
		description:
			'How many password reset requests, sign-ups and verification resends one address may make in an hour, across every project. Each recipient already has its own cooldown and daily cap; this bounds how many different people one caller can have mailed in your name. Every such request counts, whether or not an email went out, so the limit says nothing about which addresses have accounts. Past it, the visitor is asked to try again later and no email is sent. Raise it if many honest users share one address, such as an office or a school behind one connection. From 1 to 10 000.'
	},

	/*
	 * The switch stands alone: which providers exist, and whether any is enabled, is per-bucket data
	 * reached through the bucket's own routes rather than a setting here. Catalogued because a feature an
	 * operator cannot turn on without editing the database is not a feature they have.
	 */
	{
		key: 'federation.enabled',
		domain: 'signin-abuse',
		group: 'Federation',
		label: 'Enable sign-in through an upstream identity provider',
		summary: 'Let a project offer sign-in through an upstream provider',
		type: 'boolean',
		description:
			'Lets a project offer sign-in through external OpenID Providers configured on that project, alongside or instead of its password form. Off by default: this is the only capability that lets an outside party’s assertion produce a session here, and with it off no federation route is served and no provider button renders, whatever a project holds. Configuring providers stays available either way, so a provider can be prepared before switching this on and removed after switching it off.'
	},

	/*
	 * The one capability whose subject is this console rather than the OAuth surface: it decides
	 * whether an AI agent may administer the instance. Grouped on its own so it cannot be mistaken
	 * for a protocol feature toggled during conformance work.
	 */
	{
		key: 'mcp.enabled',
		domain: 'integrations',
		group: 'Administration',
		label: 'Enable the administrative MCP control plane',
		summary: 'Let an AI agent administer this server over MCP',
		type: 'boolean',
		description:
			'Serves this control plane to an AI agent over MCP at /mcp, as an OAuth 2.1 protected resource of this server. An agent acts as the administrator who authorized it and gets exactly that account’s permissions: every operation runs through the same routes, the same checks and the same audit trail as the console, and each entry records both the operator and the agent. Deleting a project is withheld from agents entirely and stays console-only. Off by default — with it off, neither /mcp nor its metadata document is served.'
	},

	/*
	 * Three of these five are deviation flags (Constitution Principle I), and each description says what
	 * it departs from and which identity systems stop working in the other position, because an operator
	 * has to be able to decide from this page alone (specs/070 FR-034b). The rationale for each default is
	 * in wiki/concepts/scim-provisioning.md.
	 */
	{
		key: 'scim.enabled',
		domain: 'integrations',
		group: 'SCIM provisioning',
		label: 'Enable SCIM 2.0 provisioning',
		summary: 'Let an enterprise directory manage a project’s users over SCIM',
		type: 'boolean',
		description:
			'Serves SCIM 2.0 /Users at each project’s <issuer>/scim/v2, so an enterprise directory such as Microsoft Entra ID or Okta can create, update, deactivate and delete the project’s end users through a provisioning connection you set up on the project. A deactivation over SCIM ends the user’s sessions and tokens at once. Off by default, because it lets a third party’s system write to end-user accounts. With it off no SCIM path or metadata document is served; connections can still be prepared and are kept.'
	},
	{
		key: 'scim.secretCredentials',
		domain: 'integrations',
		group: 'SCIM provisioning',
		label: 'Allow client-secret credentials for SCIM',
		summary: 'Used by Entra and Okta OAuth modes; a deviation from IPSIE §4.1',
		type: 'boolean',
		dependsOn: 'scim.enabled',
		risk: 'security',
		description:
			'Lets a provisioning connection hold a client secret and obtain its SCIM token with it. Microsoft Entra ID’s OAuth2 Client Credentials Grant and Okta’s OAuth 2 client-credentials mode both authenticate this way, so turning this off stops those connections from obtaining a token. A replaced secret keeps working until the directory has moved to the new one, at most 24 hours. The OpenID IPSIE SCIM profile (§4.1) requires a signed JWT client assertion instead, which the key credential provides — turn this off if you certify against IPSIE and no connection uses a secret. Turning it off does not delete secrets; turning it back on restores them.'
	},
	{
		key: 'scim.staticTokens',
		domain: 'integrations',
		group: 'SCIM provisioning',
		label: 'Allow static tokens for SCIM',
		summary:
			'For directories without an OAuth option; a deviation from IPSIE §4.1',
		type: 'boolean',
		dependsOn: 'scim.enabled',
		risk: 'security',
		description:
			'Lets a provisioning connection hold a bearer token that the directory presents directly — for an Okta organisation without the OAuth 2 option for SCIM (its HTTP Header mode), or Entra’s long-lived bearer mode. Turning this off disconnects every connection that uses one. Each token expires after 90 days or a year, chosen when it is issued (RFC 7644 §7.4), and a replaced token keeps working until the directory has moved to the new one. The OpenID IPSIE SCIM profile (§4.1) requires a short-lived OAuth access token instead — turn this off if you certify against IPSIE and no connection uses a static token. A static token is stored only as a hash; turning this setting off does not delete it.'
	},
	{
		key: 'scim.strict',
		domain: 'integrations',
		group: 'SCIM provisioning',
		label: 'Strict SCIM: refuse non-conformant requests',
		summary:
			'On only to certify against the profiles; breaks Entra and Okta defaults',
		type: 'boolean',
		dependsOn: 'scim.enabled',
		risk: 'security',
		description:
			'Off (the default), the server accepts the request forms Entra ID and Okta actually send: a PATCH without a path, an operation name in capitals, true or false written as a string, a manager given as a bare id or cleared with an empty string, attributes this server does not store (they are ignored), a password (ignored, never stored), and SCIM OAuth client secrets in the token request body (`client_secret_post`). On, each of those is refused (token body secrets with 401; SCIM request tolerances with 400) and the server declares conformance to the SCIM 2.0 Interoperability Profile (§6.5.1.1) and the OpenID IPSIE SCIM profile (§4.1, §6.1.2). Turn it on only if you certify against those profiles: with it on, Okta cannot deactivate users or create them, and Entra with its default attribute mappings fails.'
	},
	{
		key: 'scim.rateLimit.max',
		domain: 'integrations',
		group: 'SCIM provisioning',
		label: 'Per-connection allowance — requests per window',
		summary: 'SCIM requests one connection may send per window',
		type: 'number',
		unit: 'requests',
		dependsOn: 'scim.enabled',
		description:
			'How many SCIM requests one provisioning connection may send per window before it receives 429 with Retry-After. Counted per connection, not per address, because Entra and Okta send many customers’ traffic from a few addresses. Must allow at least 25 requests a second together with the window (an IPSIE requirement); a lower value is refused. The default, 3,000 a minute, is 50 a second.'
	},
	{
		key: 'scim.rateLimit.windowSeconds',
		domain: 'integrations',
		group: 'SCIM provisioning',
		label: 'Per-connection allowance — window length in seconds',
		summary: 'Window the per-connection SCIM allowance is measured over',
		type: 'number',
		unit: 'seconds',
		dependsOn: 'scim.enabled',
		description:
			'The period the per-connection SCIM allowance is measured over. A longer window absorbs a directory’s bursts — an initial import sends far more than its steady rate — at the cost of letting one connection spend the whole allowance at once.'
	},

	{
		key: 'errorStore.enabled',
		domain: 'diagnostics',
		group: 'Error Store',
		label: 'Record internal server faults',
		summary: 'Keep a durable record of unexpected internal faults',
		type: 'boolean',
		description:
			'Keeps a durable record of unexpected internal faults so a failure can be diagnosed after it happened rather than only while it is happening. Routine client rejections — a bad grant, a wrong password, an expired code — are correct behaviour and are never recorded, so every entry is a defect. Off by default; with it off nothing is written and the /admin/api/errors paths are not served at all.'
	},
	{
		key: 'errorStore.retentionDays',
		domain: 'diagnostics',
		group: 'Error Store',
		label: 'Retention window (days)',
		summary: 'How long a recorded fault is kept',
		type: 'number',
		unit: 'days',
		dependsOn: 'errorStore.enabled',
		description:
			'How long a recorded fault is kept. The window runs from when the fault was last seen, not when it was first seen, so a fault that is still happening does not age out mid-life.'
	},
	{
		key: 'errorStore.maxGroups',
		domain: 'diagnostics',
		group: 'Error Store',
		label: 'Maximum distinct faults retained',
		summary: 'How many distinct faults are kept at once',
		type: 'number',
		unit: 'faults',
		dependsOn: 'errorStore.enabled',
		description:
			'How many distinct faults are kept. At the limit the least recently seen fault is evicted — never the oldest by creation, which would discard a long-running problem in favour of one that happened once this morning.'
	},
	{
		key: 'errorStore.samplesPerGroup',
		domain: 'diagnostics',
		group: 'Error Store',
		label: 'Occurrences kept per fault',
		summary: 'Full occurrences retained per distinct fault',
		type: 'number',
		unit: 'occurrences',
		dependsOn: 'errorStore.enabled',
		description:
			'How many full occurrences are retained for each distinct fault: the earliest, plus the most recent ones. The occurrence count stays exact however many are discarded — this bounds the detail kept, never the tally.'
	},
	{
		key: 'errorStore.queueDepth',
		domain: 'diagnostics',
		group: 'Error Store',
		label: 'Pending write queue depth',
		summary: 'How many records may await writing',
		type: 'number',
		unit: 'records',
		dependsOn: 'errorStore.enabled',
		description:
			'How many records may await writing. Recording never delays a response, so faults are queued rather than written inline — which makes this also the loss bound: an abruptly killed process can lose at most this many records, and a full queue counts what it could not accept so an operator can see that recording fell behind.'
	},
	{
		key: 'errorStore.originCaptureLevel',
		domain: 'diagnostics',
		group: 'Error Store',
		label: 'Caller address detail',
		summary: 'How much of the caller address a record keeps',
		type: 'enum',
		options: ['omitted', 'anonymized', 'full'],
		dependsOn: 'errorStore.enabled',
		description:
			'How much of the caller’s network address a record keeps, because an address is personal data. "omitted" stores none and says so; "anonymized" stores a value that cannot be reversed to the address but is still the same for two requests from one origin, so a single misbehaving deployment is still identifiable; "full" stores the address. Defaults to anonymized.'
	},

	/*
	 * `sentry.dsn` is deliberately absent, and this is the record of why.
	 *
	 * It is the ingestion credential of the receiving project, and this catalog is the read surface:
	 * `stateFor` builds the settings response by iterating these descriptors, so a key described here
	 * is a key returned to the console. The credential is write-only by requirement — a read reports
	 * whether one is stored and never what it is — so it is served by /admin/api/settings/sentry
	 * instead, and the generic PUT refuses it for free because it has no descriptor to validate
	 * against. Same technique, and same reason, as `dpop.nonceSecret` above.
	 */
	{
		key: 'telemetry.enabled',
		domain: 'integrations',
		group: 'Usage reporting',
		label: 'Send a daily anonymous usage report',
		summary: 'Tell the FoxAuth maintainers, once a day, what this server runs',
		type: 'boolean',
		description:
			"Once a day this server sends FoxTrust one small report: its FoxAuth version, runtime and database, which feature settings are on, and rough ranges of how many projects, applications, APIs, administrators and active users it has and how many tokens and server errors it produced the day before. It never sends a name, an email, a hostname, the issuer, an address, an identifier of a person or the value of any setting. It also carries this server's public instance key, which lets FoxTrust give the server a key for looking up addresses without an account. The exact last report is shown below. On by default; turning it off changes nothing else."
	},
	{
		key: 'attackReports.enabled',
		domain: 'integrations',
		group: 'Attack reporting',
		label: 'Report attacking addresses to FoxTrust',
		summary:
			'Send FoxTrust, once an hour, the addresses that attacked this server',
		type: 'boolean',
		description:
			'Once an hour this server sends FoxTrust the IP addresses that attacked it in the hour before: password guessing at the sign-in page, wrong client secrets, wrong SCIM or MCP credentials, floods past the rate limit, mass password-reset or sign-up requests, and scanners asking for files such as /.env. Each address goes with how many times it did each of these and nothing else: no account, password, path, header or body. An address is sent only after it crosses a threshold an honest visitor does not reach, only if it is a public internet address, and an IPv6 address only as its /64 network. FoxTrust combines the reports of many servers into a list of attacking addresses, which protects every server, a legitimate interest in network and information security (GDPR Recital 49). The exact last report is shown below, and every field is listed at foxauth.dev/docs/reference/attack-reports. On by default and independent of usage reporting. Turn it off while you test your own server, so your testing address is not reported.'
	},
	{
		key: 'attackerList.enabled',
		domain: 'integrations',
		group: 'Attack reporting',
		label: "Use FoxTrust's list of known password-guessing addresses",
		summary:
			'Download, every hour, the addresses FoxTrust saw guessing passwords, so projects can refuse them',
		type: 'boolean',
		/*
		 * In the Attack reporting group with `dependsOn`, so the console cannot offer it while reporting is
		 * off and turns it off with reporting: the list is built from what instances report, and
		 * validateConfiguration refuses the combination anyway.
		 */
		dependsOn: 'attackReports.enabled',
		description:
			"Every hour each server process downloads FoxTrust's signed list of addresses seen guessing passwords in the last 7 days and checks its signature before using it. Each project then chooses, on its Sign-in tab, what happens when a password sign-in comes from one of those addresses: nothing, counting only (the default, so nobody is blocked automatically), or refusing it once that address has also failed passwords on this server. Federated sign-in, password reset, sign-up and every token endpoint are never affected. The download sends FoxTrust nothing about this server except, while usage reporting is on, its FoxAuth version. A list that cannot be downloaded or is more than 3 hours old is not used, so nobody is refused because of it. On by default on fresh deployments; explicit opt-outs are preserved on upgrade. Needs attack reporting, because the list is built from what servers report."
	},
	{
		key: 'networkFacts.enabled',
		domain: 'integrations',
		group: 'Network facts',
		label: 'Network facts from FoxTrust',
		summary:
			'Keep Tor, VPNs, hosting or chosen countries out of paths at your proxy, judged on FoxTrust data',
		type: 'boolean',
		description:
			"Each server process downloads FoxTrust's signed snapshot of what is known about internet addresses: a full file once a day (about 13 MB) and an update every hour (~25-43 MB memory and ~60 MB/day download per process), and checks the signature of each before using it. Projects can then add network facts to \"From where\" in the conditions of an app behind the proxy or an API checked at the proxy: not from Tor, a commercial VPN, or hosting and clouds, and only from or not from chosen countries. For a condition, the address of a person is only looked up inside this server and sent nowhere, and a person's activity keeps the country and categories found for it; FoxTrust learns only that the file was downloaded (and, while usage reporting is on, this server's FoxAuth version). The network owner, region and city of the addresses people's activity records are a separate lookup at FoxTrust's API, under Look up network owner and location at FoxTrust. Countries come from DB-IP (CC BY 4.0). If the download is turned off, or the snapshot is more than 26 hours old, every path with a network facts condition is closed until a fresh snapshot loads; ordinary sign-ins and proxy paths without network facts conditions are unaffected. On by default on fresh deployments; turn it off here on memory- or bandwidth-constrained servers."
	},
	{
		key: 'addressLookup.enabled',
		domain: 'integrations',
		group: 'Network owner and location',
		label: 'Look up network owner and location at FoxTrust',
		summary:
			"Show whose network and where beside the addresses people's activity records",
		type: 'boolean',
		/*
		 * Not `dependsOn` usage reporting: a key already received keeps working after reporting is turned off; only a
		 * first key needs a week of reports (specs/136 research R9, R10), which the status beside it says.
		 */
		description:
			"Looks up the network owner (AS number and name), region and city of the addresses people's activity records, administrators' sign-ins included, so each sign-in and refusal shows them beside the address. Only those addresses are sent, in batches of up to 100, once a minute at most, with this server's FoxTrust key and nothing about the person; a non-public address never. FoxTrust keeps none of the addresses it is asked about; for these lookups you are the controller and RedFox Software (FoxTrust) your processor, under FoxTrust's terms (https://foxtrust.dev/terms). This server keeps only the AS number and name, the region and the city, on the activity record, for its 90 days. The key needs no account: this server asks for one itself, about a week after its daily usage reports start carrying its instance key, so usage reporting must be on until then. 1,000 lookups a day; past that, records carry no owner or location until the next UTC day. On by default. Turning it off stops every lookup and request for a key; a key already received is kept."
	},

	{
		key: 'personActivity.enabled',
		domain: 'diagnostics',
		group: "People's activity",
		label: "Record people's activity",
		summary:
			'Keep sign-ins, what the proxy refused and what people used behind it, per person, for 90 days',
		type: 'boolean',
		description:
			"Keeps, on each person's Activity tab: every sign-in (when, to which application, how, from which network address, FoxTrust's country and network kind when network facts are on, the network owner, region and city looked up at FoxTrust while address lookup is on, and the browser and system family); every failed sign-in where the account was known (a wrong password or code, a locked or deactivated account, a missing code or an unverified email address); every time an app behind your proxy or an API checked at it asked the person to sign in again or refused them, with the reason; and what the person used there: one entry per app, or per API and application, and day, with the first and last time and, for an API, the tools of its table they called, never with an address. Never a request's path or query string, never a raw browser string, never a token. The address is the one this server attributes the caller to, the same as its rate limits: behind a proxy it does not trust (Caller address, above), every sign-in shows the proxy's address. At a proxy, a person's address is kept only when the proxy proves with the project's proxy key that it passes it; at an API, never. Each record is kept 90 days after it was last updated, survives a lock, a deactivation and Sign out everywhere, and is deleted with the person and with the project. Reading it is recorded in the audit trail once per reader, person and day. For the administrators' project only sign-ins and refused sign-ins are kept: a super administrator reads them under Administrators, Accounts, Sign-ins, each read recorded in the audit trail too, and every administrator sees their own last ten, without addresses, from their email at the top of the console. Sign-ins and refusals are written once a minute and what people used every five minutes: a crash loses up to the last minute, or five for use. On by default. Turning it off stops new recording and drops what is waiting; what is kept stays readable until it expires. It does not stop counting monthly active people, which a request your proxy lets through also counts."
	},

	{
		key: 'sentry.enabled',
		domain: 'diagnostics',
		group: 'Error Store',
		label: 'Report recorded faults to Sentry',
		summary: 'Also send every recorded fault to a Sentry project',
		type: 'boolean',
		/*
		 * In the Error Store group rather than one of its own, because reporting genuinely requires
		 * recording — the outbound event is projected from the internal record, so there is nothing to
		 * report without one. Grouping it here makes `dependsOn` express that: the console cannot offer
		 * the toggle until the store is on, which is the order checkSentry enforces anyway. Filed under
		 * its own heading it read as an independent capability, and the first thing an operator learned
		 * otherwise was a refusal on save.
		 */
		dependsOn: 'errorStore.enabled',
		description:
			'Sends every fault the error store records to an external Sentry project, so a failure raises an alert instead of waiting to be found here. This is an additional destination, never an alternative: the fault is recorded locally first and the outbound event is built from that record, which is why this cannot be switched on unless the error store is. Only the endpoint, the kind of failure and the reference are sent — never a request URL, header, cookie, body, or any end-user identity. Off by default; requires the ingestion credential below.'
	},
	/*
	 * `sentry.environment`, `sentry.release` and `sentry.queueDepth` are deliberately absent too, for
	 * a different reason than the credential: they are not secret, they are simply not the operator's
	 * to choose. The first two are facts about the deployment (NODE_ENV, the package version), so a
	 * field for either would only let the console and the deployment disagree. The queue depth is a
	 * rail against a pathological burst rather than a throughput knob, and there is no question an
	 * operator could answer to set it — sentry/dispatch.ts holds it as a constant and records why.
	 * The card reports all three read-only.
	 */

	{
		key: 'registration.enabled',
		domain: 'endpoints',
		group: 'Registration',
		label: 'Enable Dynamic Client Registration',
		summary: 'Let a client register itself at runtime',
		type: 'boolean',
		description:
			'Enables Dynamic Client Registration (RFC 7591, OIDC Dynamic Client Registration): a client registers itself at runtime and is stored as an application. The MCP authorization specification (2026-07-28) deprecates this for MCP clients and keeps it only for clients that cannot host a metadata document; accepting a URL as a client identifier is the path it recommends instead. Turn this on for MCP clients that still need it, or for other clients that register themselves. Switching it off stops new registrations; clients already registered keep working.'
	},
	{
		key: 'registration.issueRegistrationAccessToken',
		domain: 'endpoints',
		group: 'Registration',
		label: 'Issue registration access token',
		summary: 'Issue a registration access token to a new client',
		type: 'boolean',
		dependsOn: 'registration.enabled',
		description: 'Whether a registration access token is issued.'
	},

	{
		key: 'clientIdMetadataDocument.enabled',
		domain: 'endpoints',
		group: 'Client identity documents',
		label: 'Accept a URL as a client identifier',
		summary: 'Let a client identify itself with a document it hosts',
		type: 'boolean',
		description:
			'Accepts an https URL carrying a path component as a `client_id`, retrieves the JSON document it names, and uses that as the metadata for the client — creating no client record at all. Implemented to the OAuth Client ID Metadata Document draft -03, this is the registration path the MCP authorization specification (2026-07-28) recommends for a client with no prior relationship, and it is what lets an agent host connect with nothing to configure. Off by default because switching it on lets an unauthenticated caller make this server issue an outbound HTTP request; the egress is bounded (private, loopback and link-local addresses refused, no redirect followed, a 200 response required, 5 KB, short timeout) and the cache headers on the retrieved document bound how long it is reused. Advertised as `client_id_metadata_document_supported` only while this is on, because a client checks for that member before attempting the mechanism and falls back otherwise.'
	},

	{
		key: 'registrationManagement.enabled',
		domain: 'endpoints',
		group: 'Registration Management',
		label: 'Enable registration management (RFC 7592)',
		summary: 'Let a registered client update or delete itself',
		type: 'boolean',
		description: 'Enables update/delete for dynamically registered clients.'
	},
	{
		key: 'registrationManagement.rotateRegistrationAccessToken',
		domain: 'endpoints',
		group: 'Registration Management',
		label: 'Rotate registration access token',
		summary: 'Issue a fresh registration access token on each update',
		type: 'boolean',
		dependsOn: 'registrationManagement.enabled',
		description: 'Enables registration access token rotation.'
	},

	{
		key: 'conformIdTokenClaims',
		domain: 'grants',
		group: 'ID Token',
		label: 'Conform ID Token claims',
		summary:
			'Carry end-user claims in an ID Token only where the spec requires',
		type: 'boolean',
		risk: 'security',
		description:
			'When on, an ID Token carries End-User claims only where the requested response_type is id_token. Turning it off includes scope-derived claims in ID Tokens issued from other response types. On by default (spec-conformant).'
	},
	{
		key: 'idToken.relyingPartySessionLifetime',
		domain: 'grants',
		group: 'ID Token',
		label: 'Application session lifetime',
		summary:
			'How long an application may keep a session before sending the person back',
		type: 'number',
		unit: 'seconds',
		risk: 'security',
		description:
			'Every ID Token carries session_expiry: the moment the application must send the person back through this server, which then checks again that they may still sign in — not deactivated, not locked. This is how far after the token is issued that moment lies, from 300 seconds (the IPSIE SL1 minimum) to 1209600 (this server’s own session lifetime). Shorter means a person removed here loses access to applications sooner, at the cost of more round trips; most return without a prompt while their session here lasts. A sign-in through an outside provider that states its own session end is never promised longer. 24 hours by default, the longest NIST SP 800-63B-4 recommends at AAL2. Applications that do not read session_expiry ignore it.'
	},

	{
		key: 'scopes',
		domain: 'endpoints',
		group: 'Discovery',
		label: 'Supported scopes',
		summary: 'Scopes advertised in discovery',
		type: 'string-array',
		description: 'Scopes advertised in discovery. Must include openid.'
	},
	{
		key: 'claims',
		domain: 'endpoints',
		group: 'Discovery',
		label: 'Claims and the scopes that release them',
		summary: 'Which claims each scope releases, and which stand alone',
		type: 'json',
		description:
			'Which end-user claims this server can release, and under which scope, e.g. {"openid":["sub"],"profile":["name","given_name","family_name"],"email":["email","email_verified"],"acr":null,"sid":null,"auth_time":null,"iss":null}. A member whose value is a list of claim names defines a scope: that scope is advertised in discovery and a client granted it receives those claims. A member whose value is null is a claim of its own, released when requested by name. `openid` is required and always carries `sub`. `amr` (the authentication methods a sign-in used), `auth_time` and `acr` (when the person authenticated, and which context that satisfied) and `session_expiry` (when an application must send the person back) are always supported and need no entry here: every ID token carries them, and listing or omitting them changes nothing. A claim an end user holds but no entry names is never released, which is why the claims you set on an account in a project reach a client only once a scope here names them. A new instance maps `profile`, `email` and `phone` to their OpenID Connect Core §5.4 claims, which is what a provisioned profile is released under; an instance that saved this setting before keeps exactly what it saved.'
	},
	{
		key: 'consent.scopeDescriptions',
		domain: 'endpoints',
		group: 'Discovery',
		label: 'Descriptions of custom scopes',
		summary:
			'What each of your own scopes lets an app do, as the consent page says it',
		type: 'json',
		description:
			'What each scope this instance defines lets an application do, in the words the consent page shows the person deciding, e.g. {"billing":"see your invoices and payment history"}. Write it to follow "The app will be able to": a verb, then what it acts on. Keys must be scopes defined under Supported scopes or Claims, and never a standard OpenID Connect scope (openid, profile, email, address, phone, offline_access, groups) — the page describes those itself. A requested scope with no description is still shown, by its technical name, under "Other permissions — not described", which is honest but tells the person nothing. To remove a scope that has a description, remove the description in the same save. Scopes of a protected resource you declared are described on that resource, not here.'
	},
	{
		key: 'acrValues',
		domain: 'endpoints',
		group: 'Discovery',
		label: 'Authentication context values',
		summary:
			'Which acr value each authentication this server can distinguish is reported as',
		type: 'json',
		description:
			'Which Authentication Context Class Reference each authentication this server can distinguish is reported as, e.g. {"password":"1","multi_factor":"2","phishing_resistant":"phr","federated":"3"}. The server owns the distinctions and which one meets which; you own the names: a relying party compares the value it receives as a string, so values your applications already expect are what belong here. `acr_values_supported` is derived from these, so what is advertised is always what a sign-in can actually produce; the phishing-resistant value is advertised only by a project that accepts passkeys. Every distinction needs a value, no two may share one, and "0" is reserved by the specification for an authentication carrying no confidence that the same person is there. A password with a code from an authenticator app reports the multi-factor context, and a project can require one from everyone. A sign-in with a full passkey reaches the phishing-resistant context, which meets every requirement of the multi-factor one; an application is told it only when it asks for it (acr_values or the acr claim), and otherwise the multi-factor context, so an application that compares acr for equality keeps working. When an application names values, it is told the strongest of them the sign-in met; a sign-in confirmed with a device code, or on a back channel, never reaches the phishing-resistant context. An application can require either with its own setting, “Require two-step sign-in” or “Require a passkey”. A federated sign-in never asks for this server’s code, meets only the federated context, and reports it.'
	},
	{
		key: 'clientAuthMethods',
		domain: 'endpoints',
		group: 'Discovery',
		label: 'Client authentication methods',
		summary: 'Client authentication methods advertised in discovery',
		type: 'string-array',
		options: CLIENT_AUTH_METHODS,
		description:
			'token_endpoint_auth_methods_supported (mTLS methods added when enabled).'
	}
];

/*
 * The catalog by key. Here rather than in the routes that first needed it, because the question
 * "what does this setting say about itself" now has three askers — the settings route, the Sentry
 * card's route and the apply path — and a second map built somewhere else is a second answer.
 */
export const CATALOG_BY_KEY = new Map<string, SettingDescriptor>(
	SETTINGS_CATALOG.map((d) => [d.key as string, d])
);

/*
 * Whether a setting takes effect when it is saved, read from the catalog and nowhere else.
 *
 * A key the catalog does not describe is not editable through any surface, so it never reaches a
 * caller of this; answering `true` for one keeps the question total rather than inventing a third
 * state nobody can act on.
 */
export function appliesOnSave(key: string): boolean {
	return CATALOG_BY_KEY.get(key)?.apply !== 'restart';
}
