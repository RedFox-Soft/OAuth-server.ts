import {
	configStore,
	dpopNonceSecretStore,
	pairwiseSaltStore
} from '../adapters/index.js';
import { validateConfiguration, type Configuration } from './configuration.js';
import { resolveNonceSecret } from './nonceSecret.js';
// Import-free module, so this adds no runtime edge into the adapters or the models.
import { DEFAULT_ACR_VALUES, withPhishingResistant } from '../consts/acr.js';
import type { UserCodeCharset } from '../helpers/user_codes.js';
import type { ClientAddressSource } from '../consts/client_address.js';
import { initPairwiseSalt } from './pairwiseSalt.js';
import {
	DEFAULT_REFRESH_BROWSER_MAX_TTL_SECONDS,
	DEFAULT_REFRESH_IDLE_TTL_SECONDS,
	DEFAULT_REFRESH_MAX_TTL_SECONDS,
	setRefreshLifetimePolicy
} from './liveTime.js';
import { SUPPORTED_LANGUAGES } from '../i18n/languages.js';
import type { OIDCContext } from '../helpers/oidc_context.js';

/* A registration policy: reads the request and may adjust the client properties being registered. */
export type RegistrationPolicy = (
	oidc: OIDCContext<Record<string, unknown>>,
	properties: Record<string, unknown>
) => unknown;

/* A constraint on one RFC 9396 §2 field of an authorization details type. */
/* Which address forms a tenant may give a project (specs/101); a super administrator is never limited. */
export type ProjectAddressForms = 'path' | 'subdomain' | 'both';

export type RarFieldConstraint = { required?: boolean; allowed?: string[] };

/* One authorization details type this server accepts; described at `richAuthorizationRequests.types`. */
export type RarTypeDescriptor = {
	label: string;
	fields?: Record<string, RarFieldConstraint>;
	allowUnknownFields?: boolean;
	validate?: (oidc: OIDCContext, detail: unknown, client: unknown) => unknown;
};

/* `claims`: a standalone claim (null), or a scope naming its claims as a list or a claim map. */
export type ClaimsSetting = Record<
	string,
	null | string[] | Record<string, null>
>;

/* Members added to the discovery document; any other member extends it as given. */
export type DiscoveryExtensions = {
	claim_types_supported?: string[];
	claims_locales_supported?: string[];
	display_values_supported?: string[];
	op_policy_uri?: string;
	op_tos_uri?: string;
	service_documentation?: string;
	ui_locales_supported?: string[];
	[member: string]: unknown;
};

/*
 * A default typed as the setting it belongs to. Written bare in the object literal below, `undefined`,
 * `false` or `true` would type a setting that also takes a string, a function or a map as just that
 * literal's type, and nothing else could be assigned to it. A function result, because a typed `const`
 * initialised to such a value is narrowed to it all the same.
 */
function setting<T>(value: T): T {
	return value;
}
const discoveryDefaults: DiscoveryExtensions = {
	claim_types_supported: ['normal'],
	claims_locales_supported: undefined,
	display_values_supported: undefined,
	op_policy_uri: undefined,
	op_tos_uri: undefined,
	service_documentation: undefined,
	// The languages end-user pages are written in (specs/097): a fact of this build, not a setting.
	ui_locales_supported: [...SUPPORTED_LANGUAGES]
};

export const ApplicationConfig = {
	/*
	 * authorization.allowOmittingSingleRegisteredRedirectUri
	 *
	 * title: Allow omitting the redirect_uri parameter when only a single one is registered for a client.
	 *
	 * description: When enabled, an authorization request (and the authorization-code token exchange)
	 * that omits redirect_uri is resolved to the client's sole registered redirect_uri. This is a
	 * deviation from strict OAuth 2.1 (which expects redirect_uri present); it is isolated behind this
	 * named flag and defaults to disabled (secure-by-default) so omission is an explicit opt-in.
	 */
	'authorization.allowOmittingSingleRegisteredRedirectUri': false,

	/*
	 * pkce.required
	 *
	 * title: Require a PKCE code challenge on every authorization request.
	 *
	 * description: When enabled — the default — an authorization request for `response_type=code` must
	 * carry a `code_challenge`. Disabling it relaxes that demand for clients that authenticate at the
	 * token endpoint, and for those clients only.
	 *
	 * This flag exists because the OpenID Connect Basic certification profile sends a challenge in one
	 * of its thirty-five modules, so the other thirty-four are refused before they test anything. It is
	 * not a departure from OAuth 2.1: §7.5.1.1 defines the carve-out itself, permitting an authorization
	 * server to stop enforcing `code_challenge`/`code_verifier` when BOTH of two criteria hold — the
	 * client is a confidential client, and "in the specific deployment and the specific request, there
	 * is reasonable assurance by the authorization server that the client implements the OpenID Connect
	 * nonce mechanism properly". RFC 9700 §2.1.1 states the same split from the other side: public
	 * clients MUST use PKCE, for confidential clients it is RECOMMENDED.
	 *
	 * The two criteria are discharged differently, and that asymmetry is the whole design:
	 *
	 * The FIRST is enforced here, in code, per request, and cannot be switched off by anyone — a client
	 * registered `token_endpoint_auth_method: 'none'` is refused for omitting a challenge whatever this
	 * flag says (lib/helpers/pkce.ts). Two first-party clients on every instance are public, the admin
	 * console and the reserved MCP agent, so a flag that reached them would let a conformance setting
	 * weaken sign-in to this server's own control plane.
	 *
	 * The SECOND is the operator's declaration, made by turning this off, which is why the settings
	 * catalog description says what they are asserting rather than only what they are disabling. A
	 * per-request proxy — demand a `nonce` whenever the challenge is absent — was considered and
	 * rejected: `nonce` is OPTIONAL in the code flow under OIDC Core 3.1.2.1 and the Basic plan contains
	 * a module that omits it, so the proxy would re-erect the same wall one module further along.
	 */
	'pkce.required': true,

	/*
	 * pushedAuthorizationRequests
	 *
	 * title: [`RFC9126`](https://www.rfc-editor.org/rfc/rfc9126.html) - OAuth 2.0 Pushed Authorization Requests (`PAR`)
	 *
	 * description: Enables the use of `pushed_authorization_request_endpoint` defined by the Pushed
	 * Authorization Requests RFC.
	 */
	'par.enabled': false,
	/*
	 * allowUnregisteredRedirectUris
	 *
	 * description: Allows unregistered redirect_uri values to be used by authenticated clients using PAR that do not use a `sector_identifier_uri`.
	 */
	'par.allowUnregisteredRedirectUris': false,

	/*
	 * features.dPoP
	 *
	 * title: [`RFC9449`](https://www.rfc-editor.org/rfc/rfc9449.html) - OAuth 2.0 Demonstration of Proof-of-Possession at the Application Layer (`DPoP`)
	 *
	 * description: Enables `DPoP` - mechanism for sender-constraining tokens via a
	 * proof-of-possession mechanism on the application level.
	 */
	'dpop.enabled': false,
	/**
	 * features.dPoP.nonceSecret
	 *
	 * description: The secret every server-provided DPoP nonce is derived from. A 32-byte Buffer.
	 *
	 * Server-owned state, not an operator setting: it is deliberately absent from the admin settings
	 * catalog, and since the settings API filters submissions against that catalog, no operator can
	 * reach it. The server provisions one at startup when its store holds none (configs/nonceSecret.ts),
	 * so this is `undefined` only in the instant before that resolution runs — never while serving.
	 *
	 * An in-process bootstrap may supply one, which is the only way a value arrives from outside, and
	 * is how the test suite pins a fixed secret. A supplied value that is not 32 bytes is ignored in
	 * favour of the stored one rather than being fatal.
	 *
	 * The widening is needed because the initial value is `undefined` while the resolved value is byte
	 * material; TypeScript infers the literal's type from the initialiser alone, and there is no way to
	 * annotate one property of an object literal in place. `Uint8Array` rather than `Buffer` for the
	 * reason given on isUsableNonceSecret: a Buffer is one, and a structured clone of this object
	 * downgrades it to one.
	 */
	'dpop.nonceSecret': undefined as Uint8Array | undefined,
	/**
	 * features.dPoP.requireNonce
	 *
	 * description: Determine whether a DPoP nonce is required or not.
	 */
	'dpop.requireNonce': false,
	/**
	 * features.dPoP.allowReplay
	 *
	 * description: Controls whether DPoP Proof Replay Detection is used or not.
	 */
	'dpop.allowReplay': false,

	/*
	 * features.introspection
	 *
	 * title: [`RFC7662`](https://www.rfc-editor.org/rfc/rfc7662.html) - OAuth 2.0 Token Introspection
	 *
	 * description: Enables Token Introspection for:
	 *   - opaque access tokens
	 *   - refresh tokens
	 */
	'introspection.enabled': false,

	/*
	 * features.jwtResponseModes
	 *
	 * title: [JWT Secured Authorization Response Mode (`JARM`)](https://openid.net/specs/oauth-v2-jarm-final.html)
	 *
	 * description: Enables JWT Secured Authorization Responses
	 */
	'responseMode.jwt.enabled': false,

	/*
	 * features.fapi
	 *
	 * title: Financial-grade API Security Profile (`FAPI`)
	 *
	 * description: Enables extra Authorization Server behaviours defined in FAPI that cannot be
	 * achieved by other configuration options.
	 *
	 * '2.0' Enables behaviours from [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)
	 */
	'fapi.enabled': false,

	/*
	 * ipsieSl1.enabled
	 *
	 * title: IPSIE SL1 profile ([draft-openid-ipsie-sl1-profile](https://openid.github.io/ipsie-openid-sl1/draft-openid-ipsie-sl1-profile.html) §3.2.1,
	 * IPSIE Common Requirements §3.3)
	 *
	 * description: Applies the OpenID Provider rules of IPSIE Session Lifetime level 1 that cannot be defaults:
	 * no `http` redirect URIs, clients only by preregistration, `response_type=code` only, DPoP-bound access
	 * tokens at every grant, only PS256, ES256 and EdDSA for anything signed (PS256 when a client registered
	 * none), binding `acr_values`, and a client-assertion audience that is the issuer as a string.
	 *
	 * Each rule departs from a text in force — RFC 8252 §7.3 (loopback `http` for native apps), MCP
	 * Authorization's registration guidance (anonymous registration, metadata-document clients), OIDC Core
	 * §3.1.2.1 (`acr_values` is voluntary) and OIDC Registration (RS256 when no algorithm is registered) — so
	 * they sit behind this one switch (constitution, Principle I). Turning it on is refused until DPoP, PKCE,
	 * encryption and registration's initial access token are in place, PAR accepts no unregistered redirect
	 * URI, and every issuer holds a PS256 signing key.
	 */
	'ipsieSl1.enabled': false,

	/*
	 * clientAuth.issuerOnlyAudience
	 *
	 * title: Issuer-only audience for client assertions ([RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html) §4, §5)
	 *
	 * description: A `private_key_jwt` or `client_secret_jwt` assertion is accepted only when its `aud`
	 * is this server's issuer identifier and nothing else (a string, or a one-element array). This closes
	 * the audience-injection attack (CVE-2025-27370, CVE-2025-27371) that RFC 10070 answers: an assertion
	 * a client wrote for a malicious server, audienced at this server's token endpoint, can no longer be
	 * spent here.
	 *
	 * On by default since RFC 10070 was published (November 2026), which requires it and removes RFC 9126
	 * §2's duty to accept the token and PAR endpoint URLs. On, it still departs from CIBA Core §7.1, which
	 * RFC 10070 does not update and which says the OP "MUST accept" its token endpoint and Backchannel
	 * Authentication Endpoint URLs. Off is the compatibility setting for clients that cannot yet change,
	 * and departs from RFC 10070. Always in force while `fapi.enabled` or `ipsieSl1.enabled` is on, which
	 * additionally require a string.
	 */
	'clientAuth.issuerOnlyAudience': true,

	/*
	 * features.clientCredentials
	 *
	 * title: [`RFC6749`](https://www.rfc-editor.org/rfc/rfc6749.html#section-1.3.4) - Client Credentials
	 *
	 * description: Enables `grant_type=client_credentials` to be used on the token endpoint.
	 */
	'clientCredentials.enabled': false,

	/*
	 * tokenExchange.enabled
	 *
	 * title: [`RFC8693`](https://www.rfc-editor.org/rfc/rfc8693.html) - Token Exchange, as the ID-JAG
	 * profile (draft-ietf-oauth-identity-assertion-authz-grant-04)
	 *
	 * description: Lets a project vouch for its people to an outside authorization server: an application
	 * holding a person's ID token or refresh token exchanges it for an Identity Assertion JWT
	 * Authorization Grant that the outside server trades for its own access token. Nothing is issued until
	 * a project connects an outside server. Off by default because the profile is still a draft.
	 */
	'tokenExchange.enabled': false,
	/*
	 * tokenExchange.idJagLifetime
	 *
	 * description: Seconds an ID-JAG this server issues stays valid, 30 to 600. The outside server may
	 * re-submit it for a fresh access token until then (ID-JAG §4.4.3), so this is the longest a person's
	 * access, once ended here, can still be renewed elsewhere.
	 */
	'tokenExchange.idJagLifetime': 300,

	/*
	 * jwtBearer.enabled
	 *
	 * title: [`RFC7523`](https://www.rfc-editor.org/rfc/rfc7523.html) - JWT Bearer authorization grant
	 * (as updated by [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html)), including ID-JAG and `jwt-dpop`
	 *
	 * description: Lets a project accept signed assertions about a person from a sign-in provider it
	 * trusts and answer them with an access token for one of its APIs — the receiving side of MCP
	 * enterprise-managed authorization. Nothing is accepted until a project trusts a provider for it.
	 */
	'jwtBearer.enabled': false,
	/*
	 * jwtBearer.maxAssertionLifetime
	 *
	 * description: The longest an assertion presented to the JWT bearer grant may live (`exp − iat`), 60 to
	 * 3600 seconds. RFC 7521 §5.2 lets a server refuse one "unreasonably far in the future"; this is how far
	 * that is, so a provider cannot hand out what amounts to a standing credential.
	 */
	'jwtBearer.maxAssertionLifetime': 600,

	/*
	 * features.backchannelLogout
	 *
	 * title: [`OIDC Back-Channel Logout 1.0`](https://openid.net/specs/openid-connect-backchannel-1_0-final.html)
	 *
	 * description: Enables Back-Channel Logout features.
	 */
	'backchannelLogout.enabled': false,

	/*
	 * features.encryption
	 *
	 * description: Enables encryption features such as receiving encrypted UserInfo responses,
	 * encrypted ID Tokens and signing/encrypting Request Objects.
	 */
	'encryption.enabled': false,

	/*
	 * features.jwtIntrospection
	 *
	 * title: [JWT Response for OAuth Token Introspection - RFC9701](https://www.rfc-editor.org/rfc/rfc9701.html)
	 *
	 * description: Enables JWT responses for Token Introspection features. Only available in
	 * conjunction with `introspection.enabled`.
	 */
	'jwtIntrospection.enabled': false,

	/*
	 * features.jwtUserinfo
	 *
	 * description: Enables JWT responses for the UserInfo endpoint. Only available in conjunction
	 * with `userinfo.enabled`.
	 */
	'jwtUserinfo.enabled': false,

	/*
	 * features.revocation
	 *
	 * title: [`RFC7009`](https://www.rfc-editor.org/rfc/rfc7009.html) - OAuth 2.0 Token Revocation
	 *
	 * description: Enables Token Revocation.
	 */
	'revocation.enabled': false,

	/*
	 * globalTokenRevocation.enabled
	 *
	 * title: Global Token Revocation (Okta Universal Logout)
	 *
	 * description: Serves `<issuer>/global-token-revocation` at each bucket, through which a bucket's
	 *   upstream identity provider — one an administrator opted in — ends everything a user holds here.
	 *
	 * Off by default: it lets a third party end any of its users' sessions here, and it implements an
	 * individual Internet-Draft (draft-parecki-oauth-global-token-revocation-06) that expired unadopted on
	 * 2026-08-28, in the shape Okta Universal Logout sends. Isolated behind this flag for that reason
	 * (Constitution Principle I); see wiki/concepts/global-token-revocation.md.
	 */
	'globalTokenRevocation.enabled': false,

	/*
	 * features.userinfo
	 *
	 * description: Enables the UserInfo endpoint.
	 */
	'userinfo.enabled': true,

	/*
	 * features.rpInitiatedLogout
	 *
	 * title: [`OIDC RP-Initiated Logout 1.0`](https://openid.net/specs/openid-connect-rpinitiated-1_0-final.html)
	 *
	 * description: Enables RP-Initiated Logout features.
	 */
	'rpInitiatedLogout.enabled': true,

	/*
	 * features.claimsParameter
	 *
	 * title: [`claims` parameter](https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter)
	 *
	 * description: Enables the use and validations of the `claims` parameter.
	 */
	'claimsParameter.enabled': false,

	/*
	 * features.mTLS
	 *
	 * title: [`RFC8705`](https://www.rfc-editor.org/rfc/rfc8705.html) - OAuth 2.0 Mutual TLS Client Authentication and Certificate-Bound Access Tokens
	 *
	 * description: Enables specific features from the Mutual TLS specification.
	 */
	'mTLS.enabled': false,
	/*
	 * features.mTLS.certificateBoundAccessTokens
	 *
	 * description: Enables Mutual TLS Client Certificate-Bound Tokens.
	 */
	'mTLS.certificateBoundAccessTokens': false,
	/*
	 * features.mTLS.selfSignedTlsClientAuth
	 *
	 * description: Enables the `self_signed_tls_client_auth` client authentication method.
	 */
	'mTLS.selfSignedTlsClientAuth': false,
	/*
	 * features.mTLS.tlsClientAuth
	 *
	 * description: Enables the `tls_client_auth` client authentication method.
	 */
	'mTLS.tlsClientAuth': false,
	/*
	 * Whether a client certificate forwarded by the TLS-terminating proxy in a request header is
	 * believed. TLS ends at the proxy, so a header is the only way a certificate reaches this server —
	 * and a header is something any caller can send. RFC 9440 has the proxy remove or overwrite the
	 * field on every incoming request; whether it does is a property of the deployment this server
	 * cannot see, so it is the operator's to state. Off: no certificate header is read at all.
	 */
	'mTLS.trustProxyCertificateHeader': false,

	/*
	 * features.deviceFlow
	 *
	 * title: [`RFC8628`](https://www.rfc-editor.org/rfc/rfc8628.html) - OAuth 2.0 Device Authorization Grant (Device Flow)
	 *
	 * description: Enables Device Authorization Grant features.
	 */
	'deviceFlow.enabled': false,
	/*
	 * features.deviceFlow.charset
	 *
	 * description: Character set for generated user codes — `base-20` or `digits`.
	 */
	'deviceFlow.charset': setting<UserCodeCharset>('base-20'),
	/*
	 * features.deviceFlow.mask
	 *
	 * description: Template for generated user codes; `*` is replaced by random chars from the charset.
	 */
	'deviceFlow.mask': '****-****',

	/*
	 * features.ciba
	 *
	 * title: [OIDC Client Initiated Backchannel Authentication Flow (`CIBA`)](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0-final.html)
	 *
	 * description: Enables Core `CIBA` Flow.
	 */
	'ciba.enabled': false,
	/*
	 * features.ciba.deliveryModes
	 *
	 * description: Supported token delivery modes — any of `poll`, `ping`.
	 */
	'ciba.deliveryModes': ['poll'],
	/*
	 * projects.reservedHostnames
	 *
	 * description: Hostnames beneath this deployment's domain that no project may be given, beyond the
	 * canonical host itself — which is always refused and need not be listed. Empty by default because
	 * the server cannot infer it: what else lives in an operator's domain is a fact about their DNS, not
	 * about this process, and a guess here would either refuse a name they meant to use or admit one
	 * that shadows something they run.
	 */
	'projects.reservedHostnames': [] as string[],
	/*
	 * projects.addressForms
	 *
	 * description: Which address forms an administrator who is not a super administrator may give a
	 * project: a path beneath this instance (`path`), a subdomain of its host (`subdomain`), or either
	 * (`both`). `path` by default because a subdomain answers only once the operator has pointed a wildcard
	 * DNS record and a wildcard certificate at the instance, and the server cannot see whether they have.
	 * Read when an address is chosen, never when a request is served, so changing it moves no project.
	 */
	'projects.addressForms': setting<ProjectAddressForms>('path'),

	/*
	 * plans.enabled
	 *
	 * description: Whether the plan of each project limits what its team may create (specs/102). Off by default:
	 * a self-hosted instance has no tenants to limit, and with it off nothing is checked and no plan is shown to
	 * anyone but a super administrator. Never refuses a sign-in, only a new creation or a new self-service sign-up.
	 */
	'plans.enabled': false,
	/*
	 * plans.regularTeamsPerAdministrator
	 *
	 * description: How many regular teams one administrator may own while plans are on. Instance-wide rather than
	 * per plan, because a team has no plan of its own. A personal team never counts.
	 */
	'plans.regularTeamsPerAdministrator': 1,

	/*
	 * features.requestObjects
	 *
	 * title: [`JAR`](https://www.rfc-editor.org/rfc/rfc9101.html) - JWT Secured Authorization Request
	 *
	 * description: Enables the use and validation of the `request` (Request Object) parameter.
	 */
	'requestObjects.enabled': false,
	/*
	 * features.requestObjects.requireSignedRequestObject
	 *
	 * description: Makes signed request objects required for all authorization requests.
	 */
	'requestObjects.requireSignedRequestObject': false,

	/*
	 * features.resourceIndicators
	 *
	 * title: [`RFC8707`](https://www.rfc-editor.org/rfc/rfc8707.html) - Resource Indicators for OAuth 2.0
	 *
	 * description: Enables Resource Indicators features.
	 */
	'resourceIndicators.enabled': true,

	/*
	 * features.richAuthorizationRequests
	 *
	 * title: [`RFC9396`](https://www.rfc-editor.org/rfc/rfc9396.html) - OAuth 2.0 Rich Authorization Requests
	 *
	 * description: Enables the use of the `authorization_details` parameter.
	 */
	'richAuthorizationRequests.enabled': false,
	/*
	 * features.richAuthorizationRequests.types
	 *
	 * description: The authorization details types this server accepts, as a map of type identifier to
	 * a serializable descriptor:
	 *
	 *   {
	 *     'https://scheme.example/payment': {
	 *       label: 'Initiate a payment',            // required — what the consent screen shows
	 *       fields: {                               // optional constraints on the RFC 9396 §2 fields
	 *         actions: { required: true, allowed: ['initiate', 'status'] },
	 *         locations: {}, datatypes: {}, privileges: {},
	 *         identifier: { required: false }       // single-valued: no `allowed`
	 *       },
	 *       allowUnknownFields: false               // default — §5 requires refusing unknown fields
	 *     }
	 *   }
	 *
	 * The identifier is opaque: §2.1 leaves it to the server and recommends a collision-resistant
	 * namespace such as a URI. Every member is JSON, so the map round-trips through storage and the
	 * admin settings API. A per-type `validate` function may still be supplied in an in-process
	 * bootstrap as an escape hatch for semantics a descriptor cannot express; it is optional, and a
	 * rejection from it surfaces as `invalid_authorization_details`. Enabling the feature with an empty
	 * map fails validation, because every request would then be refused.
	 */
	'richAuthorizationRequests.types': setting<Record<string, RarTypeDescriptor>>(
		{}
	),

	/*
	 * cors
	 *
	 * title: Cross-Origin Resource Sharing for browser-based clients
	 *
	 * description: Enables the CORS layer: public metadata endpoints answer any origin, and the
	 * endpoints a browser app calls directly answer origins listed on the calling application's own
	 * `corsOrigins`. Defaults to enabled because closure is achieved by data — an application with no
	 * origins grants nothing, so a fresh deployment is closed with this on. It exists as an incident
	 * kill switch. There is deliberately no `cors.maxAge` companion: the preflight cache lifetime is
	 * dictated by browser behaviour, not by deployment, and would be the first numeric key here.
	 */
	'cors.enabled': true,

	/*
	 * rateLimit
	 *
	 * title: Per-origin request rate limiting
	 *
	 * description: Refuses requests from a calling origin that exceeds its allowance inside a window,
	 * before the endpoint does any work. Allowances are tiered by route class rather than blanket: a
	 * number tight enough to protect the token endpoint would refuse the admin console's asset burst.
	 * Defaults to enabled — an authorization server reachable from the internet with no volume limit at
	 * all is the condition this exists to end — and the switch is here as an incident kill switch.
	 *
	 * Counting is per instance and held in memory, never persisted. Two consequences the operator
	 * documentation states rather than hides: with N machines serving concurrently the effective
	 * allowance is N times the configured value, and an instance restart clears every counter it held.
	 * This is therefore a resource protection, not a security boundary — the properties that must hold
	 * absolutely live in the per-identity throttles (lib/helpers/rate_window.ts, verification attempt
	 * caps), which this leaves untouched.
	 */
	'rateLimit.enabled': true,
	/*
	 * clientAddress.source
	 *
	 * description: How a request reaches this server, which decides the one address every limit and record
	 * attributes it to (lib/helpers/caller_address.ts). A forwarded header is believed only on a connection
	 * from a proxy the choice trusts, because anyone can write one: "automatic" trusts proxies on a private
	 * network and reads the rightmost X-Forwarded-For entry they did not add; "direct" believes no header;
	 * "fly" reads Fly-Client-IP, which Fly's edge overwrites (the rightmost X-Forwarded-For entry on Fly is
	 * the app's own address, so "automatic" would see one caller there); "cloudflare" also trusts
	 * Cloudflare's published ranges; "listed" also trusts the operator's own. Defaults to "automatic", which
	 * is right both directly exposed and behind an ordinary proxy; an existing instance is carried over from
	 * the boolean this replaced by the 2026-10-29-client-address-source migration.
	 */
	'clientAddress.source': setting<ClientAddressSource>('automatic'),
	/*
	 * clientAddress.trustedProxies
	 *
	 * description: The proxy addresses or ranges ("address" or "address/prefix") trusted under "listed",
	 * for a proxy with a public address that is not Cloudflare. Ignored under every other choice.
	 */
	'clientAddress.trustedProxies': [] as string[],
	/*
	 * rateLimit.maxTrackedOrigins
	 *
	 * description: How many origins each route class remembers at once. Bounded because the key is
	 * client-supplied: an unbounded counter map is itself the memory-exhaustion vector the limiter was
	 * added to prevent, and on a 1 GB machine that is strictly worse than having no limiter. When the
	 * bound is reached the least recently seen origin is evicted and gets a fresh allowance, which fails
	 * open under an address-rotation flood the limiter cannot stop anyway, and never fails closed
	 * against honest traffic.
	 */
	'rateLimit.maxTrackedOrigins': 10000,
	/*
	 * rateLimit.strict.*
	 *
	 * description: The allowance for the unauthenticated and expensive surface — token issuance,
	 * authorization, dynamic registration, device and CIBA, and every end-user door that verifies a
	 * secret or sends mail. Set at the issue's own sixty per minute rather than tighter: a confidential
	 * client's backend behind one address doing legitimate token exchanges is the false-refusal case
	 * that matters, and sixty a minute still stops a flood cold, since a flood is thousands a second.
	 */
	'rateLimit.strict.max': 60,
	'rateLimit.strict.windowSeconds': 60,
	/*
	 * rateLimit.ordinary.*
	 *
	 * description: The allowance for everything not otherwise classified — userinfo, introspection,
	 * revocation, the admin plane, the MCP surface, and the rest of the interaction screens. This is the
	 * class an unclassified route falls into, so it is sized for a mixed browser-and-backend session
	 * rather than for any one endpoint.
	 */
	'rateLimit.ordinary.max': 300,
	'rateLimit.ordinary.windowSeconds': 60,
	/*
	 * rateLimit.public.*
	 *
	 * description: The allowance for the cheap public surface — static assets, discovery metadata, the
	 * key set — and for every preflight, whatever it precedes. Sized to clear the admin console's full
	 * page-and-asset load comfortably: these responses are static documents, so limiting them tightly
	 * would break discovery for a whole NAT before it protected anything.
	 */
	'rateLimit.public.max': 1200,
	'rateLimit.public.windowSeconds': 60,

	/*
	 * loginThrottle
	 *
	 * title: Brute-force throttle on the password sign-in door
	 *
	 * description: Counts failed password attempts per bucket-and-address pair and shuts that door once
	 * the cap is reached, refusing every further attempt — including one carrying the correct password —
	 * until the window elapses. Each further exhaustion shuts it for longer, doubling to the ceiling.
	 * The refusal is the ordinary "invalid username or password" page: it reveals neither the throttle
	 * nor whether the address exists, and it costs no password hashing, so a flood against one address
	 * stops being a CPU cost as well as stopping being a guessing opportunity.
	 *
	 * Unlike `rateLimit` this is persisted through the adapter, so it holds across restarts and across
	 * concurrently serving machines. That is the difference between a resource protection and a
	 * security boundary, and it is why THERE IS DELIBERATELY NO `loginThrottle.enabled`: an incident
	 * kill switch here is a switch that returns the server to the vulnerability. The keys below are
	 * bounded to a range in which the protection still means something (lib/configs/configuration.ts)
	 * instead of accepting a value that disables it.
	 *
	 * A counter is cleared by a verifying password, and by a *completed* password reset — consuming the
	 * emailed secret proves control of the address, which is the escape an attacker guessing passwords
	 * does not have. A bucket that requires a second factor stays at the first window however often it
	 * is exhausted: a guessed password there is not a sign-in, and the reserved admin bucket has no
	 * self-service reset to escape with.
	 */

	/*
	 * loginThrottle.failureCap
	 *
	 * description: Failed password attempts tolerated per window for one address. Matches the
	 * verification code's attempt cap, so the server has one answer to "how many tries does a secret
	 * get". Raising it hands an attacker proportionally more guesses per window; lowering it locks out
	 * users who mistype. Capped at 100 because that is where the protection stops being one.
	 */
	'loginThrottle.failureCap': 5,
	/*
	 * loginThrottle.windowSeconds
	 *
	 * description: How long the door stays shut the first time an address exhausts the cap, and the
	 * base the escalation doubles from. Also the flat window for a bucket that requires a second
	 * factor. This doubles as an honest user's shortest lockout, so it is the number to lower if
	 * legitimate lockouts are the complaint.
	 */
	'loginThrottle.windowSeconds': 900,
	/*
	 * loginThrottle.windowCeilingSeconds
	 *
	 * description: The longest the door will shut, however many windows an address has exhausted. With
	 * the defaults the curve is 15 → 30 → 60 minutes, holding a sustained attacker to about 120 guesses
	 * a day. This is also an honest user's worst case if they cannot use a password reset, which is why
	 * it is not larger: the counter's own retention (24h from the last failure) bounds it from above,
	 * and the validator refuses a ceiling below the first window.
	 */
	'loginThrottle.windowCeilingSeconds': 3600,

	/*
	 * mail.requestsPerCallerPerHour
	 *
	 * description: How many requests one caller address may make in a UTC hour that ask this server to
	 * send mail to an address the caller names: password reset requests, self-service registrations and
	 * verification resends, across every project (lib/mail_limit/). The per-recipient cooldown and daily
	 * cap bound how often one person is mailed; nothing else bounds how many people one caller can have
	 * mailed in the operator's name. Every such request counts, whatever its outcome, so the limit cannot
	 * be read to learn which addresses have accounts. Held in the datastore, so it is one limit for the
	 * instance however many machines serve it. Ten is above what an honest visitor needs (a reset asked
	 * for twice, a registration and a resend) and far below what abuse needs.
	 */
	'mail.requestsPerCallerPerHour': 10,

	/*
	 * federation
	 *
	 * title: Upstream OIDC federation — let end users sign in through an external identity provider
	 *
	 * description: Enables per-bucket federated sign-in: a bucket may carry generic OIDC providers, and
	 * its login page offers them alongside (or instead of) the password form. This server acts as a
	 * relying party on the upstream provider — OIDC Core/Discovery 1.0 with PKCE where the provider
	 * advertises it — and discards the upstream's access and refresh tokens once the identity assertion
	 * verifies.
	 *
	 * Defaults to disabled because it is the only feature here that lets an outside party's assertion
	 * produce a session on this server: off, no `/federation/*` route is served and no provider control
	 * renders, whatever any bucket holds. The routes that *configure* providers are deliberately not
	 * gated by this, so an operator can prepare a provider before switching it on — and can still delete
	 * one on a deployment that has just switched it off.
	 */
	'federation.enabled': false,

	/*
	 * features.registration
	 *
	 * title: [`OIDC Dynamic Client Registration 1.0`](https://openid.net/specs/openid-connect-registration-1_0-final.html) and [`RFC7591`](https://www.rfc-editor.org/rfc/rfc7591.html) - OAuth 2.0 Dynamic Client Registration Protocol
	 *
	 * description: Enables Dynamic Client Registration. The MCP authorization specification (2026-07-28)
	 * deprecates it for MCP clients, retaining it for those that cannot host a metadata document, and
	 * recommends `clientIdMetadataDocument.enabled` instead.
	 */
	'registration.enabled': false,
	/*
	 * features.clientIdMetadataDocument.enabled
	 *
	 * title: [`OAuth Client ID Metadata Documents`](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03) — the registration path the MCP authorization specification (2026-07-28) recommends for a client with no prior relationship
	 *
	 * description: Accepts an https URL carrying a path component as a `client_id`, retrieves the JSON
	 * document it names, and uses it as that client's metadata — creating no client record. Off by
	 * default because switching it on lets an unauthenticated caller make this server issue an
	 * outbound HTTP request, which is a capability a deployment consents to rather than inherits.
	 * The egress is bounded (private, loopback and link-local addresses refused, no redirect followed,
	 * a 200 response required, 5 KB and a short timeout) and the document's own cache headers bound how long it is
	 * reused. Advertised as `client_id_metadata_document_supported` only while this is on, because a
	 * client checks for that member before attempting the mechanism and falls back otherwise.
	 */
	'clientIdMetadataDocument.enabled': false,
	/*
	 * features.registration.initialAccessToken
	 *
	 * description: Requires a valid initial access token for registration. `string` (static) or
	 * `boolean` (adapter-backed).
	 */
	'registration.initialAccessToken': setting<string | boolean>(false),
	/*
	 * features.registration.policies
	 *
	 * description: Registration/registration-management policies applied to client properties.
	 */
	'registration.policies': setting<
		Record<string, RegistrationPolicy> | undefined
	>(undefined),
	/*
	 * features.registration.issueRegistrationAccessToken
	 *
	 * description: Whether (or a function deciding whether) a registration access token is issued.
	 */
	'registration.issueRegistrationAccessToken': setting<
		boolean | ((oidc: OIDCContext<Record<string, unknown>>) => boolean)
	>(true),

	/*
	 * features.registrationManagement
	 *
	 * title: [`OAuth 2.0 Dynamic Client Registration Management Protocol`](https://www.rfc-editor.org/rfc/rfc7592.html)
	 *
	 * description: Enables Update and Delete features for dynamically registered clients.
	 */
	'registrationManagement.enabled': false,
	/*
	 * features.registrationManagement.rotateRegistrationAccessToken
	 *
	 * description: Enables registration access token rotation (boolean or function).
	 */
	'registrationManagement.rotateRegistrationAccessToken': setting<
		boolean | ((oidc: OIDCContext) => boolean | Promise<boolean>)
	>(true),

	/*
	 * scopes
	 *
	 * description: Array of additional scope values that the authorization server signals to support in the discovery
	 *   endpoint. Only add scopes the authorization server has a corresponding resource for.
	 *   Resource Server scopes don't belong here, see `features.resourceIndicators` for configuring
	 *   those.
	 */
	scopes: ['openid', 'offline_access'],

	/*
	 * consent.scopeDescriptions
	 *
	 * description: What each of this instance's own scopes lets an application do, as the consent page
	 *   says it to the person deciding — `{ billing: 'see your invoices and payment history' }`. Keys are
	 *   scopes this instance defines (in `scopes`, or claim-defined in `claims`) and never the standard
	 *   OpenID Connect ones, whose wording the page already has. A requested scope with no description is
	 *   shown by its technical name under "Other permissions — not described". A resource's own scopes are
	 *   described on the resource declaration, not here.
	 */
	'consent.scopeDescriptions': setting<Record<string, string>>({}),

	/*
	 * claims
	 *
	 * description: Claims map used to derive `claims_supported` and claim-defined scopes for discovery.
	 *   `{ claimName: null }` exposes a standalone claim; `{ scopeName: ['claim', ...] }` groups claims under a scope.
	 *   `amr`, `session_expiry`, `auth_time` and `acr` are supported whatever this holds
	 *   (lib/configs/configuration.ts says why), so none needs an entry.
	 *   `profile`, `email` and `phone` carry the OpenID Connect Core §5.4 lists, which is what a provisioned
	 *   profile is released under; without `email` no application could learn whom it signed in, or whether
	 *   that address was proven. A deployment that saved this setting keeps what it saved: the stored object
	 *   replaces this default whole, and whether profile data is released is that operator's decision.
	 */
	claims: setting<ClaimsSetting>({
		acr: null,
		sid: null,
		auth_time: null,
		iss: null,
		openid: ['sub'],
		email: ['email', 'email_verified'],
		profile: [
			'name',
			'family_name',
			'given_name',
			'middle_name',
			'nickname',
			'preferred_username',
			'profile',
			'picture',
			'website',
			'gender',
			'birthdate',
			'zoneinfo',
			'locale',
			'updated_at'
		],
		phone: ['phone_number', 'phone_number_verified']
	}),

	/*
	 * acrValues
	 *
	 * description: Which Authentication Context Class Reference each authentication this server can
	 *   distinguish is reported as. The server owns the distinctions and which meets which, an
	 *   operator owns the names: a relying party compares the value it receives as a string, so a
	 *   deployment whose relying parties expect their own vocabulary must be able to say so, while
	 *   nobody can advertise a context that no sign-in here produces. `acr_values_supported` is
	 *   derived from these values rather than stated beside them, so the two cannot disagree.
	 */
	acrValues: { ...DEFAULT_ACR_VALUES },

	/*
	 * conformIdTokenClaims
	 *
	 * title: ID Token only contains End-User claims when the requested `response_type` is `id_token`
	 */
	conformIdTokenClaims: true,

	/*
	 * idToken.relyingPartySessionLifetime
	 *
	 * title: How long after an ID Token is issued its `session_expiry` lies (IPSIE SL1 §3.2.1, OpenID
	 * Connect Enterprise Extensions §2.1)
	 *
	 * description: Integer seconds, 300 to 1209600 (the session lifetime). Every ID Token says when the
	 * relying party "MUST re-authenticate the user through the OpenID Provider" (SL1 §3.2.2); this is the
	 * bound on that, lowered to the end of the browser session it came from — including an upstream
	 * provider's own `session_expiry` — and never below `iat` + 300. 24 hours by default: NIST SP 800-63B-4
	 * recommends an AAL2 overall reauthentication timeout of no more than that.
	 */
	'idToken.relyingPartySessionLifetime': 86400,

	/*
	 * discovery
	 *
	 * description: Pass additional properties to this object to extend the discovery document.
	 *   Relocated here as the single source for server-owned settings, but intentionally absent
	 *   from the admin settings catalog: it is not operator-editable, so it is neither returned by
	 *   nor writable through the settings API.
	 */
	discovery: discoveryDefaults,

	/*
	 * clientAuthMethods
	 *
	 * description: Supported client authentication methods; surfaced as `token_endpoint_auth_methods_supported`.
	 *   mTLS methods are added on top when the corresponding mTLS options are enabled.
	 */
	clientAuthMethods: [
		'client_secret_basic',
		'client_secret_jwt',
		'client_secret_post',
		'private_key_jwt',
		'none'
	],

	/*
	 * mcp.enabled
	 *
	 * title: Administrative MCP control plane
	 *
	 * description: Serves the administrative control plane to an AI agent over MCP at `/mcp`, as an
	 *   OAuth 2.1 protected resource of this server. Every operation runs through the same admin
	 *   routes, authorization and audit trail the console uses.
	 *
	 * Off by default, unlike every other capability here that defaults on. The switch hands an agent
	 *   the authority of the administrator who authorized it, so a deployment should reach for it
	 *   deliberately rather than inherit it from an upgrade.
	 */
	'mcp.enabled': false,

	/*
	 * scim.enabled
	 *
	 * title: SCIM 2.0 provisioning
	 *
	 * description: Serves SCIM 2.0 `/Users` at each bucket's `<issuer>/scim/v2`, so an enterprise
	 *   directory (Entra ID, Okta) can create, update, deactivate and delete the bucket's end users
	 *   through a provisioning connection an administrator set up.
	 *
	 * Off by default: the surface accepts writes to end-user accounts from a third party's system, so
	 * a deployment should switch it on deliberately. Connections can be prepared while it is off; the
	 * management routes are not gated, for the reason federation's are not.
	 */
	'scim.enabled': false,
	/*
	 * scim.secretCredentials
	 *
	 * A deviation flag (Constitution Principle I). IPSIE AL SCIM §4.1 requires JWT client
	 * authentication (RFC 7523 §2.2) for the token a SCIM client presents; a client secret is not that.
	 * On by default because Microsoft Entra ID's OAuth2 Client Credentials Grant and Okta's OAuth 2
	 * client-credentials mode both send a client secret; Entra's workload identity federation, which signs,
	 * is not supported yet. Off: secret credentials can neither be issued nor used, and those directories
	 * cannot obtain a token.
	 */
	'scim.secretCredentials': true,
	/*
	 * scim.staticTokens
	 *
	 * A deviation flag (Constitution Principle I). IPSIE §4.1 requires an OAuth access token from the
	 * client-credentials grant; a bearer token presented directly is not one. On by default for an Okta
	 * organisation without the OAuth 2 option for SCIM (its HTTP Header mode) and Entra's long-lived bearer
	 * mode. Every static token expires (RFC 7644 §7.4, specs/088). Off: static tokens can neither be issued
	 * nor used, and directories using one cannot connect.
	 */
	'scim.staticTokens': true,
	/*
	 * scim.strict
	 *
	 * A deviation flag (Constitution Principle I), inverted: off means tolerant. The SCIM 2.0
	 * Interoperability Profile requires refusing a path-less PATCH (§6.5.1.1) and unknown attributes,
	 * and IPSIE §6.1.2 forbids the `password` attribute. Okta deactivates with a path-less PATCH and
	 * sends `password` on every create; Entra sends path-less multi-attribute replaces, `"False"` as a
	 * string and capitalised operations, and its default mappings send `addresses`. Tolerant by default,
	 * because both v1 clients would otherwise fail. One switch rather than one per tolerance: no partial
	 * combination is conformant, and the operator's question is a single one — certifying against the
	 * profiles, or connecting Entra and Okta.
	 */
	'scim.strict': false,
	/*
	 * scim.rateLimit.*
	 *
	 * The per-connection allowance on SCIM requests. IPSIE §4.3 requires at least 25 requests a second
	 * per tenant, which the per-origin limiter could not give: its ordinary class is five a second, and
	 * Entra and Okta send many tenants' traffic from a few addresses. So SCIM routes are exempt from the
	 * per-origin limiter and limited here per connection instead. Fifty a second by default; any pair
	 * below 25 a second is refused at boot and on save.
	 */
	'scim.rateLimit.max': 3000,
	'scim.rateLimit.windowSeconds': 60,

	/*
	 * errorStore.enabled
	 *
	 * title: Server error store — record unexpected internal faults for later analysis
	 *
	 * description: Records every unexpected internal fault to durable storage, so a failure can be
	 *   diagnosed after it happened instead of only while it is happening. Routine client rejections
	 *   (a bad grant, a wrong password, an expired code) are correct behaviour and are never recorded:
	 *   every entry in the store is a defect.
	 *
	 * Off by default. With it off nothing is written and none of the `/admin/api/errors` paths are
	 *   served — they answer exactly as a path this server does not have.
	 */
	'errorStore.enabled': false,
	/*
	 * errorStore.retentionDays
	 *
	 * description: How long a recorded fault is kept. A group's expiry is advanced on every occurrence,
	 *   so a fault that is still happening does not age out mid-life.
	 */
	'errorStore.retentionDays': 30,
	/*
	 * errorStore.maxGroups
	 *
	 * description: How many distinct faults are retained. When the bound is reached the *least recently
	 *   seen* group is evicted — never the oldest by creation, which would discard a long-running fault
	 *   in favour of one that happened once this morning.
	 */
	'errorStore.maxGroups': 10000,
	/*
	 * errorStore.samplesPerGroup
	 *
	 * description: How many full occurrences are kept per distinct fault. The occurrence *count* stays
	 *   exact however many samples are discarded: this bounds the detail retained, never the tally.
	 */
	'errorStore.samplesPerGroup': 10,
	/*
	 * errorStore.queueDepth
	 *
	 * description: How many records may await writing. Recording never delays a response, so a fault is
	 *   queued rather than written inline — and this is therefore also the stated loss bound: a process
	 *   killed abruptly can lose at most this many records, and a full queue counts what it could not
	 *   accept rather than blocking the request or failing silently.
	 */
	'errorStore.queueDepth': 500,
	/*
	 * errorStore.originCaptureLevel
	 *
	 * description: How much of the caller's network origin a record keeps, because an address is
	 *   personal data: `omitted` stores none and says so, `anonymized` stores a value that cannot be
	 *   reversed to the address but is still equal for two requests from the same origin, and `full`
	 *   stores the address.
	 *
	 * One key with one default in every deployment, rather than a value derived from the deployment
	 *   mode: the two modes must differ by configuration, never by a branch in logic. A
	 *   compliance-bound deployment lowers it; one tracing abuse raises it.
	 */
	'errorStore.originCaptureLevel': 'anonymized',

	/*
	 * There is deliberately no `errorStore.mcpPurgeEnabled`.
	 *
	 * The specification asked for agent purging to be an operator opt-in. It cannot be one, and a setting
	 * that did nothing would be worse than its absence: the published MCP operation set is invariant under
	 * capability switches, which `test/mcp/capability_invariance.spec.ts` asserts twice over — on the tool
	 * list under every flag combination, and on `lib/mcp/server.ts` containing no flag read at all.
	 *
	 * Purging is therefore withheld from agents outright, alongside bucket deletion. The
	 * exclusion table in `lib/mcp/catalogue.ts` records the same reasoning at the point it takes effect.
	 */

	/*
	 * sentry.enabled
	 *
	 * title: Sentry integration — report recorded faults to an external monitoring project
	 *
	 * description: Sends every fault the error store records to an operator-supplied Sentry project,
	 *   so a failure raises an alert instead of waiting to be found in the console. This is an
	 *   additional destination, never an alternative: a fault is recorded locally first and the
	 *   outbound event is derived from that record, which is why switching this on requires
	 *   `errorStore.enabled`.
	 *
	 * Off by default. With it off no client is created and nothing leaves this server.
	 */
	'sentry.enabled': false,
	/*
	 * sentry.dsn
	 *
	 * description: The ingestion credential of the receiving Sentry project.
	 *
	 * Deliberately absent from the settings catalog, so no read surface can return it: the generic
	 *   `/admin/api/settings` projection is built by iterating that catalog, and its PUT refuses any
	 *   key the catalog does not describe. It is written and read only through
	 *   `/admin/api/settings/sentry`, which reports whether one is stored and never what it is —
	 *   the same treatment `dpop.nonceSecret` gets, and for the same reason.
	 *
	 * Stored in plaintext, unlike a client secret. This is a credential this server *presents*, not
	 *   one it verifies, so a hash would make it useless; it sits beside the private signing keys the
	 *   datastore already holds.
	 */
	'sentry.dsn': '',
	/*
	 * telemetry.enabled
	 *
	 * title: Usage reporting — a daily anonymous report to the FoxAuth maintainers
	 *
	 * description: Once a UTC day this server sends FoxTrust one small report (specs/113): its version,
	 *   runtime and storage backend, which feature settings are on, and coarse ranges of how many
	 *   projects, applications, APIs, administrators and active users it has and how many tokens and
	 *   defects it produced the day before. Every field is declared in lib/consts/telemetry_fields.ts.
	 *   No name, email, hostname, issuer, address, identifier of a person or setting value is ever sent.
	 *
	 * On by default, by owner decision (2026-10-28): the maintainers otherwise decide what to keep and
	 *   what to retire without knowing what anyone runs. This setting is the only switch: there is
	 *   deliberately no environment variable for it. A report that cannot be delivered is not an error
	 *   and leaves no trace.
	 */
	'telemetry.enabled': true,
	/*
	 * attackReports.enabled
	 *
	 * title: Attack reporting: the addresses that attacked this server, hourly, to FoxTrust
	 *
	 * description: Once an hour each server process sends FoxTrust the public addresses that crossed a
	 *   threshold of refused sign-ins, client credentials, SCIM or MCP credentials, rate-limit refusals,
	 *   mail requests or scanner paths in the hour before (specs/114), with how many and nothing else.
	 *   Every type, threshold and field is declared in lib/consts/attack_report_fields.ts.
	 *
	 * On by default, by owner decision (2026-10-28), under the legitimate interest in network and
	 *   information security (GDPR Recital 49). A setting of its own, independent of usage reporting, and
	 *   the only switch: there is no environment variable. Turning it off discards what was counted.
	 */
	'attackReports.enabled': true,
	/*
	 * attackerList.enabled
	 *
	 * title: FoxTrust's list of addresses seen guessing passwords, applied at password sign-in
	 *
	 * description: Each server process downloads FoxTrust's signed list every hour (specs/125) and keeps it
	 *   in memory. Each project then chooses what happens to a password sign-in from a listed address:
	 *   nothing, counting only, or refusal once the address has also failed passwords here.
	 *
	 * On by default on fresh deployments (specs/154). Usable only with attackReports.enabled, because the list is
	 *   built from what instances report (validateConfiguration refuses the combination). Each project defaults to
	 *   non-blocking observation ('count'), so enabling the download never refuses users until an operator opts in.
	 *   The only switch: there is no environment variable, and the publication and its keys are constants
	 *   (lib/consts/foxtrust_publication.ts). A list that is missing or out of date refuses nobody.
	 */
	'attackerList.enabled': true,
	/*
	 * networkFacts.enabled
	 *
	 * title: Network facts from FoxTrust, for "From where" at the proxy
	 *
	 * description: Each server process downloads FoxTrust's signed snapshot (a full file a day, about 13 MB,
	 *   and an hourly update against it; specs/129), checks it, and keeps it in memory (~25-43 MB RSS and ~60 MB/day
	 *   download per process). Conditions at the proxy can then keep Tor, commercial VPNs, hosting or clouds, or
	 *   countries out of a path. The address of a person is only looked up inside this server and never sent
	 *   anywhere for a condition; a person's activity keeps the country and categories of the addresses it records
	 *   (specs/133). Their network owner and location come from FoxTrust's API instead, under addressLookup.enabled
	 *   below (specs/136).
	 *
	 * On by default on fresh deployments (specs/154); free on every plan. Turn it off in Settings -> Integrations
	 *   on memory- or bandwidth-constrained deployments. The only switch: there is no environment variable, and the
	 *   publication and its keys are constants. The opposite of the attacker list on failure: facts that are off,
	 *   not loaded yet or more than 26 hours old are unknown, and a condition on them closes its path.
	 */
	'networkFacts.enabled': true,
	/*
	 * personActivity.enabled
	 *
	 * title: Record people's activity
	 *
	 * description: Keeps, per person, every sign-in, every failed sign-in where the account was known, and what
	 *   apps behind the proxy and APIs checked at it asked or refused, for 90 days (specs/133). On by default: it is
	 *   what lets an administrator answer "why can't they get in", and its writes are batched once a minute.
	 *
	 * The only switch, for an operator whose database cannot take it or who must not keep it: there is no
	 *   environment variable. Turning it off stops new recording and drops what is waiting; what is kept stays
	 *   readable until it expires.
	 */
	'personActivity.enabled': true,
	/*
	 * addressLookup.enabled
	 *
	 * title: Look up network owner and location at FoxTrust
	 *
	 * description: The addresses people's activity records are looked up at FoxTrust's API, in batches, at the
	 *   activity flush and never on a request, and each record keeps the AS number and name, the region and the city
	 *   (specs/136). The key needs no account: this server registers itself with its instance key once its usage
	 *   reports have carried that key for a week.
	 *
	 * On by default (owner, 2026-11-16), which the setting, the site and the changelog say. The only switch: there is
	 *   no environment variable, and both destinations are constants. Turning it off stops every lookup and
	 *   registration and keeps a key already received.
	 */
	'addressLookup.enabled': true,

	/*
	 * Offline-access & refresh token bounded lifetimes (specs/147). Synced into configs/liveTime.ts at
	 * startup and on every applySettings pass so model expiration calculations stay cycle-free.
	 */
	'refreshToken.idleTtlSeconds': DEFAULT_REFRESH_IDLE_TTL_SECONDS,
	'refreshToken.maxTtlSeconds': DEFAULT_REFRESH_MAX_TTL_SECONDS,
	'refreshToken.browserMaxTtlSeconds': DEFAULT_REFRESH_BROWSER_MAX_TTL_SECONDS
	/*
	 * There are deliberately no `sentry.environment` or `sentry.release` settings.
	 *
	 * Both are properties of the deployment rather than decisions an operator makes: the environment
	 *   is NODE_ENV and the release is this package's version, both already declared by the
	 *   deployment. They were operator-entered once and should not have been — a release label kept by
	 *   hand goes stale on the first deploy nobody remembers to edit, and a stale label is worse than
	 *   none because it sends an investigation to a build that never ran. See sentry/labels.ts.
	 */
	/*
	 * There is deliberately no `sentry.queueDepth` either.
	 *
	 * The outbound queue is bounded — it has to be — but the bound is a constant in sentry/dispatch.ts
	 *   rather than a setting, and that file records why: it limits loss of the *second* copy of a
	 *   fault, not the only one, and there is no question an operator could answer to choose a value.
	 */
};

/*
 * The type each flag, number and string setting is declared with, taken before any stored override
 * replaces its default. The settings API checks a value's type before storing it, but nothing checked
 * what came back at boot, so a value that reached the store another way — a hand edit, an older
 * release — was trusted as typed: a stored "false" is truthy, and a trust flag such as
 * `mTLS.trustProxyCertificateHeader` would read as on.
 */
const DECLARED_KINDS = new Map(
	Object.entries(ApplicationConfig).flatMap(([key, value]) => {
		const kind = typeof value;
		return kind === 'boolean' || kind === 'number' || kind === 'string'
			? [[key, kind] as const]
			: [];
	})
);

/* Refuses to boot on a stored override whose type is not its setting's; unknown keys are left alone. */
export function assertStoredSettingTypes(
	stored: Record<string, unknown>
): void {
	for (const [key, value] of Object.entries(stored)) {
		const kind = DECLARED_KINDS.get(key);
		if (kind !== undefined && typeof value !== kind) {
			throw new TypeError(
				`stored setting ${key} must be a ${kind}, found ${value === null ? 'null' : typeof value}`
			);
		}
	}
}

/*
 * Keeps upgraded instances that saved `attackReports.enabled: false` (without an explicit `attackerList.enabled`
 * override from before specs/154 flipped the default to true) booting cleanly without weakening the runtime
 * `validateConfiguration` invariant.
 */
export function resolveStoredAttackerListCompat(
	stored: Record<string, unknown>
): boolean | undefined {
	if (
		stored['attackReports.enabled'] === false &&
		!('attackerList.enabled' in stored)
	) {
		return false;
	}
	return undefined;
}

const storedSettings = (await configStore.get()) ?? {};
assertStoredSettingTypes(storedSettings);
Object.assign(ApplicationConfig, storedSettings);
const compatAttackerList = resolveStoredAttackerListCompat(storedSettings);
if (compatAttackerList !== undefined) {
	ApplicationConfig['attackerList.enabled'] = compatAttackerList;
}

/*
 * A stored `acrValues` from before the phishing-resistant context (specs/142 research R6) replaces the default whole, so
 * it names no such context, and validation would refuse to boot with an error about a setting. The migration
 * `2026-11-20-acr-phishing-resistant` writes the name; until it has run, the name is filled here in memory only, so the
 * migration gate is what refuses the database, by name. Nothing is written: startup never migrates.
 */
const filledAcrValues = withPhishingResistant(ApplicationConfig.acrValues);
if (filledAcrValues) {
	ApplicationConfig.acrValues =
		filledAcrValues.next as typeof ApplicationConfig.acrValues;
}

/*
 * Resolved here, between loading the persisted settings and validating them, and the position is the
 * point. The validator below rejects "nonces required with no usable secret"; if that rule could ever
 * run before this line, it would fail a perfectly healthy boot. Two consecutive statements in one
 * module make the ordering a fact rather than a property of the import graph — which is why this is
 * not a side-effect import from event_bus.ts, the way signing keys are anchored.
 *
 * Every entry path imports this module, so nothing can serve a request before this has completed.
 */
ApplicationConfig['dpop.nonceSecret'] = await resolveNonceSecret(
	dpopNonceSecretStore,
	ApplicationConfig['dpop.nonceSecret']
);

/*
 * The pairwise salt is resolved here for the ordering reason above, but it is deliberately NOT an
 * ApplicationConfig key. The nonce secret is one because the validator below cross-checks it against
 * dpop.requireNonce; nothing validates the salt against another setting, so a key would buy nothing
 * and cost the catalogue exclusion, the settings-merge exclusion and the test that pins its absence.
 * It lives as module state in configs/pairwiseSalt.ts, single-sourced from its store.
 *
 * Driven from here rather than resolved inside that module because its consumer, addon/tokens.ts, is a
 * leaf the model graph imports: a store import there would close a cycle back into a module still
 * evaluating. So the store is handed in, and this line is what guarantees the salt is settled before
 * any request — every entry path imports this module.
 */
await initPairwiseSalt(pairwiseSaltStore);

export type ApplicationConfigType = typeof ApplicationConfig;

/*
 * configuration
 *
 * The values derived from the settings above — collections as Sets, and the results of
 * cross-referencing scopes against claims. Validated here, at the point the settings finish
 * loading, so an unrunnable configuration fails at startup and no code can observe an
 * unvalidated one. Read flat from ApplicationConfig for anything not listed here.
 *
 * Mutated in place by reloadConfiguration, never reassigned, so every module holding the imported
 * reference sees the current values — the same rule the key material follows (configs/keystore.ts).
 */
export const configuration: Configuration =
	validateConfiguration(ApplicationConfig);
syncRefreshLifetimePolicy();

function syncRefreshLifetimePolicy(): void {
	setRefreshLifetimePolicy({
		idleTtlSeconds: ApplicationConfig['refreshToken.idleTtlSeconds'],
		maxTtlSeconds: ApplicationConfig['refreshToken.maxTtlSeconds'],
		browserMaxTtlSeconds: ApplicationConfig['refreshToken.browserMaxTtlSeconds']
	});
}

/*
 * reloadConfiguration
 *
 * Re-derive after ApplicationConfig has been changed in place. Two callers: applySettings below,
 * which is how an operator's saved change reaches a running server, and the test harness, which
 * reconfigures per spec file and would otherwise read values derived from the previous spec's
 * settings.
 */
export function reloadConfiguration(): Configuration {
	Object.assign(configuration, validateConfiguration(ApplicationConfig));
	syncRefreshLifetimePolicy();
	return configuration;
}

type SettingsInvalidator = (appliedKeys: readonly string[]) => void;

const invalidators: SettingsInvalidator[] = [];

/*
 * Register something to run after a settings change reaches this process.
 *
 * For state DERIVED from a setting and outlived by the change — a memo of objects validated under the
 * old values, a structure sized from a number. The owner of that state registers here at import,
 * rather than this module reaching into it, because the owners live under models/, plugins/ and
 * sentry/, and an edge from the configuration layer into any of them closes an import cycle.
 *
 * An invalidator MUST be synchronous (an await would break the atomicity applySettings guarantees),
 * idempotent, and safe to run when none of its keys changed. It MUST NOT throw: an apply that half-ran
 * is the one outcome this whole path exists to avoid.
 *
 * Nothing can prove this list is complete. A future cache derived from a setting has to register
 * itself, and this comment is where that obligation is recorded.
 */
export function onSettingsApplied(invalidate: SettingsInvalidator): void {
	invalidators.push(invalidate);
}

/*
 * Run every registered invalidator. applySettings is the one caller in the server; the test harness is
 * the other, because it too replaces the settings a running process holds — once per spec file — and
 * state derived under one spec's settings must not survive into the next.
 */
export function settingsApplied(appliedKeys: readonly string[]): void {
	for (const invalidate of invalidators) {
		invalidate(appliedKeys);
	}
}

export type ApplyOutcome =
	| { state: 'applied'; appliedKeys: string[] }
	| { state: 'withheld'; reason: string };

/*
 * applySettings
 *
 * Make a saved change govern this running process. The caller persists; this is only about the
 * values in memory, and it is the counterpart of the Object.assign above that reads them at boot.
 *
 * SYNCHRONOUS END TO END, and that is a correctness property rather than a style: nothing between the
 * assignment and the last invalidator yields to the event loop, so no request in flight can observe
 * some of a change and not the rest. An `await` added anywhere inside removes that guarantee silently.
 *
 * The candidate is judged again here even though the caller validated its own merge. They are
 * different objects: the caller validated stored-overrides-merged-onto-defaults, while what this
 * process would hold is the running values plus the subset being applied — and those differ whenever a
 * key is withheld, which is what a restart-class setting is. Applying a subset that breaks a cross-key
 * invariant would leave the server holding a configuration it could not have booted with, so the whole
 * apply is withheld instead; the change stays persisted and reaches the next start intact.
 *
 * Values are `unknown` because they arrive from a request body and are checked against the settings
 * catalog by the caller, which is the only thing that knows what each key may hold.
 */
export function applySettings(changes: Record<string, unknown>): ApplyOutcome {
	const appliedKeys = Object.keys(changes);
	if (appliedKeys.length === 0) {
		return { state: 'applied', appliedKeys };
	}

	try {
		validateConfiguration({
			...ApplicationConfig,
			...changes
			// The spread widens every known key to `unknown`; the object is an ApplicationConfig with
			// some values replaced, which the type system cannot express through a Record spread.
		});
	} catch (err) {
		return {
			state: 'withheld',
			reason: err instanceof Error ? err.message : String(err)
		};
	}

	Object.assign(ApplicationConfig, changes);
	reloadConfiguration();
	settingsApplied(appliedKeys);

	return { state: 'applied', appliedKeys };
}
