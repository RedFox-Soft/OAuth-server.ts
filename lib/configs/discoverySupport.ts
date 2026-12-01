import { issuerFor } from './issuer.js';
import { ISSUER } from 'lib/configs/env.js';
import { routeNames } from 'lib/consts/param_list.js';
import { ClientDefaults } from 'lib/configs/clientBase.js';
import { ApplicationConfig } from './application.js';
import { isList, isPlainObject } from '../helpers/_/object.js';
import { withGroupsScope } from '../consts/groups_claim.js';
import { SL1_SIGNING_ALGORITHMS } from '../consts/sl1.js';
import {
	ID_JAG_PROFILE,
	ID_JAG_TOKEN_TYPE,
	JWT_BEARER_GRANT,
	JWT_DPOP_GRANT,
	TOKEN_EXCHANGE_GRANT
} from '../consts/assertion_grants.js';
import type { IssuerKeys } from '../keys/issuer_keys.js';
import {
	authorizationEncryptionAlgValues,
	authorizationEncryptionEncValues,
	authorizationSigningAlgValues,
	clientAuthSigningAlgValues,
	dPoPSigningAlgValues,
	idTokenEncryptionAlgValues,
	idTokenEncryptionEncValues,
	idTokenSigningAlgValues,
	introspectionEncryptionAlgValues,
	introspectionEncryptionEncValues,
	introspectionSigningAlgValues,
	requestObjectEncryptionAlgValues,
	requestObjectEncryptionEncValues,
	requestObjectSigningAlgValues,
	userinfoEncryptionAlgValues,
	userinfoEncryptionEncValues,
	userinfoSigningAlgValues
} from './jwaAlgorithms.js';

type Config = typeof ApplicationConfig;

// The collection-type discovery values are derived here from the live ApplicationConfig
// so a runtime change is reflected on the next fetch. These rules intentionally mirror
// lib/configs/configuration.ts (collectScopes/collectClaims/checkAuthMethods); the parity
// fixture test guards against divergence. Grant types mirror nothing: they are decided here
// alone (supportedGrantTypes), and test/grants/grant_parity.spec.ts holds /token to it.

// Mirrors lib/configs/configuration.ts: the advertised set is the values assigned to the
// distinctions, so an operator cannot advertise a context that no sign-in here produces. The
// phishing-resistant one is produced only by a passkey, so it is advertised only by an issuer whose
// project accepts passkeys (specs/142 research R7): every project is its own issuer.
function deriveAcrValues(config: Config, passkeys: boolean): string[] {
	const { phishing_resistant: phishingResistant, ...others } = config.acrValues;
	return [
		...new Set([
			...Object.values(others),
			...(passkeys ? [phishingResistant] : [])
		])
	];
}

function deriveScopes(config: Config): string[] {
	const scopes = new Set<string>(config.scopes);
	// Mirrors lib/configs/configuration.ts: the `groups` scope is built in.
	for (const [key, value] of Object.entries(withGroupsScope(config.claims))) {
		if (isPlainObject(value) || Array.isArray(value)) {
			scopes.add(key);
		}
	}
	return [...scopes];
}

/*
 * The one answer to which grants this server processes. Discovery advertises it and the token
 * endpoint gates on it, so the two cannot disagree: a grant advertised here is never refused as
 * unsupported, and a grant missing here is — including a refresh token issued before
 * `offline_access` was withdrawn, since withdrawing the scope is withdrawing offline access.
 */
export function supportedGrantTypes(config: Config): string[] {
	const grantTypes = new Set<string>(['authorization_code']);
	if (config.scopes.includes('offline_access')) {
		grantTypes.add('refresh_token');
	}
	if (config['clientCredentials.enabled']) {
		grantTypes.add('client_credentials');
	}
	if (config['deviceFlow.enabled']) {
		grantTypes.add('urn:ietf:params:oauth:grant-type:device_code');
	}
	if (config['ciba.enabled']) {
		grantTypes.add('urn:openid:params:grant-type:ciba');
	}
	/* One switch for both: `jwt-dpop` is the same grant for a key-bound assertion (ID-JAG §9.8.1.2). */
	if (config['jwtBearer.enabled']) {
		grantTypes.add(JWT_BEARER_GRANT);
		grantTypes.add(JWT_DPOP_GRANT);
	}
	/*
	 * Always: the grant also issues a person's upstream token from a connected service (specs/118), which no
	 * setting switches; a project's allow-list does. `tokenExchange.enabled` decides only whether ID-JAGs are
	 * issued, which `identity_chaining_requested_token_types_supported` advertises.
	 */
	grantTypes.add(TOKEN_EXCHANGE_GRANT);
	return [...grantTypes];
}

function deriveClaimsSupported(config: Config): string[] {
	// Clone so the shared ApplicationConfig.claims is never mutated by the unpack/prune below.
	const claims: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(withGroupsScope(config.claims))) {
		if (isList(value)) {
			claims[key] = value.reduce<Record<string, null>>((acc, claim) => {
				acc[claim] = null;
				return acc;
			}, {});
		} else if (isPlainObject(value)) {
			claims[key] = { ...value };
		} else {
			claims[key] = value;
		}
	}

	const openid = claims.openid;
	if (isPlainObject(openid) && !('sub' in openid)) {
		openid.sub = null;
	}

	const supported = new Set<string>();
	for (const scope of deriveScopes(config)) {
		const scopeClaims = claims[scope];
		if (isPlainObject(scopeClaims)) {
			Object.keys(scopeClaims).forEach((claim) => supported.add(claim));
		}
	}
	for (const [key, value] of Object.entries(claims)) {
		if (value === null) supported.add(key);
	}
	// Mirrors lib/configs/configuration.ts: these are supported whatever the stored setting holds.
	supported.add('amr');
	supported.add('session_expiry');
	supported.add('auth_time');
	supported.add('acr');
	return [...supported];
}

export function deriveClientAuthMethods(config: Config): string[] {
	const methods = new Set<string>(config.clientAuthMethods);
	if (config['mTLS.enabled'] && config['mTLS.tlsClientAuth']) {
		methods.add('tls_client_auth');
	}
	if (config['mTLS.enabled'] && config['mTLS.selfSignedTlsClientAuth']) {
		methods.add('self_signed_tls_client_auth');
	}
	return [...methods];
}

/*
 * Concatenated, not resolved against a base.
 *
 * `new URL('/auth', 'https://host/acme')` yields `https://host/auth`: a leading slash makes the path
 * absolute and the base's own path is discarded. That is correct URL resolution and exactly wrong
 * here — every endpoint of a named bucket would be advertised at the default bucket's address, which
 * is the kind of mistake that passes a smoke test and fails a conformance run.
 */
function endpoint(issuer: string, route: string): string {
	return `${issuer}${route}`;
}

// Builds the full candidate discovery document as if every feature were enabled, reading all
// values live from ApplicationConfig. The request handler prunes disabled features via
// featuresKeyMap and applies operator discovery overrides.
export function calculateDiscovery(
	bucket?: { _id: string; slug?: string; host?: string },
	keys?: IssuerKeys,
	prompts?: string[],
	/* Whether this issuer's project accepts passkeys, the only sign-in reaching the phishing-resistant context. */
	passkeys = false
) {
	const config = ApplicationConfig;
	const acrValues = deriveAcrValues(config, passkeys);
	/*
	 * The IPSIE SL1 profile accepts and signs only PS256, ES256 and EdDSA (IPSIE Common Requirements §3.3), so a relying
	 * party reading this document is never offered anything else; read off the setting rather than through
	 * lib/sl1/rules.ts, which this configuration-layer module must not import.
	 */
	const sl1 = config['ipsieSl1.enabled'];
	const narrowed = <T extends string>(list: readonly T[]): T[] =>
		sl1 ? list.filter((alg) => SL1_SIGNING_ALGORITHMS.has(alg)) : [...list];
	/*
	 * A bucket with keys of its own advertises what those keys sign and decrypt with; the root's lists
	 * are read from the instance's live key set. HS256 and the symmetric key-wrapping
	 * algorithms use the client's own secret, so every issuer offers them.
	 */
	const signing = <T extends string>(root: T[]): T[] =>
		narrowed(
			keys?.signingAlgorithms
				? (['HS256', ...keys.signingAlgorithms] as T[])
				: root
		);
	/* ID-JAGs are signed only with the issuer's asymmetric keys (never HS256). */
	const asymmetricSigning = <T extends string>(root: T[]): T[] =>
		narrowed(
			keys?.signingAlgorithms
				? ([...keys.signingAlgorithms] as T[])
				: root.filter((alg) => !alg.startsWith('HS'))
		);
	const requestObjectEncryption = keys?.encryptionAlgorithms
		? ([...keys.encryptionAlgorithms, 'A128KW', 'A256KW', 'dir'] as ReturnType<
				typeof requestObjectEncryptionAlgValues
			>)
		: requestObjectEncryptionAlgValues();
	/*
	 * Every endpoint below is built from the issuer of the bucket this document is being served for, so
	 * a client reading it reaches that bucket and no other. Absent a bucket this is the instance's own
	 * issuer, which is what the default bucket's document says and what it said before tenancy existed.
	 */
	const issuer = bucket ? issuerFor(bucket) : ISSUER;
	/*
	 * One list for three endpoints, because it is one decision: token, introspection and revocation all
	 * authenticate the caller through the same code against the method the client registered, and the
	 * methods a client may register are these. Publishing a copy per endpoint would let one drift.
	 */
	const clientAuthMethods = deriveClientAuthMethods(config).filter(
		(method) => !sl1 || method !== 'client_secret_jwt'
	);
	// RFC 8414 §2: required while a signed-assertion method is listed, and meaningless otherwise.
	const assertionAlgorithms = clientAuthMethods.some(
		(method) => method === 'private_key_jwt' || method === 'client_secret_jwt'
	)
		? narrowed(clientAuthSigningAlgValues)
		: undefined;

	return {
		issuer,
		authorization_endpoint: endpoint(issuer, routeNames.authorization),
		token_endpoint: endpoint(issuer, routeNames.token),
		/*
		 * The issuer's own key set: an addressable bucket signs with keys of its own, so a resource
		 * server that trusts it fetches exactly the keys that bucket signs with and no other tenant's.
		 */
		jwks_uri: endpoint(issuer, routeNames.jwks),
		userinfo_endpoint: endpoint(issuer, routeNames.userinfo),
		registration_endpoint: endpoint(issuer, routeNames.registration),
		device_authorization_endpoint: endpoint(
			issuer,
			routeNames.device_authorization
		),
		end_session_endpoint: endpoint(issuer, routeNames.end_session),
		revocation_endpoint: endpoint(issuer, routeNames.revocation),
		introspection_endpoint: endpoint(issuer, routeNames.introspect),
		pushed_authorization_request_endpoint: endpoint(
			issuer,
			routeNames.pushed_authorization_request
		),
		backchannel_authentication_endpoint: endpoint(
			issuer,
			routeNames.backchannel_authentication
		),
		/*
		 * draft-parecki-oauth-global-token-revocation-06 §5. The only method accepted is a JWT signed by the
		 * calling provider's own key, which is `private_key_jwt` in the IANA token-endpoint registry the draft
		 * points this member at.
		 */
		global_token_revocation_endpoint: endpoint(
			issuer,
			routeNames.global_token_revocation
		),
		global_token_revocation_endpoint_auth_methods_supported: [
			'private_key_jwt'
		],
		/*
		 * ID-JAG §7.2: this server processes the profile — which is how an MCP client finds out (MCP
		 * enterprise-managed authorization §6). It says nothing about which issuers any project trusts, and
		 * must not (§9.4).
		 */
		authorization_grant_profiles_supported: [ID_JAG_PROFILE],
		/* ID-JAG §7.1, defined by draft-ietf-oauth-identity-chaining §3: this server issues ID-JAGs. */
		identity_chaining_requested_token_types_supported: [ID_JAG_TOKEN_TYPE],
		/* ID-JAG -06 §7.1: asymmetric JWS algorithms this issuer uses to sign ID-JAGs. */
		id_jag_signing_alg_values_supported: asymmetricSigning(
			idTokenSigningAlgValues()
		),

		scopes_supported: deriveScopes(config),
		claims_supported: deriveClaimsSupported(config),
		grant_types_supported: supportedGrantTypes(config),
		token_endpoint_auth_methods_supported: clientAuthMethods,
		introspection_endpoint_auth_methods_supported: clientAuthMethods,
		introspection_endpoint_auth_signing_alg_values_supported:
			assertionAlgorithms,
		revocation_endpoint_auth_methods_supported: clientAuthMethods,
		revocation_endpoint_auth_signing_alg_values_supported: assertionAlgorithms,
		acr_values_supported: acrValues.length ? acrValues : undefined,

		// IPSIE SL1 §3.2.1: `code` is the only response type the profile accepts.
		response_types_supported: sl1 ? ['code'] : ['none', 'code'],
		response_modes_supported: config['responseMode.jwt.enabled']
			? ['form_post', 'query', 'jwt', 'query.jwt', 'form_post.jwt']
			: ['form_post', 'query'],
		subject_types_supported: ['public', 'pairwise'],
		code_challenge_methods_supported: ['S256'],
		id_token_signing_alg_values_supported: signing(idTokenSigningAlgValues()),
		token_endpoint_auth_signing_alg_values_supported: narrowed(
			clientAuthSigningAlgValues
		),
		authorization_response_iss_parameter_supported: true,
		/*
		 * Emitted only while the capability is on, and the conditionality is the point. A client is told
		 * to check for this member before presenting a URL-shaped `client_id` and to fall back otherwise
		 * — so advertising it while the server would refuse the mechanism converts a working fallback
		 * into a guaranteed failure.
		 */
		client_id_metadata_document_supported:
			config['clientIdMetadataDocument.enabled'] && !sl1 ? true : undefined,
		request_uri_parameter_supported: false,

		claims_parameter_supported: true,
		/*
		 * Initiating User Registration via OpenID Connect 1.0 §4.1: a provider that supports `create` MUST
		 * publish this member, listing every prompt value it accepts. Handed in by the caller, which reads the
		 * resolved interaction policy — this module does not import the behaviour layer.
		 */
		prompt_values_supported: prompts,
		require_pushed_authorization_requests:
			ClientDefaults['authorization.requirePushedAuthorizationRequests'],
		dpop_signing_alg_values_supported: dPoPSigningAlgValues,

		id_token_encryption_alg_values_supported: idTokenEncryptionAlgValues,
		id_token_encryption_enc_values_supported: idTokenEncryptionEncValues,

		request_parameter_supported: true,
		request_object_signing_alg_values_supported: narrowed(
			requestObjectSigningAlgValues
		),
		require_signed_request_object: config[
			'requestObjects.requireSignedRequestObject'
		]
			? true
			: undefined,
		request_object_encryption_alg_values_supported: requestObjectEncryption,
		request_object_encryption_enc_values_supported:
			requestObjectEncryptionEncValues,

		userinfo_signing_alg_values_supported: signing(userinfoSigningAlgValues()),
		userinfo_encryption_alg_values_supported: userinfoEncryptionAlgValues,
		userinfo_encryption_enc_values_supported: userinfoEncryptionEncValues,

		authorization_signing_alg_values_supported: signing(
			authorizationSigningAlgValues()
		),
		authorization_encryption_alg_values_supported:
			authorizationEncryptionAlgValues,
		authorization_encryption_enc_values_supported:
			authorizationEncryptionEncValues,

		introspection_signing_alg_values_supported: signing(
			introspectionSigningAlgValues()
		),
		introspection_encryption_alg_values_supported:
			introspectionEncryptionAlgValues,
		introspection_encryption_enc_values_supported:
			introspectionEncryptionEncValues,

		backchannel_logout_supported: true,
		backchannel_logout_session_supported: true,

		tls_client_certificate_bound_access_tokens: config[
			'mTLS.certificateBoundAccessTokens'
		]
			? true
			: undefined,

		backchannel_token_delivery_modes_supported: [
			...config['ciba.deliveryModes']
		],
		backchannel_user_code_parameter_supported: true,
		backchannel_authentication_request_signing_alg_values_supported: config[
			'requestObjects.enabled'
		]
			? narrowed(
					requestObjectSigningAlgValues.filter((alg) => !alg.startsWith('HS'))
				)
			: undefined,

		authorization_details_types_supported: Object.keys(
			config['richAuthorizationRequests.types']
		)
	};
}

type OmitEnabled<T> = {
	[K in keyof T as K extends `${string}enabled` ? K : never]: T[K];
};
type DiscoveryKey = keyof ReturnType<typeof calculateDiscovery>;
export type FeatureFlagKey = keyof OmitEnabled<typeof ApplicationConfig>;

/*
 * Which of the two metadata documents a member belongs to, and why.
 *
 * The reason is a field rather than a comment because the reason is the contestable part. Membership
 * is decided by the REGISTERING SPECIFICATION, never by presence in the IANA OAuth Authorization
 * Server Metadata registry: RFC 8414 §2 invites other specifications into that registry and OpenID
 * Connect Discovery accepted, so every member below is registered there and the check would pass
 * vacuously for all of them.
 *
 * `coherentWith` marks the twelve members that an OpenID specification registered but that an
 * OAuth-registered member cannot be acted on without — advertising a requirement for signed request
 * objects while naming no signing algorithm, or a CIBA grant with no endpoint to reach it, is not a
 * usable document. The guard in test/discovery/metadata_classification.spec.ts checks those targets
 * still exist and are themselves `both`, so the justification cannot outlive what it depends on.
 */
export type MetadataAudience =
	| { audience: 'oidc' }
	| { audience: 'both'; registeredBy: string }
	| { audience: 'both'; coherentWith: DiscoveryKey };

export const metadataClassification: Record<DiscoveryKey, MetadataAudience> = {
	// RFC 8414 base registry.
	issuer: { audience: 'both', registeredBy: 'RFC 8414' },
	authorization_endpoint: { audience: 'both', registeredBy: 'RFC 8414' },
	token_endpoint: { audience: 'both', registeredBy: 'RFC 8414' },
	jwks_uri: { audience: 'both', registeredBy: 'RFC 8414' },
	registration_endpoint: { audience: 'both', registeredBy: 'RFC 8414' },
	revocation_endpoint: { audience: 'both', registeredBy: 'RFC 8414' },
	introspection_endpoint: { audience: 'both', registeredBy: 'RFC 8414' },
	device_authorization_endpoint: { audience: 'both', registeredBy: 'RFC 8414' },
	scopes_supported: { audience: 'both', registeredBy: 'RFC 8414' },
	grant_types_supported: { audience: 'both', registeredBy: 'RFC 8414' },
	response_types_supported: { audience: 'both', registeredBy: 'RFC 8414' },
	response_modes_supported: { audience: 'both', registeredBy: 'RFC 8414' },
	token_endpoint_auth_methods_supported: {
		audience: 'both',
		registeredBy: 'RFC 8414'
	},
	token_endpoint_auth_signing_alg_values_supported: {
		audience: 'both',
		registeredBy: 'RFC 8414'
	},
	introspection_endpoint_auth_methods_supported: {
		audience: 'both',
		registeredBy: 'RFC 8414'
	},
	introspection_endpoint_auth_signing_alg_values_supported: {
		audience: 'both',
		registeredBy: 'RFC 8414'
	},
	revocation_endpoint_auth_methods_supported: {
		audience: 'both',
		registeredBy: 'RFC 8414'
	},
	revocation_endpoint_auth_signing_alg_values_supported: {
		audience: 'both',
		registeredBy: 'RFC 8414'
	},
	/*
	 * Never IANA-registered: the draft defining them expired unadopted (2026-08-28), so the revision is the only
	 * truthful registrar to name.
	 */
	global_token_revocation_endpoint: {
		audience: 'both',
		registeredBy: 'draft-parecki-oauth-global-token-revocation-06'
	},
	global_token_revocation_endpoint_auth_methods_supported: {
		audience: 'both',
		registeredBy: 'draft-parecki-oauth-global-token-revocation-06'
	},
	/* Not yet IANA-registered: both drafts request it, so the revision is the truthful registrar to name. */
	authorization_grant_profiles_supported: {
		audience: 'both',
		registeredBy: 'draft-ietf-oauth-identity-assertion-authz-grant-06'
	},
	identity_chaining_requested_token_types_supported: {
		audience: 'both',
		registeredBy: 'draft-ietf-oauth-identity-chaining-17'
	},
	id_jag_signing_alg_values_supported: {
		audience: 'both',
		registeredBy: 'draft-ietf-oauth-identity-assertion-authz-grant-06'
	},
	code_challenge_methods_supported: {
		audience: 'both',
		registeredBy: 'RFC 8414'
	},

	// Registered by another IETF OAuth RFC.
	pushed_authorization_request_endpoint: {
		audience: 'both',
		registeredBy: 'RFC 9126'
	},
	require_pushed_authorization_requests: {
		audience: 'both',
		registeredBy: 'RFC 9126'
	},
	dpop_signing_alg_values_supported: {
		audience: 'both',
		registeredBy: 'RFC 9449'
	},
	authorization_response_iss_parameter_supported: {
		audience: 'both',
		registeredBy: 'RFC 9207'
	},
	/*
	 * RFC 9470 §6.1 uses `acr_values_supported` for OAuth 2.0 step-up discovery alongside OIDC Discovery,
	 * and this server accepts `acr_values` on plain OAuth 2.0 authorization requests without `openid`.
	 */
	acr_values_supported: {
		audience: 'both',
		registeredBy: 'RFC 9470'
	},
	/*
	 * Registered by an IETF draft rather than a published RFC, which is why the value names the draft
	 * revision: the member's spelling is only as stable as the document that defines it, and a reader
	 * checking this against a future RFC needs to know which text it was written from. OAuth-side
	 * regardless of that — it describes how a client identifies itself to the authorization server,
	 * which OpenID Connect Discovery has nothing to say about.
	 */
	client_id_metadata_document_supported: {
		audience: 'both',
		registeredBy: 'draft-ietf-oauth-client-id-metadata-document-03'
	},
	tls_client_certificate_bound_access_tokens: {
		audience: 'both',
		registeredBy: 'RFC 8705'
	},
	authorization_details_types_supported: {
		audience: 'both',
		registeredBy: 'RFC 9396'
	},
	require_signed_request_object: { audience: 'both', registeredBy: 'RFC 9101' },
	introspection_signing_alg_values_supported: {
		audience: 'both',
		registeredBy: 'RFC 9701'
	},
	introspection_encryption_alg_values_supported: {
		audience: 'both',
		registeredBy: 'RFC 9701'
	},
	introspection_encryption_enc_values_supported: {
		audience: 'both',
		registeredBy: 'RFC 9701'
	},

	// JWT-secured authorization requests: OIDC Discovery registered these, but RFC 9101 makes the
	// facility an OAuth one and registers require_signed_request_object itself.
	request_parameter_supported: {
		audience: 'both',
		coherentWith: 'require_signed_request_object'
	},
	request_uri_parameter_supported: {
		audience: 'both',
		coherentWith: 'require_signed_request_object'
	},
	request_object_signing_alg_values_supported: {
		audience: 'both',
		coherentWith: 'require_signed_request_object'
	},
	request_object_encryption_alg_values_supported: {
		audience: 'both',
		coherentWith: 'require_signed_request_object'
	},
	request_object_encryption_enc_values_supported: {
		audience: 'both',
		coherentWith: 'require_signed_request_object'
	},

	// CIBA is an OpenID Foundation specification, but grant_types_supported advertises its grant.
	backchannel_authentication_endpoint: {
		audience: 'both',
		coherentWith: 'grant_types_supported'
	},
	backchannel_token_delivery_modes_supported: {
		audience: 'both',
		coherentWith: 'grant_types_supported'
	},
	backchannel_user_code_parameter_supported: {
		audience: 'both',
		coherentWith: 'grant_types_supported'
	},
	backchannel_authentication_request_signing_alg_values_supported: {
		audience: 'both',
		coherentWith: 'grant_types_supported'
	},

	// JARM is an OpenID Foundation specification, but response_modes_supported lists its jwt forms.
	authorization_signing_alg_values_supported: {
		audience: 'both',
		coherentWith: 'response_modes_supported'
	},
	authorization_encryption_alg_values_supported: {
		audience: 'both',
		coherentWith: 'response_modes_supported'
	},
	authorization_encryption_enc_values_supported: {
		audience: 'both',
		coherentWith: 'response_modes_supported'
	},

	// OpenID Connect only: no OAuth-registered member this server emits refers to any of these.
	userinfo_endpoint: { audience: 'oidc' },
	userinfo_signing_alg_values_supported: { audience: 'oidc' },
	userinfo_encryption_alg_values_supported: { audience: 'oidc' },
	userinfo_encryption_enc_values_supported: { audience: 'oidc' },
	id_token_signing_alg_values_supported: { audience: 'oidc' },
	id_token_encryption_alg_values_supported: { audience: 'oidc' },
	id_token_encryption_enc_values_supported: { audience: 'oidc' },
	subject_types_supported: { audience: 'oidc' },
	claims_supported: { audience: 'oidc' },
	claims_parameter_supported: { audience: 'oidc' },
	prompt_values_supported: { audience: 'oidc' },
	end_session_endpoint: { audience: 'oidc' },
	backchannel_logout_supported: { audience: 'oidc' },
	backchannel_logout_session_supported: { audience: 'oidc' }
};

export const featuresKeyMap: Partial<Record<FeatureFlagKey, DiscoveryKey[]>> = {
	'par.enabled': [
		'pushed_authorization_request_endpoint',
		'require_pushed_authorization_requests'
	],
	'dpop.enabled': ['dpop_signing_alg_values_supported'],
	'introspection.enabled': [
		'introspection_endpoint',
		'introspection_endpoint_auth_methods_supported',
		'introspection_endpoint_auth_signing_alg_values_supported'
	],
	'claimsParameter.enabled': ['claims_parameter_supported'],
	'deviceFlow.enabled': ['device_authorization_endpoint'],
	'rpInitiatedLogout.enabled': ['end_session_endpoint'],
	'registration.enabled': ['registration_endpoint'],
	'revocation.enabled': [
		'revocation_endpoint',
		'revocation_endpoint_auth_methods_supported',
		'revocation_endpoint_auth_signing_alg_values_supported'
	],
	'globalTokenRevocation.enabled': [
		'global_token_revocation_endpoint',
		'global_token_revocation_endpoint_auth_methods_supported'
	],
	'jwtBearer.enabled': ['authorization_grant_profiles_supported'],
	'tokenExchange.enabled': [
		'identity_chaining_requested_token_types_supported',
		'id_jag_signing_alg_values_supported'
	],
	'backchannelLogout.enabled': [
		'backchannel_logout_supported',
		'backchannel_logout_session_supported'
	],
	'mTLS.enabled': ['tls_client_certificate_bound_access_tokens'],
	'ciba.enabled': [
		'backchannel_authentication_endpoint',
		'backchannel_token_delivery_modes_supported',
		'backchannel_user_code_parameter_supported',
		'backchannel_authentication_request_signing_alg_values_supported'
	],
	'richAuthorizationRequests.enabled': [
		'authorization_details_types_supported'
	],
	'encryption.enabled': [
		'id_token_encryption_alg_values_supported',
		'id_token_encryption_enc_values_supported',
		'request_object_encryption_alg_values_supported',
		'request_object_encryption_enc_values_supported',
		'userinfo_encryption_alg_values_supported',
		'userinfo_encryption_enc_values_supported',
		'authorization_encryption_alg_values_supported',
		'authorization_encryption_enc_values_supported',
		'introspection_encryption_alg_values_supported',
		'introspection_encryption_enc_values_supported'
	],
	'requestObjects.enabled': [
		'request_parameter_supported',
		'request_object_signing_alg_values_supported',
		'require_signed_request_object',
		'request_object_encryption_alg_values_supported',
		'request_object_encryption_enc_values_supported'
	],
	'userinfo.enabled': [
		'userinfo_endpoint',
		'userinfo_signing_alg_values_supported',
		'userinfo_encryption_alg_values_supported',
		'userinfo_encryption_enc_values_supported'
	],
	'jwtUserinfo.enabled': [
		'userinfo_signing_alg_values_supported',
		'userinfo_encryption_alg_values_supported',
		'userinfo_encryption_enc_values_supported'
	],
	'responseMode.jwt.enabled': [
		'authorization_signing_alg_values_supported',
		'authorization_encryption_alg_values_supported',
		'authorization_encryption_enc_values_supported'
	],
	'jwtIntrospection.enabled': [
		'introspection_signing_alg_values_supported',
		'introspection_encryption_alg_values_supported',
		'introspection_encryption_enc_values_supported'
	]
};

// A key of the map above; `Object.keys` answers strings, and every key it holds is a flag.
export function isFeatureFlag(key: string): key is FeatureFlagKey {
	return Object.hasOwn(featuresKeyMap, key);
}
