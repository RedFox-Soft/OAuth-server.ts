import { isList, isPlainObject, merge } from '../helpers/_/object.js';
import * as formatters from '../helpers/formatters.ts';
import {
	CIBA_DELIVERY_MODES,
	type TokenEndpointAuthMethod
} from '../consts/client_attributes.ts';
// Type-only, so it adds no runtime edge back to the module that calls this one. ApplicationConfig
// declares every setting, which makes `typeof` it the exact type of what is being validated — a
// misspelled flag read below is a compile error rather than a silently-undefined lookup.
import type { ApplicationConfigType } from './application.js';
// A value import, but of a module that pulls in nothing but node:crypto and a type — so it adds no
// runtime edge back to application.js either.
import { isUsableNonceSecret } from './nonceSecret.js';
// Same reasoning: lib/login_throttle/consts.ts imports nothing at all, so this is a leaf edge. The
// bound is read from there rather than restated here so the throttle's own module and the validator
// that guards it cannot disagree about how long a counter lives.
import { LOGIN_RETENTION_SECONDS } from '../login_throttle/consts.js';
// Same again: liveTime.ts imports nothing but types and epoch_time.
import { ttl } from './liveTime.js';
// Both leaves: one imports nothing, the other only node:net.
import {
	CLIENT_ADDRESS_SOURCES,
	MAIL_REQUESTS_PER_HOUR_MAX,
	MAX_TRUSTED_PROXIES
} from '../consts/client_address.js';
import { rangeList } from '../helpers/public_address.js';
import {
	ACR_DISTINCTIONS,
	RESERVED_ACR_VALUE,
	type AcrDistinction,
	type AcrValues
} from '../consts/acr.js';
// The SDK's own DSN parser, so "the operator supplied a usable credential" and "the client can be
// built from it" cannot disagree. Pure and total — it returns undefined rather than throwing on a
// malformed value — and reused rather than restated for the reason the two imports above give: a
// second copy of the rule drifts from the one that actually decides.
import { dsnFromString } from '@sentry/core';
import { withGroupsScope } from '../consts/groups_claim.js';
import { isStandardOidcScope } from '../consts/oidc_scopes.js';

/*
 * The server settings that cannot be read straight off ApplicationConfig: collections turned into
 * Sets, and the values derived by cross-referencing scopes against claims. Everything else — every
 * feature flag and sub-option — is read flat from ApplicationConfig at its use site.
 */
export interface Configuration {
	scopes: Set<string>;
	/* What discovery advertises: derived from acrMap's values, never stated beside them. */
	acrValues: Set<string>;
	/* Which value each authentication the server can distinguish is reported as. */
	acrMap: AcrValues;
	clientAuthMethods: Set<string>;
	claims: ClaimsConfig;
	claimsSupported: Set<string>;
}

/*
 * A configuration to validate: the live ApplicationConfig, or a candidate one destined for it.
 *
 * Deliberately ApplicationConfigType itself, with no index signature bolted on. An index signature
 * would let this file read a setting that does not exist and get `undefined` — a check that silently
 * never fires. Every static read below is therefore key-checked against the declared settings.
 */
export type ConfigurationInput = ApplicationConfigType;

/*
 * The claims map: claim name -> null for a standalone claim, and scope name -> either a list of
 * claim names or a map of them. The list form is unpacked into the map form during validation, so
 * entries are read back more loosely than they are written.
 */
type ClaimsConfig = Record<string, unknown>;

/*
 * The distinction -> value map an operator controls, checked here rather than only at the admin
 * route so the console, the agent surface and boot all refuse the same things for the same reasons.
 * Returns the map; the supported set advertised in discovery is derived from its values, never
 * stated beside them, so the two cannot disagree.
 */
function toAcrValues(value: unknown): AcrValues {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) {
		throw new TypeError(
			`acrValues must be a map of ${ACR_DISTINCTIONS.join(', ')} to the value each is reported as`
		);
	}

	const map = value as Record<string, unknown>;

	for (const key of Object.keys(map)) {
		if (!(ACR_DISTINCTIONS as readonly string[]).includes(key)) {
			throw new TypeError(
				`acrValues names '${key}', which is not an authentication the server can distinguish`
			);
		}
	}

	const seen = new Map<string, AcrDistinction>();
	for (const distinction of ACR_DISTINCTIONS) {
		const assigned = map[distinction];
		if (typeof assigned !== 'string' || !assigned) {
			throw new TypeError(
				`acrValues.${distinction} must be a non-empty string — a sign-in of that kind would otherwise have no context to report`
			);
		}
		if (assigned === RESERVED_ACR_VALUE) {
			throw new TypeError(
				`acrValues.${distinction} may not be '${RESERVED_ACR_VALUE}': OIDC Core §2 reserves it for an authentication carrying no confidence that the same person is there`
			);
		}
		const clash = seen.get(assigned);
		if (clash) {
			throw new TypeError(
				`acrValues.${distinction} repeats the value given to ${clash}; a requested context would then be satisfied by either sign-in`
			);
		}
		seen.set(assigned, distinction);
	}

	return Object.fromEntries(
		ACR_DISTINCTIONS.map((d) => [d, map[d] as string])
	) as AcrValues;
}

function toSet(name: string, value: unknown): Set<string> {
	const members: unknown = value instanceof Set ? [...value] : value;
	if (!isList(members)) {
		throw new TypeError(`${name} must be an Array or Set`);
	}
	if (
		!members.every((member): member is string => typeof member === 'string')
	) {
		throw new TypeError(`${name} must hold only strings`);
	}
	return new Set(members);
}

/*
 * Each member either stands alone (null) or defines a scope by the claims it releases — a list of names,
 * or the map `unpackArrayClaims` turns that list into. Anything else used to be carried silently: a
 * string made no scope and no claim, and a number in a list became a claim named "42". Checked here so
 * boot and the admin PUT refuse the same values.
 */
function checkClaims(claims: unknown) {
	if (!isPlainObject(claims)) {
		throw new TypeError('claims must be an object');
	}
	for (const [name, value] of Object.entries(claims)) {
		const valid =
			value === null ||
			(Array.isArray(value) &&
				value.every((claim) => typeof claim === 'string')) ||
			(isPlainObject(value) &&
				Object.values(value).every((claim) => claim === null));
		if (!valid) {
			throw new TypeError(
				`claims.${name} must be null or a list of claim names`
			);
		}
	}
}

function collectScopes(scopes: Set<string>, claims: ClaimsConfig) {
	const claimDefinedScopes: string[] = [];
	Object.entries(claims).forEach(([key, value]) => {
		if (isPlainObject(value) || Array.isArray(value)) {
			claimDefinedScopes.push(key);
		}
	});
	claimDefinedScopes.forEach((scope) => {
		if (typeof scope === 'string' && !scopes.has(scope)) {
			scopes.add(scope);
		}
	});
}

/*
 * Checked against the scope set the claims pass just built, so a description can only name a scope this
 * instance defines — and removing a scope while it is still described is refused rather than left as a
 * sentence about nothing. The standard scopes are refused too: the consent page describes them itself, and
 * a second description would contradict the first on the same page.
 */
function checkConsentScopeDescriptions(
	config: ConfigurationInput,
	scopes: ReadonlySet<string>
) {
	const descriptions = config['consent.scopeDescriptions'];
	if (!isPlainObject(descriptions)) {
		throw new TypeError('consent.scopeDescriptions must be an object');
	}
	for (const [scope, description] of Object.entries(descriptions)) {
		if (isStandardOidcScope(scope)) {
			throw new TypeError(
				`consent.scopeDescriptions['${scope}'] describes a standard scope, which the consent page already describes`
			);
		}
		if (!scopes.has(scope)) {
			throw new TypeError(
				`consent.scopeDescriptions['${scope}'] describes a scope this instance does not define`
			);
		}
		if (
			typeof description !== 'string' ||
			!description.trim() ||
			description.length > 200
		) {
			throw new TypeError(
				`consent.scopeDescriptions['${scope}'] must be 1 to 200 characters of text`
			);
		}
	}
}

function unpackArrayClaims(claims: ClaimsConfig) {
	Object.entries(claims).forEach(([key, value]) => {
		if (isList(value)) {
			claims[key] = value.reduce<Record<string, null>>((accumulator, claim) => {
				const scope = accumulator;
				// checkClaims has already refused a list holding anything but strings.
				if (typeof claim === 'string') scope[claim] = null;
				return scope;
			}, {});
		}
	});
}

function ensureOpenIdSub(claims: ClaimsConfig) {
	const { openid } = claims;
	if (!isPlainObject(openid)) {
		// Previously an incidental "Cannot convert undefined or null to object" from Object.keys.
		// Same TypeError, but it names the setting at fault.
		throw new TypeError(
			'claims.openid must be an object or an array of claim names'
		);
	}
	if (!Object.keys(openid).includes('sub')) {
		openid.sub = null;
	}
}

function collectClaims(scopes: Set<string>, claims: ClaimsConfig): Set<string> {
	const claimsSupported = new Set<string>();
	scopes.forEach((scope) => {
		// Only the scopes that define claims contribute names. A scope whose entry is `null` is a
		// standalone claim, picked up by the pass below.
		const defined = claims[scope];
		if (isPlainObject(defined)) {
			Object.keys(defined).forEach(Set.prototype.add.bind(claimsSupported));
		}
	});

	Object.entries(claims).forEach(([key, value]) => {
		if (value === null) claimsSupported.add(key);
	});

	return claimsSupported;
}

// The five common data fields RFC 9396 §2 defines. `identifier` is single-valued, so a descriptor
// can only mark it required — fixing a permitted set of per-resource identifiers restricts nothing.
const RAR_LIST_FIELDS = ['actions', 'locations', 'datatypes', 'privileges'];
const RAR_COMMON_FIELDS = [...RAR_LIST_FIELDS, 'identifier'];

/*
 * A type descriptor is pure JSON so the whole map round-trips through configStore and the admin PUT;
 * the former shape was `{ validate: fn }`, which a catalog entry can never carry, and that is why the
 * feature was unconfigurable. A code-registered `validate` survives as an optional escape hatch for
 * semantics data cannot express.
 */
function checkRichAuthorizationRequests(config: ConfigurationInput) {
	/*
	 * The shape is checked whether or not the feature is on: the consent screen reads every type's
	 * label on each render, so a malformed map stored while RAR was off broke consent for everyone.
	 */
	const types = config['richAuthorizationRequests.types'];
	if (!isPlainObject(types)) {
		throw new TypeError(
			'features.richAuthorizationRequests.types must be an object'
		);
	}

	// With no types every authorization_details value is rejected before any hook runs, so the
	// combination is never what an operator meant.
	if (
		config['richAuthorizationRequests.enabled'] &&
		!Object.keys(types).length
	) {
		throw new TypeError(
			'features.richAuthorizationRequests.types must declare at least one type when richAuthorizationRequests is enabled'
		);
	}

	for (const [k, v] of Object.entries(types)) {
		if (!isPlainObject(v)) {
			throw new TypeError(
				'features.richAuthorizationRequests.types attribute values must be objects'
			);
		}

		if (typeof v.label !== 'string' || !v.label.length) {
			throw new TypeError(
				`features.richAuthorizationRequests.types['${k}'].label must be a non-empty string`
			);
		}

		if (v.fields !== undefined) {
			if (!isPlainObject(v.fields)) {
				throw new TypeError(
					`features.richAuthorizationRequests.types['${k}'].fields must be an object`
				);
			}

			for (const [field, constraint] of Object.entries(v.fields)) {
				if (!RAR_COMMON_FIELDS.includes(field)) {
					throw new TypeError(
						`features.richAuthorizationRequests.types['${k}'].fields must only constrain ${RAR_COMMON_FIELDS.join(', ')}`
					);
				}
				if (!isPlainObject(constraint)) {
					throw new TypeError(
						`features.richAuthorizationRequests.types['${k}'].fields['${field}'] must be an object`
					);
				}
				if (
					constraint.required !== undefined &&
					typeof constraint.required !== 'boolean'
				) {
					throw new TypeError(
						`features.richAuthorizationRequests.types['${k}'].fields['${field}'].required must be a boolean`
					);
				}
				if (constraint.allowed !== undefined) {
					if (!RAR_LIST_FIELDS.includes(field)) {
						throw new TypeError(
							`features.richAuthorizationRequests.types['${k}'].fields['${field}'] must not declare allowed values`
						);
					}
					if (
						!Array.isArray(constraint.allowed) ||
						!constraint.allowed.length ||
						constraint.allowed.some(
							(value) => typeof value !== 'string' || !value.length
						)
					) {
						throw new TypeError(
							`features.richAuthorizationRequests.types['${k}'].fields['${field}'].allowed must be a non-empty array of non-empty strings`
						);
					}
				}
			}
		}

		if (
			v.allowUnknownFields !== undefined &&
			typeof v.allowUnknownFields !== 'boolean'
		) {
			throw new TypeError(
				`features.richAuthorizationRequests.types['${k}'].allowUnknownFields must be a boolean`
			);
		}

		const { validate } = v;
		if (
			validate !== undefined &&
			(typeof validate !== 'function' ||
				!['Function', 'AsyncFunction'].includes(validate.constructor.name))
		) {
			throw new TypeError(
				`features.richAuthorizationRequests.types['${k}'].validate must be a function`
			);
		}
	}
}

function checkCibaDeliveryModes(config: ConfigurationInput) {
	const modes = config['ciba.deliveryModes'];
	if (!modes.length) {
		throw new TypeError('features.ciba.deliveryModes must not be empty');
	}

	for (const mode of modes) {
		if (!CIBA_DELIVERY_MODES.some((supported) => supported === mode)) {
			throw new TypeError(
				'only poll and ping CIBA delivery modes are supported'
			);
		}
	}
}

/*
 * The rate limiter's numbers, checked at boot because both ways of getting them wrong fail silently at
 * runtime: a non-positive allowance refuses every request, and a non-positive window makes every
 * request look like the first of a new one. Neither throws and neither logs, so a server misconfigured
 * either way looks healthy until someone reads the traffic.
 *
 * Checked even when the limiter is switched off. Skipping them for a disabled limiter would accept a
 * value at the moment it is written and refuse to boot months later, when an operator turns the
 * capability on and has no reason to connect the two events.
 */
function checkRateLimit(config: ConfigurationInput) {
	const positiveIntegers = [
		'rateLimit.maxTrackedOrigins',
		'rateLimit.strict.max',
		'rateLimit.strict.windowSeconds',
		'rateLimit.ordinary.max',
		'rateLimit.ordinary.windowSeconds',
		'rateLimit.public.max',
		'rateLimit.public.windowSeconds'
	] as const;

	for (const key of positiveIntegers) {
		const value = config[key];
		if (!Number.isSafeInteger(value) || value < 1) {
			// The key is named because an operator reading a failed boot has seven of these to choose from.
			throw new TypeError(`${key} must be a positive integer`);
		}
	}
}

/*
 * How the caller address is found. "listed" with nothing listed is refused rather than read as "direct":
 * an operator who chose it meant to trust a proxy, and silently trusting none would put every caller
 * behind that proxy into one allowance. A malformed entry refuses the whole list, never part of it.
 */
function checkClientAddress(config: ConfigurationInput) {
	const source = config['clientAddress.source'];
	if (!(CLIENT_ADDRESS_SOURCES as readonly string[]).includes(source)) {
		throw new TypeError(
			`clientAddress.source must be one of ${formatters.formatList([...CLIENT_ADDRESS_SOURCES])}`
		);
	}
	const proxies = config['clientAddress.trustedProxies'];
	if (
		!Array.isArray(proxies) ||
		proxies.length > MAX_TRUSTED_PROXIES ||
		!proxies.every((entry) => typeof entry === 'string') ||
		rangeList(proxies) === null
	) {
		throw new TypeError(
			`clientAddress.trustedProxies must be at most ${MAX_TRUSTED_PROXIES} IP addresses or address/prefix ranges`
		);
	}
	if (source === 'listed' && proxies.length === 0) {
		throw new TypeError(
			'clientAddress.source "listed" needs at least one address in clientAddress.trustedProxies'
		);
	}

	const mail = config['mail.requestsPerCallerPerHour'];
	if (
		!Number.isSafeInteger(mail) ||
		mail < 1 ||
		mail > MAIL_REQUESTS_PER_HOUR_MAX
	) {
		throw new TypeError(
			`mail.requestsPerCallerPerHour must be an integer from 1 to ${MAIL_REQUESTS_PER_HOUR_MAX}`
		);
	}
}

/*
 * The per-connection SCIM allowance. A floor rather than only a positive integer, because the floor is a
 * conformance requirement (IPSIE AL SCIM §4.3: at least 25 requests a second per tenant), and a value under
 * it is accepted today and discovered as a provisioning backlog during a customer's mass onboarding.
 */
export const SCIM_MIN_REQUESTS_PER_SECOND = 25;

function checkScimRateLimit(config: ConfigurationInput) {
	const max = config['scim.rateLimit.max'];
	const windowSeconds = config['scim.rateLimit.windowSeconds'];
	for (const [key, value] of [
		['scim.rateLimit.max', max],
		['scim.rateLimit.windowSeconds', windowSeconds]
	] as const) {
		if (!Number.isSafeInteger(value) || value < 1) {
			throw new TypeError(`${key} must be a positive integer`);
		}
	}
	if (max / windowSeconds < SCIM_MIN_REQUESTS_PER_SECOND) {
		throw new TypeError(
			`scim.rateLimit.max / scim.rateLimit.windowSeconds must allow at least ${SCIM_MIN_REQUESTS_PER_SECOND} requests a second`
		);
	}
}

/* How many regular teams one administrator may own while plans are on (specs/102); zero is a real answer. */
function checkPlans(config: ConfigurationInput) {
	const allowance = config['plans.regularTeamsPerAdministrator'];
	if (!Number.isSafeInteger(allowance) || allowance < 0) {
		throw new TypeError(
			'plans.regularTeamsPerAdministrator must be a whole number, zero or more'
		);
	}
}

/*
 * The login throttle's numbers, checked at boot for the reason checkRateLimit states — a bad value
 * here fails silently at runtime — plus one this feature adds: the range is what stands in for the
 * `enabled` switch it deliberately does not have. A cap of a million is a disabled throttle spelled
 * differently, so the bounds are the ones inside which the protection still means something.
 *
 * The ceiling is bounded above by the counter's retention (24h, LOGIN_RETENTION_SECONDS): the record
 * must outlive its own window or the escalation never happens, and enforcing that here is what keeps
 * an operator from having to maintain two numbers in the right order.
 */
function checkLoginThrottle(config: ConfigurationInput) {
	const cap = config['loginThrottle.failureCap'];
	const window = config['loginThrottle.windowSeconds'];
	const ceiling = config['loginThrottle.windowCeilingSeconds'];

	if (!Number.isSafeInteger(cap) || cap < 1) {
		throw new TypeError('loginThrottle.failureCap must be a positive integer');
	}
	/*
	 * NIST SP 800-63B §5.2.2 puts the limit at no more than 100 consecutive failed attempts. A value
	 * above it is refused rather than warned about: it would leave the door answering guesses at a rate
	 * the throttle exists to end, while every test still passed.
	 */
	if (cap > 100) {
		throw new TypeError(
			'loginThrottle.failureCap must be at most 100 — a higher cap does not throttle'
		);
	}
	if (!Number.isSafeInteger(window) || window < 60) {
		throw new TypeError(
			'loginThrottle.windowSeconds must be an integer of at least 60'
		);
	}
	if (!Number.isSafeInteger(ceiling) || ceiling < window) {
		throw new TypeError(
			'loginThrottle.windowCeilingSeconds must be an integer no smaller than loginThrottle.windowSeconds'
		);
	}
	if (ceiling > LOGIN_RETENTION_SECONDS) {
		throw new TypeError(
			`loginThrottle.windowCeilingSeconds must be at most ${LOGIN_RETENTION_SECONDS} — a window longer than a counter's retention would reopen the door by reaping the counter`
		);
	}
}

/*
 * The two assertion-grant lifetimes (specs/108). Bounded rather than free because each is a security
 * ceiling spelled as a number: an ID-JAG that lives an hour is a refresh token by another name, and an
 * accepted assertion lifetime of a day lets a provider issue standing credentials.
 */
function checkAssertionGrants(config: ConfigurationInput) {
	const issued = config['tokenExchange.idJagLifetime'];
	if (!Number.isSafeInteger(issued) || issued < 30 || issued > 600) {
		throw new TypeError(
			'tokenExchange.idJagLifetime must be an integer from 30 to 600 seconds'
		);
	}
	const accepted = config['jwtBearer.maxAssertionLifetime'];
	if (!Number.isSafeInteger(accepted) || accepted < 60 || accepted > 3600) {
		throw new TypeError(
			'jwtBearer.maxAssertionLifetime must be an integer from 60 to 3600 seconds'
		);
	}
}

const DAY_SECONDS = 24 * 60 * 60;
export const REFRESH_IDLE_TTL_MIN = 1 * DAY_SECONDS;
export const REFRESH_IDLE_TTL_MAX = 90 * DAY_SECONDS;
export const REFRESH_MAX_TTL_MIN = 14 * DAY_SECONDS;
export const REFRESH_MAX_TTL_MAX = 365 * DAY_SECONDS;
export const REFRESH_BROWSER_MAX_TTL_MIN = 1 * DAY_SECONDS;
export const REFRESH_BROWSER_MAX_TTL_MAX = 90 * DAY_SECONDS;

/*
 * Bounded lifetimes for offline-access grants and refresh tokens (specs/147). Checked at boot and on
 * save whether or not offline_access is currently requested: an unbounded or contradictory pair must
 * never be persisted.
 */
function checkRefreshTokenLifetimes(config: ConfigurationInput) {
	const idle = config['refreshToken.idleTtlSeconds'];
	if (
		!Number.isSafeInteger(idle) ||
		idle < REFRESH_IDLE_TTL_MIN ||
		idle > REFRESH_IDLE_TTL_MAX
	) {
		throw new TypeError(
			`refreshToken.idleTtlSeconds must be an integer from ${REFRESH_IDLE_TTL_MIN} to ${REFRESH_IDLE_TTL_MAX} seconds`
		);
	}

	const max = config['refreshToken.maxTtlSeconds'];
	if (
		!Number.isSafeInteger(max) ||
		max < REFRESH_MAX_TTL_MIN ||
		max > REFRESH_MAX_TTL_MAX
	) {
		throw new TypeError(
			`refreshToken.maxTtlSeconds must be an integer from ${REFRESH_MAX_TTL_MIN} to ${REFRESH_MAX_TTL_MAX} seconds`
		);
	}

	const browserMax = config['refreshToken.browserMaxTtlSeconds'];
	if (
		!Number.isSafeInteger(browserMax) ||
		browserMax < REFRESH_BROWSER_MAX_TTL_MIN ||
		browserMax > REFRESH_BROWSER_MAX_TTL_MAX
	) {
		throw new TypeError(
			`refreshToken.browserMaxTtlSeconds must be an integer from ${REFRESH_BROWSER_MAX_TTL_MIN} to ${REFRESH_BROWSER_MAX_TTL_MAX} seconds`
		);
	}

	if (idle > max) {
		throw new TypeError(
			'refreshToken.idleTtlSeconds must not exceed refreshToken.maxTtlSeconds'
		);
	}

	if (browserMax > max) {
		throw new TypeError(
			'refreshToken.browserMaxTtlSeconds must not exceed refreshToken.maxTtlSeconds'
		);
	}
}

/*
 * IPSIE SL1 §3.2.1: `session_expiry` is never less than 300 seconds after `iat`, so a smaller bound would
 * be raised to that anyway; and a relying party cannot be promised a session longer than this server's own.
 */
function checkSessionExpiry(config: ConfigurationInput) {
	const bound = config['idToken.relyingPartySessionLifetime'];
	if (!Number.isSafeInteger(bound) || bound < 300 || bound > ttl.Session) {
		throw new TypeError(
			`idToken.relyingPartySessionLifetime must be an integer from 300 to ${ttl.Session} seconds`
		);
	}
}

function checkDependantFeatures(config: ConfigurationInput) {
	if (config['jwtIntrospection.enabled'] && !config['introspection.enabled']) {
		throw new TypeError(
			'jwtIntrospection is only available in conjuction with introspection'
		);
	}

	if (config['jwtUserinfo.enabled'] && !config['userinfo.enabled']) {
		throw new TypeError(
			'jwtUserinfo is only available in conjuction with userinfo'
		);
	}

	if (
		config['registrationManagement.enabled'] &&
		!config['registration.enabled']
	) {
		throw new TypeError(
			'registrationManagement is only available in conjuction with registration'
		);
	}

	if (
		config['registration.enabled'] &&
		config['registration.policies'] &&
		!config['registration.initialAccessToken']
	) {
		throw new TypeError(
			'registration policies are only available in conjuction with adapter-backed initial access tokens'
		);
	}

	if (
		config['richAuthorizationRequests.enabled'] &&
		!config['resourceIndicators.enabled']
	) {
		throw new TypeError(
			'richAuthorizationRequests is only available in conjuction with enabled resourceIndicators'
		);
	}

	/*
	 * The list is built from what instances report, so taking it while reporting nothing is refused. The
	 * console turns this switch off with attack reporting in one save (its `dependsOn`); an agent turning
	 * reporting off is told to turn the list off as well.
	 */
	if (config['attackerList.enabled'] && !config['attackReports.enabled']) {
		throw new TypeError(
			'attackerList is only available in conjunction with attackReports: the list is built from what instances report, so turn on attack reporting first, or turn the list off with it'
		);
	}

	checkDpopNonces(config);
}

/*
 * The two DPoP nonce invariants.
 *
 * Neither can fire during a healthy boot: configs/application.ts provisions a usable secret before it
 * calls this function, so by the time a configuration is validated the secret is already there. They
 * are here so the guarantee does not rest on that ordering holding forever. This is a pure function of
 * its argument, which means a test can hand it the state a running server cannot reach — and if
 * provisioning is ever reordered, moved, or made conditional, the boot fails here with a message
 * naming the setting instead of every DPoP request failing with an internal error.
 *
 * That was the defect: `dpop.requireNonce` was reachable from the admin UI, nothing cross-checked it
 * against the secret, and the result was a 500 on every request carrying a DPoP proof.
 *
 * Deliberately absent: a rule against requiring a nonce while `dpop.enabled` is false. With DPoP off
 * no proof is examined, so the requirement is inert and cannot fail.
 */
function checkDpopNonces(config: ConfigurationInput) {
	const secret = config['dpop.nonceSecret'];

	if (config['dpop.requireNonce'] && config['dpop.enabled'] && !secret) {
		throw new TypeError(
			'dpop.requireNonce needs a dpop.nonceSecret: the server cannot demand a nonce it has no ' +
				'secret to derive one from'
		);
	}

	// Checked whether or not a nonce is required, because the nonce generator is built for every
	// DPoP-bearing request: an unusable secret breaks all DPoP traffic, not only the nonce path.
	if (secret !== undefined && !isUsableNonceSecret(secret)) {
		throw new TypeError('dpop.nonceSecret must be a 32-byte Buffer instance');
	}
}

function checkAuthMethods(
	config: ConfigurationInput,
	clientAuthMethods: Set<string>
) {
	// Typed so a method outside TOKEN_ENDPOINT_AUTH_METHODS cannot be admitted here without the list.
	const admitted: TokenEndpointAuthMethod[] = [
		'none',
		'client_secret_basic',
		'client_secret_jwt',
		'client_secret_post',
		'private_key_jwt'
	];

	if (config['mTLS.enabled'] && config['mTLS.tlsClientAuth']) {
		admitted.push('tls_client_auth');
	}

	if (config['mTLS.enabled'] && config['mTLS.selfSignedTlsClientAuth']) {
		admitted.push('self_signed_tls_client_auth');
	}

	const authMethods = new Set<string>(admitted);

	clientAuthMethods.forEach((method) => {
		if (!authMethods.has(method)) {
			throw new TypeError(
				`only supported clientAuthMethods are ${formatters.formatList([...authMethods])}`
			);
		}
	});
}

const ORIGIN_CAPTURE_LEVELS = ['omitted', 'anonymized', 'full'];

/*
 * The error store's bounds, checked whether or not the capability is on.
 *
 * Unconditional deliberately, unlike checkDeviceFlow below: the bounds are what stop a switched-on
 * store from growing without limit, so a deployment must not be able to persist a nonsensical one
 * while the feature is off and have it take effect on the restart that enables it.
 */
function checkErrorStore(config: ConfigurationInput) {
	const bounds = [
		'errorStore.retentionDays',
		'errorStore.maxGroups',
		'errorStore.samplesPerGroup',
		'errorStore.queueDepth'
	] as const;

	for (const key of bounds) {
		const value = config[key];
		if (!Number.isInteger(value) || value < 1) {
			throw new TypeError(`${key} must be a positive integer`);
		}
	}

	if (
		!ORIGIN_CAPTURE_LEVELS.includes(config['errorStore.originCaptureLevel'])
	) {
		throw new TypeError(
			`errorStore.originCaptureLevel must be one of ${formatters.formatList([...ORIGIN_CAPTURE_LEVELS])}`
		);
	}
}

/*
 * The Sentry integration: its bound unconditionally, its prerequisites only when it is on.
 *
 * The split matches checkErrorStore's reasoning. The queue depth is what stops a switched-on
 * integration from growing without limit, so it is refused whether or not reporting is enabled —
 * otherwise a nonsensical depth could be persisted while off and take effect on the restart that
 * enables it. The prerequisites are conditional because a credential prepared before the switch is
 * thrown is a normal sequence, and refusing it would make the setting impossible to stage.
 *
 * Both messages name what is missing rather than merely reporting that something is. An operator who
 * has just enabled this and restarted into a refusal needs to be told which of the two things to go
 * and fix.
 */
function checkSentry(config: ConfigurationInput) {
	if (!config['sentry.enabled']) {
		return;
	}

	const dsn = config['sentry.dsn'].trim();
	if (!dsn || !dsnFromString(dsn)) {
		throw new TypeError(
			'sentry.enabled requires a usable sentry.dsn — the ingestion credential of the receiving project'
		);
	}

	/*
	 * The invariant that makes "a failure never leaves without also being recorded" unexpressible
	 * rather than merely forbidden: the outbound event is projected from the internal record, so
	 * reporting with no store is not a degraded mode, it is a state with no event source at all.
	 */
	if (!config['errorStore.enabled']) {
		throw new TypeError(
			'sentry.enabled requires errorStore.enabled — outbound reporting is an additional destination for a recorded fault, never an alternative to recording it'
		);
	}
}

/*
 * What the IPSIE SL1 profile needs from the other settings, as data: the validator refuses a configuration that breaks
 * one, and readiness (lib/sl1/readiness.ts) reports them before an operator switches, from this one table.
 *  - registration: SL1 §3.2.1 "MUST NOT support unauthenticated Dynamic Client Registration requests".
 *  - DPoP: SL1 §3.2.1 "SHOULD only issue sender-constrained access tokens using DPoP"; the profile makes it every token.
 *  - PKCE: SL1 §3.2.1 requires S256 PKCE, which only `pkce.required` makes unconditional.
 *  - encryption: IPSIE Common Requirements §3.4, encryption of back-channel assertions "MUST be offered".
 *  - PAR's unregistered redirect URIs: SL1 §3.2.1 requires preregistered redirect URIs, and that branch checks a URI
 *    the per-request `http` refusal never sees (lib/actions/authorization/check_redirect_uri.ts).
 */
export const SL1_SETTING_PREREQUISITES: ReadonlyArray<{
	key: keyof ConfigurationInput;
	required: string;
	holds: (config: ConfigurationInput) => boolean;
}> = [
	{
		key: 'registration.enabled',
		required:
			'off, or registration.initialAccessToken set in deployment configuration',
		holds: (config) =>
			!config['registration.enabled'] ||
			Boolean(config['registration.initialAccessToken'])
	},
	{
		key: 'dpop.enabled',
		required: 'on',
		holds: (config) => config['dpop.enabled']
	},
	{
		key: 'pkce.required',
		required: 'on',
		holds: (config) => config['pkce.required']
	},
	{
		key: 'encryption.enabled',
		required: 'on',
		holds: (config) => config['encryption.enabled']
	},
	{
		key: 'par.allowUnregisteredRedirectUris',
		required: 'off',
		holds: (config) => !config['par.allowUnregisteredRedirectUris']
	}
];

/*
 * Also refuses the reverse order — DPoP turned off while the profile is on — and holds at boot, as every check here does.
 * The issuer prerequisite (a PS256 signing key at every issuer) needs the key store, so the settings route checks it.
 */
function checkIpsieSl1(config: ConfigurationInput) {
	if (!config['ipsieSl1.enabled']) {
		return;
	}

	const unmet = SL1_SETTING_PREREQUISITES.filter((p) => !p.holds(config));
	if (unmet.length) {
		throw new TypeError(
			`ipsieSl1.enabled requires ${unmet.map((p) => `${p.key} ${p.required}`).join('; ')}`
		);
	}
}

function checkDeviceFlow(config: ConfigurationInput) {
	if (config['deviceFlow.enabled']) {
		if (!['base-20', 'digits'].includes(config['deviceFlow.charset'])) {
			throw new TypeError('only supported charsets are "base-20" and "digits"');
		}
		if (!/^[-* ]*$/.test(config['deviceFlow.mask'])) {
			throw new TypeError(
				'mask can only contain asterisk("*"), hyphen-minus("-") and space(" ") characters'
			);
		}
		/*
		 * At least one asterisk, because the asterisks are the whole of the code's entropy.
		 *
		 * `generate` (helpers/user_codes.ts) substitutes a random character for each `*` and copies
		 * every other character through verbatim, so a mask with none — "", "-", "---", all of which
		 * satisfy the character check above — makes the "generated" code the mask itself, identical for
		 * every device that ever pairs. The user code exists so that approving a pairing requires
		 * possession of something the approver was shown; with no random part, guessing it is not an
		 * attack but a reading of the configuration.
		 *
		 * A floor and not a policy: how many asterisks are enough is a judgement an operator makes, and
		 * the console shows the resulting entropy so they can make it. Zero is not a weak answer to
		 * that question, it is the absence of a code.
		 */
		if (!config['deviceFlow.mask'].includes('*')) {
			throw new TypeError(
				'mask must contain at least one asterisk("*") — the asterisks are the only random part of a user code, so a mask without one issues the same code to every device'
			);
		}
	}
}

/*
 * validateConfiguration
 *
 * Check a server configuration and return the values derived from it. Throws a TypeError on any
 * combination the server cannot run with — an unsupported client auth method, or a feature enabled
 * without the one it depends on.
 *
 * A pure function of the config passed in, deliberately: it neither reads nor writes the live
 * ApplicationConfig. That is what lets the admin settings API check a configuration it is *about*
 * to persist against the very same invariants the server enforces at boot, instead of maintaining
 * its own copy of them that can drift.
 *
 * `config.claims` is cloned before processing, so a caller's object is never mutated.
 */
export function validateConfiguration(
	config: ConfigurationInput
): Configuration {
	const scopes = toSet('scopes', config.scopes);
	const acrMap = toAcrValues(config.acrValues);
	const acrValues = new Set(Object.values(acrMap));
	const clientAuthMethods = toSet(
		'clientAuthMethods',
		config.clientAuthMethods
	);
	checkClaims(config.claims);
	/*
	 * `groups` is built in beside `amr` below, and for the same reason: a stored setting replaces the default
	 * whole, so a default entry would never reach an instance whose operator once saved it. Mirrored in
	 * discoverySupport.ts.
	 */
	const claims = structuredClone(merge({}, withGroupsScope(config.claims)));

	// Order is significant: each claims pass below builds on the one before it.
	collectScopes(scopes, claims);
	checkConsentScopeDescriptions(config, scopes);
	unpackArrayClaims(claims);
	ensureOpenIdSub(claims);
	const claimsSupported = collectClaims(scopes, claims);
	/*
	 * `amr` describes the sign-in, like `sid`, and every ID token from a sign-in carries it whatever
	 * the request asked; it is not the claims setting's to release. Added here rather than to the
	 * setting's default because a stored setting replaces that default whole, so an instance whose
	 * operator once saved it would emit a claim it never advertised. Mirrored in discoverySupport.ts.
	 * `session_expiry`, `auth_time` and `acr` (IPSIE SL1 §3.2.1) are in every ID token for the same reason,
	 * and added the same way.
	 */
	claimsSupported.add('amr');
	claimsSupported.add('session_expiry');
	claimsSupported.add('auth_time');
	claimsSupported.add('acr');

	checkDependantFeatures(config);
	checkDeviceFlow(config);
	checkAuthMethods(config, clientAuthMethods);
	checkCibaDeliveryModes(config);
	checkRichAuthorizationRequests(config);
	checkErrorStore(config);
	checkSentry(config);
	checkRateLimit(config);
	checkClientAddress(config);
	checkScimRateLimit(config);
	checkPlans(config);
	checkLoginThrottle(config);
	checkAssertionGrants(config);
	checkRefreshTokenLifetimes(config);
	checkSessionExpiry(config);
	checkIpsieSl1(config);

	return {
		scopes,
		acrValues,
		acrMap,
		clientAuthMethods,
		claims,
		claimsSupported
	};
}
