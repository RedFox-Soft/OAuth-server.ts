import crypto from 'node:crypto';

import nanoid from '../helpers/nanoid.ts';
import { pairwiseSalt } from '../configs/pairwiseSalt.ts';
import { TemporarilyUnavailable } from '../helpers/errors.ts';
import { sectorIdentifier } from '../models/client/sector.ts';
import { grantTypeAllowed } from '../models/client/checks.ts';
import { refreshLifetimePolicy } from '../configs/liveTime.js';
import type { OIDCContext } from '../helpers/oidc_context.ts';
import type { Client } from '../models/client.ts';

// The artifact a session or refresh-token decision is made for: all these defaults read is its scopes.
type ScopedArtifact = { readonly scopes: Set<string> };

export function idFactory(_oidc: OIDCContext) {
	return nanoid();
}

export async function secretFactory(_oidc: OIDCContext) {
	return crypto.randomBytes(64).toString('base64url');
}

// Decides whether the given artifact is bound to the end-user session; the
// default binds everything except offline_access grants so they survive logout.
export async function expiresWithSession(
	_oidc: OIDCContext,
	code: ScopedArtifact
) {
	return !code.scopes.has('offline_access');
}

// Decides whether a refresh token is issued for this exchange. Whether the grant is supported at
// all is not decided here: it follows `offline_access` among the supported scopes
// (supportedGrantTypes), so an override issuing without that scope issues tokens /token refuses.
export async function issueRefreshToken(
	_oidc: OIDCContext,
	client: Client,
	code: ScopedArtifact
) {
	return (
		grantTypeAllowed(client, 'refresh_token') &&
		code.scopes.has('offline_access')
	);
}

/*
 * The pseudonym a relying party receives instead of the account's own identifier, scoped to the
 * client's sector. It is that relying party's account key, so it has to be reproducible for as long
 * as the account exists — across restarts, hosts and instances.
 *
 * The salt used to be `os.hostname()`, which made it reproducible for as long as one container lived.
 * It now comes from persistent server state (configs/pairwiseSalt.ts), resolved once at startup.
 *
 * When there is no usable salt the request is refused rather than answered with a freshly derived
 * identifier. That asymmetry is the point: an identifier derived from a salt the server cannot
 * reproduce is worse than no identifier at all, because the relying party would store it and treat
 * the same person as a new account on the next restart. Refusing here covers every surface at once —
 * ID token, userinfo, introspection, interaction prompts and back-channel logout all reach the
 * derivation through this one function.
 */
export async function pairwiseIdentifier(accountId: string, client: Client) {
	const salt = pairwiseSalt();

	if (salt === null) {
		// Per refusal, not just once at startup: the startup line scrolls away, and this is the only
		// place that knows a real request was turned down because of it.
		console.warn(
			`refusing a pairwise identifier for client ${client.clientId}: the server has no usable ` +
				'pairwise salt, so any sub it derived now would change on the next restart. Repair the ' +
				'stored salt; every non-pairwise client is unaffected.'
		);
		throw new TemporarilyUnavailable(
			'the request cannot be served at this time',
			'no usable pairwise identifier salt; see the startup warning from configs/pairwiseSalt.ts'
		);
	}

	// Every pairwise client has one: its sector_identifier_uri host, or its single redirect host.
	const sector = sectorIdentifier(client);
	if (sector === undefined) {
		throw new Error(`client ${client.clientId} has no sector identifier`);
	}

	return crypto
		.createHash('sha256')
		.update(sector)
		.update(accountId)
		.update(salt)
		.digest('hex');
}

// Decides if and how a refresh token is rotated after use. Returns a Boolean;
// the default rotates public-client and near-expiry tokens (capped at ~1 year).
export async function rotateRefreshToken(oidc: OIDCContext) {
	const refreshToken = oidc.require('RefreshToken');
	const client = oidc.require('Client');

	// Cap the maximum amount of time a refresh token chain can rotate using the active policy maxTtlSeconds.
	if (refreshToken.totalLifetime() >= refreshLifetimePolicy().maxTtlSeconds) {
		return false;
	}

	// rotate non sender-constrained public client refresh tokens
	if (
		client.tokenEndpointAuthMethod === 'none' &&
		!refreshToken.isSenderConstrained()
	) {
		return true;
	}

	// rotate if the token is nearing expiration (it's beyond 70% of its lifetime)
	return refreshToken.ttlPercentagePassed() >= 70;
}
