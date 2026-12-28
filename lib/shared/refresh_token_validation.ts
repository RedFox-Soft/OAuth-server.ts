import {
	passkeyRequiredAndMissing,
	REQUIRE_PASSKEY_DESCRIPTION
} from '../client_policy/require_passkey.ts';
import { reachedAcr } from '../helpers/acr_satisfaction.ts';
import type { X509Certificate } from 'node:crypto';

import type { TokenParams } from '../actions/token.js';
import { findAccount } from '../addon/account.js';
import certificateThumbprint from '../helpers/certificate_thumbprint.js';
import type { Account, OIDCContext } from '../helpers/oidc_context.js';
import revoke from '../helpers/revoke.js';
import type { DPoPProof } from '../helpers/validate_dpop.js';
import { Grant } from '../models/grant.js';
import { RefreshToken } from '../models/refresh_token.js';
import { servingBucketIdOf } from '../admin/auth/bucketAddress.js';
import { sl1, sl1Exempt } from '../sl1/rules.js';
import {
	grantAbsoluteCap,
	isTokenBrowserSpaCapped
} from './refresh_lifetime.js';
import { refreshLifetimePolicy } from '../configs/liveTime.js';
import epochTime from '../helpers/epoch_time.js';
import {
	codeRequiredAndMissing,
	REQUIRE_CODE_DESCRIPTION
} from '../client_policy/require_code.js';

/*
 * What makes a refresh token usable, in one place: the refresh grant redeems one and the token exchange
 * accepts one as the subject of an ID-JAG (specs/108), and ID-JAG §4.3.3 asks the exchange to validate it
 * "the same way it would for a standard refresh_token grant". Two copies of these checks would drift the first
 * time one of them gained a check.
 *
 * It refuses with its own error so each caller answers in its own terms — `invalid_grant` for the refresh
 * grant, `invalid_request` for the exchange (RFC 8693 §2.2.2) — with the same reason underneath. It sets no
 * entity on the context: what a request did with the token is the caller's to record.
 */
export class RefreshTokenRefused extends Error {
	constructor(readonly reason: string) {
		super(reason);
	}
}

export interface UsableRefreshToken {
	refreshToken: RefreshToken;
	grant: Grant;
	account: Account;
	cert: X509Certificate | undefined;
	browserSpaCapped: boolean;
}

/*
 * A rotated token presented again revokes the whole grant, whether the earlier use was a request that has
 * finished or one racing this one — what a stolen token's holder and its owner refreshing at once looks like,
 * which must not yield two live chains. Wherever the token is presented: an exchange is a use too.
 *
 * Destroy the consumed token strictly BEFORE calling revoke(grantId) so any racing winner executing
 * its post-save fence either sees the token missing after revoke or finishes saving before revoke runs.
 */
export async function revokeReused(
	oidc: OIDCContext<TokenParams>,
	refreshToken: RefreshToken
): Promise<RefreshTokenRefused> {
	const { grantId } = refreshToken.payload;
	await refreshToken.destroy();
	if (grantId) {
		await revoke(grantId, oidc);
	}
	return new RefreshTokenRefused('refresh token already used');
}

export async function usableRefreshToken(
	oidc: OIDCContext<TokenParams>,
	value: string,
	dPoP: DPoPProof
): Promise<UsableRefreshToken> {
	const { client } = oidc;

	const refreshToken = await RefreshToken.find(value, {
		ignoreExpiration: true,
		error: new RefreshTokenRefused('refresh token not found')
	});

	if (refreshToken.payload.clientId !== client.clientId) {
		throw new RefreshTokenRefused('client mismatch');
	}

	/*
	 * Usable only at the issuer that issued it, and refused here before anything could consume, rotate or
	 * revoke it: a token presented at the wrong address is a misconfigured client, not evidence of theft, and
	 * the same token must go on working where it belongs. Compared by project id, as introspection compares,
	 * so a project that moves between address forms keeps its tokens.
	 */
	if (
		(await servingBucketIdOf(refreshToken.payload.bucketId)) !== oidc.bucket._id
	) {
		throw new RefreshTokenRefused('refresh token not found');
	}

	if (refreshToken.isExpired) {
		throw new RefreshTokenRefused('refresh token is expired');
	}

	let cert: X509Certificate | undefined;
	if (
		client.tlsClientCertificateBoundAccessTokens ||
		refreshToken.payload['x5t#S256']
	) {
		cert = oidc.getClientCertificate();
		if (!cert) {
			throw new RefreshTokenRefused(
				'mutual TLS client certificate not provided'
			);
		}
	}

	if (!dPoP && client.dpopBoundAccessTokens) {
		throw new RefreshTokenRefused('DPoP proof JWT not provided');
	}

	if (
		refreshToken.payload['x5t#S256'] &&
		(!cert || refreshToken.payload['x5t#S256'] !== certificateThumbprint(cert))
	) {
		throw new RefreshTokenRefused('failed x5t#S256 verification');
	}

	const { grantId } = refreshToken.payload;
	if (!grantId) {
		throw new RefreshTokenRefused('grant not found');
	}
	const grant = await Grant.find(grantId, {
		ignoreExpiration: true,
		error: new RefreshTokenRefused('grant not found')
	});

	if (grant.isExpired) {
		throw new RefreshTokenRefused('grant is expired');
	}

	const browserSpaCapped = await isTokenBrowserSpaCapped(client, refreshToken);
	const policy = refreshLifetimePolicy();
	const now = epochTime();

	if (
		!refreshToken.payload.expiresWithSession &&
		refreshToken.scopes.has('offline_access') &&
		!browserSpaCapped &&
		now >= grantAbsoluteCap(grant, policy)
	) {
		throw new RefreshTokenRefused('grant is expired');
	}

	if (
		browserSpaCapped &&
		now >= refreshToken.payload.iiat + policy.browserMaxTtlSeconds
	) {
		throw new RefreshTokenRefused('refresh token is expired');
	}

	if (grant.payload.clientId !== client.clientId) {
		throw new RefreshTokenRefused('client mismatch');
	}

	if (
		refreshToken.payload.jkt &&
		(!dPoP || refreshToken.payload.jkt !== dPoP.thumbprint)
	) {
		throw new RefreshTokenRefused('failed jkt verification');
	}

	/*
	 * RFC 9449 §5 binds every public client's refresh token to its DPoP key, and under the IPSIE SL1 profile every
	 * public client's tokens are bound, so an unbound one can only predate the profile. A confidential client's
	 * refresh token is never bound (§5: client authentication constrains it); its new access token is bound below.
	 */
	if (
		sl1() &&
		!sl1Exempt(client) &&
		client.tokenEndpointAuthMethod === 'none' &&
		!refreshToken.payload.jkt
	) {
		throw new RefreshTokenRefused('refresh token is not bound to a DPoP key');
	}

	/*
	 * An application that requires a code (specs/127) keeps none of the sign-ins that gave none, however long their
	 * refresh tokens live: turning the requirement on would otherwise leave weeks of password-only tokens in it. The
	 * application sends the person to sign in again, this time with a code.
	 */
	if (passkeyRequiredAndMissing(client, reachedAcr(refreshToken.payload))) {
		throw new RefreshTokenRefused(REQUIRE_PASSKEY_DESCRIPTION);
	}
	if (
		codeRequiredAndMissing(
			client,
			reachedAcr(refreshToken.payload),
			refreshToken.payload.amr
		)
	) {
		throw new RefreshTokenRefused(REQUIRE_CODE_DESCRIPTION);
	}

	const account = await findAccount(
		oidc,
		refreshToken.payload.accountId,
		refreshToken
	);

	if (!account) {
		throw new RefreshTokenRefused(
			'refresh token invalid (referenced account not found)'
		);
	}

	if (refreshToken.payload.accountId !== grant.payload.accountId) {
		throw new RefreshTokenRefused('accountId mismatch');
	}

	if (refreshToken.payload.consumed) {
		throw await revokeReused(oidc, refreshToken);
	}

	return { refreshToken, grant, account, cert, browserSpaCapped };
}
