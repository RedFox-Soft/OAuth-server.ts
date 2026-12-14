import type { OIDCContext } from 'lib/helpers/oidc_context.js';
import type { TokenParams } from 'lib/actions/token.js';
import difference from '../../helpers/_/difference.ts';
import {
	InvalidRequest,
	InvalidGrant,
	InvalidScope
} from '../../helpers/errors.ts';
import { member } from '../../helpers/_/object.ts';
import presence from '../../helpers/validate_presence.ts';
import { ApplicationConfig, configuration } from 'lib/configs/application.js';
import * as formatters from '../../helpers/formatters.ts';
import filterClaims from '../../helpers/filter_claims.ts';
import resolveResource from '../../helpers/resolve_resource.ts';
import checkRar from '../../shared/check_rar.ts';
import {
	getResourceServerInfo,
	rotateRefreshToken,
	rarForRefreshTokenResponse
} from '../../addon/index.js';

import { gty as cibaGty } from './ciba.ts';
import { gty as deviceCodeGty } from './device_code.ts';
import { issuingBucket } from 'lib/admin/auth/bucketAddress.js';
import { IdToken } from 'lib/models/id_token.js';
import { RefreshToken } from 'lib/models/refresh_token.js';
import { AccessToken } from 'lib/models/access_token.js';
import ResourceServer from 'lib/helpers/resource_server.js';
import { reachedAcr } from '../../helpers/acr_satisfaction.ts';
import { assertSignInMeets } from '../../resources/sign_in_requirement.js';
import { isMcpResource } from '../../mcp/resource_server.js';
import { noteBlockedMcpAttempt } from '../../mcp/blocked_attempts.js';
import type { DPoPProof } from 'lib/helpers/validate_dpop.js';
import { resourceTokenGroups } from '../../bucket_groups/claim.js';
import { issuerFor } from '../../configs/issuer.js';
import { routeNames } from '../../consts/param_list.js';
import { revokeGrantTokensOnly } from '../../helpers/revoke.ts';
import {
	grantAbsoluteCap,
	nextSlidingGrantExpiry
} from '../../shared/refresh_lifetime.js';
import {
	RefreshTokenRefused,
	revokeReused,
	usableRefreshToken
} from '../../shared/refresh_token_validation.js';
import { conformedIdTokenScope } from '../../consts/groups_claim.js';
import { sessionExpiryInput } from '../../shared/session_expiry.js';

function rarSupported(token: RefreshToken) {
	// The payload's `gty`: the model has no top-level accessor for it (token-payload-access-contract).
	const [origin] = token.payload.gty.split(' ');
	return origin !== cibaGty && origin !== deviceCodeGty;
}

const gty = 'refresh_token';

export const handler = async function refreshTokenHandler(
	oidc: OIDCContext<TokenParams>,
	dPoP: DPoPProof
) {
	presence(oidc, 'refresh_token');

	const { client } = oidc;

	let refreshTokenValue = oidc.params.refresh_token;
	/*
	 * Everything that makes the token usable is checked where the token exchange checks it too
	 * (lib/shared/refresh_token_validation.ts); what is left here is what only a redemption does.
	 */
	let usable;
	try {
		usable = await usableRefreshToken(oidc, refreshTokenValue, dPoP);
	} catch (error) {
		if (error instanceof RefreshTokenRefused) {
			throw new InvalidGrant(error.reason);
		}
		throw error;
	}
	const { grant, account, cert } = usable;
	let { refreshToken } = usable;

	if (oidc.params.scope) {
		const missing = difference(
			[...oidc.requestParamScopes],
			[...refreshToken.scopes]
		);

		if (missing.length !== 0) {
			throw new InvalidScope(
				`refresh token missing requested ${formatters.pluralize('scope', missing.length)}`,
				missing.join(' ')
			);
		}
	}

	oidc.entity('RefreshToken', refreshToken);
	oidc.entity('Grant', grant);
	oidc.entity('Account', account);

	/*
	 * The resource is resolved, and an API's sign-in requirement judged (specs/130 research R5), before the token is
	 * rotated. A refusal after rotation would leave the presented token spent, and the client's retry with it would read
	 * as reuse and revoke the person's whole sign-in; refused here, the token is untouched and still renews for any
	 * other resource of the same grant.
	 */
	const scope = oidc.params.scope
		? oidc.requestParamScopes
		: refreshToken.scopes;
	/*
	 * A no-op today: authorization_details is absent from the strict /token body schema, so the
	 * parameter can never be present here and the grant-level checks written for RFC 9396 §6 are
	 * unreachable. Kept as the seam §6 support plugs into rather than deleted and re-added — see
	 * specs/015-rar-end-to-end/research.md R19.
	 */
	await checkRar(oidc);
	const resource = await resolveResource(oidc, refreshToken, undefined, scope);
	const resourceServer = resource
		? new ResourceServer(
				resource,
				await getResourceServerInfo(oidc, resource, oidc.client)
			)
		: undefined;
	assertSignInMeets(
		resourceServer,
		{
			acr: reachedAcr(refreshToken.payload),
			authTime: refreshToken.payload.authTime
		},
		(unmet) => {
			if (unmet.passkey && isMcpResource(resourceServer?.audience)) {
				noteBlockedMcpAttempt('passkey_required', oidc.client.clientId);
			}
		}
	);

	const reused = async () =>
		new InvalidGrant((await revokeReused(oidc, refreshToken)).reason);

	// Unreachable while the /token schema refuses the parameter: the seam RFC 9396 §7 support plugs
	// into (wiki/concepts/rich-authorization-requests.md), read as the unknown it would then be.
	if (
		member(oidc.params, 'authorization_details') &&
		!rarSupported(refreshToken)
	) {
		throw new InvalidRequest(
			'authorization_details is unsupported for this refresh token'
		);
	}

	let consumedTokenId: string | undefined;
	if (await rotateRefreshToken(oidc)) {
		if (!(await refreshToken.consume())) {
			throw await reused();
		}
		consumedTokenId = refreshToken.id;
		oidc.entity('RotatedRefreshToken', refreshToken);

		const cap = usable.browserSpaCapped ? undefined : grantAbsoluteCap(grant);
		refreshToken = new RefreshToken({
			/* Rotation keeps the issuing bucket: a rotated token is the same grant, not a new one. */
			bucketId: refreshToken.payload.bucketId,
			accountId: refreshToken.payload.accountId,
			acr: refreshToken.payload.acr,
			signInAcr: refreshToken.payload.signInAcr,
			amr: refreshToken.payload.amr,
			authTime: refreshToken.payload.authTime,
			claims: refreshToken.payload.claims,
			client,
			expiresWithSession: refreshToken.payload.expiresWithSession,
			iiat: refreshToken.payload.iiat,
			grantId: refreshToken.payload.grantId,
			gty: refreshToken.payload.gty,
			nonce: refreshToken.payload.nonce,
			resource: refreshToken.payload.resource,
			rotations:
				typeof refreshToken.payload.rotations === 'number'
					? refreshToken.payload.rotations + 1
					: 1,
			scope: refreshToken.payload.scope,
			sessionUid: refreshToken.payload.sessionUid,
			sid: refreshToken.payload.sid,
			rar: refreshToken.payload.rar,
			'x5t#S256': refreshToken.payload['x5t#S256'],
			jkt: refreshToken.payload.jkt
		});
		if (!usable.browserSpaCapped) {
			refreshToken.adminMcpExempt = true;
			refreshToken.grantAbsoluteCap = cap;
		}

		if (refreshToken.payload.gty && !refreshToken.payload.gty.endsWith(gty)) {
			refreshToken.payload.gty = `${refreshToken.payload.gty} ${gty}`;
		}

		oidc.entity('RefreshToken', refreshToken);
		refreshTokenValue = await refreshToken.save();
	}

	const at = new AccessToken({
		/* Inherited from the artifact being redeemed, not from the address this redemption arrived at:
		 * the issuer is a fact about where the grant was established. */
		bucketId: refreshToken.payload.bucketId,
		accountId: account.accountId,
		client,
		expiresWithSession: refreshToken.payload.expiresWithSession,
		grantId: refreshToken.payload.grantId,
		gty: refreshToken.payload.gty,
		sessionUid: refreshToken.payload.sessionUid,
		sid: refreshToken.payload.sid,
		/* The original sign-in, not this refresh: a refresh is not a person signing in again. */
		authTime: refreshToken.payload.authTime,
		acr: refreshToken.payload.acr,
		signInAcr: refreshToken.payload.signInAcr,
		amr: refreshToken.payload.amr
	});

	if (client.tlsClientCertificateBoundAccessTokens && cert) {
		at.setThumbprint('x5t', cert);
	}

	if (dPoP) {
		at.setThumbprint('jkt', dPoP.thumbprint);
	}

	if (at.payload.gty && !at.payload.gty.endsWith(gty)) {
		at.payload.gty = `${at.payload.gty} ${gty}`;
	}

	if (resource && resourceServer) {
		at.resourceServer = resourceServer;
		/* An API that requires a passkey states so on every access token it receives (specs/143 FR-006). */
		if (at.resourceServer.signIn?.passkey) {
			at.payload.acr = configuration.acrMap.phishing_resistant;
		}
		at.payload.scope = grant.getResourceScopeFiltered(
			resource,
			[...scope].filter(Set.prototype.has.bind(at.resourceServer.scopes))
		);
		/* The user's groups, when the authorization granted them (specs/071 research R9). */
		Object.assign(
			at.payload,
			await resourceTokenGroups(
				grant.getOIDCScopeFiltered(scope),
				refreshToken.payload.bucketId,
				at.payload.accountId,
				`${issuerFor(oidc.bucket)}${routeNames.userinfo}`
			)
		);
	} else {
		at.payload.claims = refreshToken.payload.claims;
		at.payload.scope = grant.getOIDCScopeFiltered(scope);
	}

	// Absent rather than empty — see the same guard on the authorization_code grant.
	if (
		ApplicationConfig['richAuthorizationRequests.enabled'] &&
		at.resourceServer &&
		refreshToken.payload.rar
	) {
		const rar = await rarForRefreshTokenResponse(oidc, at.resourceServer);
		if (rar.length) {
			at.payload.rar = rar;
		}
	}

	oidc.entity('AccessToken', at);
	const accessToken = await at.save();

	/*
	 * Concurrent reuse fence (specs/147): if another request detected reuse on the consumed token
	 * and started revoking the grant while this request was saving `rt` and `at`, purge the newly
	 * saved tokens and fail closed before sliding the grant or answering HTTP 200.
	 */
	if (consumedTokenId) {
		const stillPresent = await RefreshToken.tryFind(consumedTokenId, {
			ignoreExpiration: true
		});
		if (!stillPresent) {
			if (grant.id) {
				await revokeGrantTokensOnly(grant.id);
			}
			throw new InvalidGrant('refresh token already used');
		}
	}

	if (
		!refreshToken.payload.expiresWithSession &&
		refreshToken.scopes.has('offline_access') &&
		!usable.browserSpaCapped
	) {
		grant.payload.exp = nextSlidingGrantExpiry(grant);
		grant.payload.lastModifiedAt = Date.now();
		await grant.save();
	}

	let idToken;
	if (scope.has('openid')) {
		const claims = filterClaims(refreshToken.payload.claims, 'id_token', grant);
		const rejected = grant.getRejectedOIDCClaims();
		const token = new IdToken(
			oidc.client,
			{
				...(await account.claims(
					'id_token',
					[...scope].join(' '),
					claims,
					rejected
				)),
				acr: refreshToken.payload.acr,
				amr: refreshToken.payload.amr,
				auth_time: refreshToken.payload.authTime
			},
			/* The bucket the grant was established in — a relying party compares this token's `iss`
			 * against the metadata it discovered for that bucket, not for whichever address this
			 * redemption arrived at. */
			await issuingBucket(refreshToken.payload.bucketId)
		);

		if (
			ApplicationConfig.conformIdTokenClaims &&
			ApplicationConfig['userinfo.enabled'] &&
			!at.payload.aud
		) {
			token.scope = conformedIdTokenScope(grant.getOIDCScopeFiltered(scope));
		} else {
			token.scope = grant.getOIDCScopeFiltered(scope);
		}
		token.mask = claims;
		token.rejected = rejected;

		token.set('nonce', refreshToken.payload.nonce);
		token.set('sid', refreshToken.payload.sid);
		/* IPSIE SL1 §3.2.1: every ID token says when the person authenticated and which context that
		 * satisfied, asked for or not; never invented where the sign-in did not record one. */
		if (refreshToken.payload.authTime !== undefined) {
			token.set('auth_time', refreshToken.payload.authTime);
		}
		if (refreshToken.payload.acr) token.set('acr', refreshToken.payload.acr);
		token.sessionExpiry = await sessionExpiryInput(
			refreshToken.payload.sessionUid
		);
		if (refreshToken.payload.amr?.length) {
			token.set('amr', refreshToken.payload.amr);
		}

		idToken = await token.issue('idtoken');
	}

	return {
		access_token: accessToken,
		expires_in: at.expiration,
		id_token: idToken,
		refresh_token: refreshTokenValue,
		scope: at.payload.scope || undefined,
		token_type: at.tokenType,
		authorization_details: at.payload.rar
	};
};
