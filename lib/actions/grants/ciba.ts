import {
	passkeyRequiredAndMissing,
	REQUIRE_PASSKEY_DESCRIPTION
} from '../../client_policy/require_passkey.ts';
import type { X509Certificate } from 'node:crypto';
import type { OIDCContext } from 'lib/helpers/oidc_context.js';
import type { TokenParams } from 'lib/actions/token.js';
import * as errors from '../../helpers/errors.ts';
import { member } from '../../helpers/_/object.ts';
import presence from '../../helpers/validate_presence.ts';
import { findAccount } from '../../addon/account.js';
import { ApplicationConfig } from 'lib/configs/application.js';
import filterClaims from '../../helpers/filter_claims.ts';
import revoke from '../../helpers/revoke.ts';
import resolveResource from '../../helpers/resolve_resource.ts';
import { getResourceServerInfo, issueRefreshToken } from '../../addon/index.js';
import {
	issuingBucket,
	servingBucketIdOf
} from 'lib/admin/auth/bucketAddress.js';
import { IdToken } from 'lib/models/id_token.js';
import { RefreshToken } from 'lib/models/refresh_token.js';
import { AccessToken } from 'lib/models/access_token.js';
import { BackchannelAuthenticationRequest } from 'lib/models/backchannel_authentication_request.js';
import { Grant } from 'lib/models/grant.js';
import ResourceServer from 'lib/helpers/resource_server.js';
import { reachedAcr } from '../../helpers/acr_satisfaction.ts';
import { assertSignInMeets } from '../../resources/sign_in_requirement.js';
import type { DPoPProof } from 'lib/helpers/validate_dpop.js';
import { resourceTokenGroups } from '../../bucket_groups/claim.js';
import { issuerFor } from '../../configs/issuer.js';
import { routeNames } from '../../consts/param_list.js';
import { conformedIdTokenScope } from '../../consts/groups_claim.js';
import { sessionExpiryInput } from '../../shared/session_expiry.js';
import { applyInitialRefreshTokenHints } from '../../shared/refresh_lifetime.js';
import {
	codeRequiredAndMissing,
	REQUIRE_CODE_DESCRIPTION
} from '../../client_policy/require_code.ts';

const { AuthorizationPending, ExpiredToken, InvalidGrant } = errors;

export const gty = 'ciba';

export const handler = async function cibaHandler(
	oidc: OIDCContext<TokenParams>,
	dPoP: DPoPProof
) {
	presence(oidc, 'auth_req_id');

	// Unreachable while the /token schema refuses the parameter: the seam RFC 9396 §7 support plugs
	// into (wiki/concepts/rich-authorization-requests.md), read as the unknown it would then be.
	if (member(oidc.params, 'authorization_details')) {
		throw new errors.InvalidRequest(
			'authorization_details is unsupported for this grant_type'
		);
	}

	const request = await BackchannelAuthenticationRequest.find(
		oidc.params.auth_req_id,
		{
			ignoreExpiration: true,
			error: new InvalidGrant('backchannel authentication request not found')
		}
	);

	if (request.payload.clientId !== oidc.client.clientId) {
		throw new InvalidGrant('client mismatch');
	}

	/* Only at the issuer that issued it, and before it can be consumed — see authorization_code.ts. */
	if ((await servingBucketIdOf(request.payload.bucketId)) !== oidc.bucket._id) {
		throw new InvalidGrant('backchannel authentication request not found');
	}

	let cert: X509Certificate | undefined;
	if (oidc.client.tlsClientCertificateBoundAccessTokens) {
		cert = oidc.getClientCertificate();
		if (!cert) {
			throw new InvalidGrant('mutual TLS client certificate not provided');
		}
	}

	if (!dPoP && oidc.client.dpopBoundAccessTokens) {
		throw new InvalidGrant('DPoP proof JWT not provided');
	}

	if (request.isExpired) {
		throw new ExpiredToken('backchannel authentication request is expired');
	}

	if (!request.payload.grantId && !request.payload.error) {
		throw new AuthorizationPending();
	}

	if (request.payload.consumed || !(await request.consume())) {
		if (request.payload.grantId) await revoke(request.payload.grantId, oidc);
		throw new InvalidGrant(
			'backchannel authentication request already consumed'
		);
	}

	if (request.payload.error) {
		throw errors.errorForCode(
			request.payload.error,
			request.payload.errorDescription
		);
	}

	const { grantId } = request.payload;
	if (!grantId) {
		throw new InvalidGrant('grant not found');
	}
	const grant = await Grant.find(grantId, {
		ignoreExpiration: true,
		error: new InvalidGrant('grant not found')
	});

	if (grant.isExpired) {
		throw new InvalidGrant('grant is expired');
	}

	if (grant.payload.clientId !== oidc.client.clientId) {
		throw new InvalidGrant('client mismatch');
	}

	oidc.entity('BackchannelAuthenticationRequest', request);
	oidc.entity('Grant', grant);

	const account = await findAccount(oidc, request.payload.accountId, request);

	if (!account) {
		throw new InvalidGrant(
			'backchannel authentication request invalid (referenced account not found)'
		);
	}

	if (request.payload.accountId !== grant.payload.accountId) {
		throw new InvalidGrant('accountId mismatch');
	}

	/*
	 * The sign-in check stops this before a code is issued (specs/127); this holds for one issued in the moment before
	 * the application was made to require a code.
	 */
	/* A back-channel authentication is never a phishing-resistant sign-in (specs/142 research R4). */
	if (passkeyRequiredAndMissing(oidc.client, reachedAcr(request.payload))) {
		throw new InvalidGrant(REQUIRE_PASSKEY_DESCRIPTION);
	}
	if (
		codeRequiredAndMissing(
			oidc.client,
			reachedAcr(request.payload),
			request.payload.amr
		)
	) {
		throw new InvalidGrant(REQUIRE_CODE_DESCRIPTION);
	}

	oidc.entity('Account', account);

	const at = new AccessToken({
		/* Inherited from the artifact being redeemed, not from the address this redemption arrived at:
		 * the issuer is a fact about where the grant was established. */
		bucketId: request.payload.bucketId,
		accountId: account.accountId,
		client: oidc.client,
		expiresWithSession: request.payload.expiresWithSession,
		grantId: request.payload.grantId,
		gty,
		sessionUid: request.payload.sessionUid,
		sid: request.payload.sid,
		authTime: request.payload.authTime,
		acr: request.payload.acr,
		signInAcr: request.payload.signInAcr,
		amr: request.payload.amr
	});

	if (oidc.client.tlsClientCertificateBoundAccessTokens && cert) {
		at.setThumbprint('x5t', cert);
	}

	if (dPoP) {
		at.setThumbprint('jkt', dPoP.thumbprint);
	}

	const resource = await resolveResource(oidc, request);

	if (resource) {
		const resourceServerInfo = await getResourceServerInfo(
			oidc,
			resource,
			oidc.client
		);
		at.resourceServer = new ResourceServer(resource, resourceServerInfo);
		/* The API's sign-in requirement (specs/130), for a code issued before it was set or a sign-in that missed it. */
		assertSignInMeets(at.resourceServer, {
			acr: reachedAcr(request.payload),
			authTime: request.payload.authTime
		});
		at.payload.scope = grant.getResourceScopeFiltered(resource, request.scopes);
		/* The user's groups, when the authorization granted them (specs/071 research R9). */
		Object.assign(
			at.payload,
			await resourceTokenGroups(
				grant.getOIDCScopeFiltered(request.scopes),
				request.payload.bucketId,
				at.payload.accountId,
				`${issuerFor(oidc.bucket)}${routeNames.userinfo}`
			)
		);
	} else {
		at.payload.claims = request.payload.claims;
		at.payload.scope = grant.getOIDCScopeFiltered(request.scopes);
	}

	oidc.entity('AccessToken', at);
	const accessToken = await at.save();

	let refreshToken;
	if (await issueRefreshToken(oidc, oidc.client, request)) {
		const rt = new RefreshToken({
			bucketId: request.payload.bucketId,
			accountId: account.accountId,
			acr: request.payload.acr,
			signInAcr: request.payload.signInAcr,
			amr: request.payload.amr,
			authTime: request.payload.authTime,
			claims: request.payload.claims,
			client: oidc.client,
			expiresWithSession: request.payload.expiresWithSession,
			grantId: request.payload.grantId,
			gty,
			nonce: request.payload.nonce,
			resource: request.payload.resource,
			rotations: 0,
			scope: request.payload.scope,
			sessionUid: request.payload.sessionUid,
			sid: request.payload.sid
		});

		if (oidc.client.tokenEndpointAuthMethod === 'none') {
			if (at.payload.jkt) {
				rt.payload.jkt = at.payload.jkt;
			}

			if (at.payload['x5t#S256']) {
				rt.payload['x5t#S256'] = at.payload['x5t#S256'];
			}
		}

		await applyInitialRefreshTokenHints(rt, oidc.client, grant);

		oidc.entity('RefreshToken', rt);
		refreshToken = await rt.save();
	}

	let idToken;
	if (request.scopes.has('openid')) {
		const claims = filterClaims(request.payload.claims, 'id_token', grant);
		const rejected = grant.getRejectedOIDCClaims();
		const token = new IdToken(
			oidc.client,
			{
				...(await account.claims(
					'id_token',
					request.payload.scope,
					claims,
					rejected
				)),
				...{
					acr: request.payload.acr,
					amr: request.payload.amr,
					auth_time: request.payload.authTime
				}
			},
			/* The bucket the grant was established in — a relying party compares this token's `iss`
			 * against the metadata it discovered for that bucket, not for whichever address this
			 * redemption arrived at. */
			await issuingBucket(request.payload.bucketId)
		);

		if (
			ApplicationConfig.conformIdTokenClaims &&
			ApplicationConfig['userinfo.enabled'] &&
			!at.payload.aud
		) {
			token.scope = conformedIdTokenScope(
				grant.getOIDCScopeFiltered(request.scopes)
			);
		} else {
			token.scope = grant.getOIDCScopeFiltered(request.scopes);
		}

		token.mask = claims;
		token.rejected = rejected;

		token.set('nonce', request.payload.nonce);
		token.set('sid', request.payload.sid);
		/* IPSIE SL1 §3.2.1: every ID token says when the person authenticated and which context that
		 * satisfied, asked for or not; never invented where the sign-in did not record one. */
		if (request.payload.authTime !== undefined) {
			token.set('auth_time', request.payload.authTime);
		}
		if (request.payload.acr) token.set('acr', request.payload.acr);
		token.sessionExpiry = await sessionExpiryInput(request.payload.sessionUid);
		if (request.payload.amr?.length) token.set('amr', request.payload.amr);

		idToken = await token.issue('idtoken');
	}

	return {
		access_token: accessToken,
		expires_in: at.expiration,
		id_token: idToken,
		refresh_token: refreshToken,
		scope: at.payload.scope || undefined,
		token_type: at.tokenType
	};
};
