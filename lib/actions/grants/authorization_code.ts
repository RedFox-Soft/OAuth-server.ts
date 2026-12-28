import {
	consolePasskeyRequiredAndMissing,
	passkeyRequiredAndMissing,
	REQUIRE_PASSKEY_DESCRIPTION
} from '../../client_policy/require_passkey.ts';
import type { X509Certificate } from 'node:crypto';
import type { OIDCContext } from 'lib/helpers/oidc_context.js';
import type { TokenParams } from 'lib/actions/token.js';
import { InvalidGrant } from '../../helpers/errors.ts';
import presence from '../../helpers/validate_presence.ts';
import { findAccount } from '../../addon/account.js';
import { ApplicationConfig, configuration } from 'lib/configs/application.js';
import { verifyPKCE } from '../../helpers/pkce.js';
import revoke from '../../helpers/revoke.ts';
import filterClaims from '../../helpers/filter_claims.ts';
import resolveResource from '../../helpers/resolve_resource.ts';
import checkRar from '../../shared/check_rar.ts';
import {
	getResourceServerInfo,
	issueRefreshToken,
	rarForCodeResponse
} from '../../addon/index.js';
import {
	issuingBucket,
	servingBucketIdOf
} from 'lib/admin/auth/bucketAddress.js';
import { IdToken } from 'lib/models/id_token.js';
import { RefreshToken } from 'lib/models/refresh_token.js';
import { AuthorizationCode } from 'lib/models/authorization_code.js';
import { AccessToken } from 'lib/models/access_token.js';
import { Grant } from 'lib/models/grant.js';
import ResourceServer from 'lib/helpers/resource_server.js';
import { reachedAcr } from '../../helpers/acr_satisfaction.ts';
import { assertSignInMeets } from '../../resources/sign_in_requirement.js';
import { isMcpResource } from '../../mcp/resource_server.js';
import { noteBlockedMcpAttempt } from '../../mcp/blocked_attempts.js';
import { markRegistrationUsed } from '../../models/client/dynamic_registration.js';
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

const gty = 'authorization_code';

export const handler = async function authorizationCodeHandler(
	oidc: OIDCContext<TokenParams>,
	dPoP: DPoPProof
) {
	if (
		ApplicationConfig[
			'authorization.allowOmittingSingleRegisteredRedirectUri'
		] &&
		oidc.params.redirect_uri === undefined
	) {
		// It is permitted to omit the redirect_uri if only ONE is registered on the client
		const { 0: uri, length } = oidc.client.redirectUris;
		if (uri && length === 1) {
			oidc.params.redirect_uri = uri;
		}
	}

	presence(oidc, 'code');
	/*
	 * OAuth 2.1 §4.1.3 removes `redirect_uri` from the token request when PKCE binds the code.
	 * Legacy non-PKCE requests (no `code_verifier`) still require `redirect_uri` upfront unless
	 * single-URI omission filled it above.
	 */
	if (oidc.params.code_verifier === undefined) {
		presence(oidc, 'redirect_uri');
	}

	const code = await AuthorizationCode.find(oidc.params.code, {
		ignoreExpiration: true,
		error: new InvalidGrant('authorization code not found')
	});

	if (code.payload.clientId !== oidc.client.clientId) {
		throw new InvalidGrant('client mismatch');
	}

	/*
	 * Redeemable only at the issuer that issued it (RFC 6749 §2.2 makes a client identifier, and so what it
	 * was issued, unique to one server). Checked before the code is consumed or the client marked used, so a
	 * redemption at the wrong address leaves the code redeemable where it belongs.
	 */
	if ((await servingBucketIdOf(code.payload.bucketId)) !== oidc.bucket._id) {
		throw new InvalidGrant('authorization code not found');
	}

	/*
	 * The client completed an authorization, which takes a self-registered one out of reach of
	 * reclamation. Placed here rather than at the authorization endpoint because a code that is issued
	 * and never redeemed is not a client anyone is using — and this is the first point where that is
	 * settled.
	 *
	 * A no-op for every administrator-created client and for every self-registered one already marked,
	 * so the extra write happens at most once per client and never at all in the ordinary case.
	 */
	await markRegistrationUsed(oidc.client);

	if (code.isExpired) {
		throw new InvalidGrant('authorization code is expired');
	}

	if (!code.payload.grantId) {
		throw new InvalidGrant('authorization code malformed (grantId missing)');
	}

	const grant = await Grant.find(code.payload.grantId, {
		ignoreExpiration: true,
		error: new InvalidGrant('grant not found')
	});

	if (grant.isExpired) {
		throw new InvalidGrant('grant is expired');
	}

	verifyPKCE(
		oidc.params.code_verifier,
		code.payload.codeChallenge,
		code.payload.codeChallengeMethod
	);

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

	if (grant.payload.clientId !== oidc.client.clientId) {
		throw new InvalidGrant('client mismatch');
	}

	/*
	 * OAuth 2.1 §4.1.3: a code issued with PKCE may be redeemed without `redirect_uri`; when one is
	 * supplied (OAuth 2.0 / OIDC Core §3.1.3.1), it must still match exactly. A code issued without
	 * PKCE always requires `redirect_uri`.
	 */
	if (oidc.params.redirect_uri !== undefined) {
		if (code.payload.redirectUri !== oidc.params.redirect_uri) {
			throw new InvalidGrant('authorization code redirect_uri mismatch');
		}
	} else if (!code.payload.codeChallenge) {
		presence(oidc, 'redirect_uri');
	}

	if (code.payload.consumed || !(await code.consume())) {
		await revoke(code.payload.grantId, oidc);
		throw new InvalidGrant('authorization code already consumed');
	}

	oidc.entity('AuthorizationCode', code);
	oidc.entity('Grant', grant);

	const account = await findAccount(oidc, code.payload.accountId, code);

	if (!account) {
		throw new InvalidGrant(
			'authorization code invalid (referenced account not found)'
		);
	}

	if (code.payload.accountId !== grant.payload.accountId) {
		throw new InvalidGrant('accountId mismatch');
	}

	/*
	 * The sign-in check stops this before a code is issued (specs/127); this holds for one issued in the moment before
	 * the application was made to require a code.
	 */
	if (
		passkeyRequiredAndMissing(oidc.client, reachedAcr(code.payload)) ||
		(await consolePasskeyRequiredAndMissing(
			oidc.client,
			reachedAcr(code.payload)
		))
	) {
		throw new InvalidGrant(REQUIRE_PASSKEY_DESCRIPTION);
	}
	if (
		codeRequiredAndMissing(
			oidc.client,
			reachedAcr(code.payload),
			code.payload.amr
		)
	) {
		throw new InvalidGrant(REQUIRE_CODE_DESCRIPTION);
	}

	oidc.entity('Account', account);

	const at = new AccessToken({
		/* Inherited from the artifact being redeemed, not from the address this redemption arrived at:
		 * the issuer is a fact about where the grant was established. */
		bucketId: code.payload.bucketId,
		accountId: account.accountId,
		client: oidc.client,
		expiresWithSession: code.payload.expiresWithSession,
		grantId: code.payload.grantId,
		gty,
		sessionUid: code.payload.sessionUid,
		sid: code.payload.sid,
		authTime: code.payload.authTime,
		acr: code.payload.acr,
		signInAcr: code.payload.signInAcr,
		amr: code.payload.amr
	});

	if (oidc.client.tlsClientCertificateBoundAccessTokens && cert) {
		at.setThumbprint('x5t', cert);
	}

	if (code.payload.dpopJkt && !dPoP) {
		throw new InvalidGrant('missing DPoP proof JWT');
	}

	if (dPoP) {
		if (code.payload.dpopJkt && code.payload.dpopJkt !== dPoP.thumbprint) {
			throw new InvalidGrant(
				'DPoP proof key thumbprint does not match dpop_jkt'
			);
		}

		at.setThumbprint('jkt', dPoP.thumbprint);
	}

	/*
	 * A no-op today: authorization_details is absent from the strict /token body schema, so the
	 * parameter can never be present here and the grant-level checks written for RFC 9396 §6 are
	 * unreachable. Kept as the seam §6 support plugs into rather than deleted and re-added — see
	 * specs/015-rar-end-to-end/research.md R19.
	 */
	await checkRar(oidc);
	const resource = await resolveResource(oidc, code);

	if (resource) {
		const resourceServerInfo = await getResourceServerInfo(
			oidc,
			resource,
			oidc.client
		);
		at.resourceServer = new ResourceServer(resource, resourceServerInfo);
		/* The API's sign-in requirement (specs/130), for a code issued before it was set or a sign-in that missed it. */
		assertSignInMeets(
			at.resourceServer,
			{
				acr: reachedAcr(code.payload),
				authTime: code.payload.authTime
			},
			(unmet) => {
				if (unmet.passkey && isMcpResource(at.resourceServer?.audience)) {
					noteBlockedMcpAttempt('passkey_required', oidc.client.clientId);
				}
			}
		);
		/*
		 * An API that requires a passkey states so on every access token it receives (specs/143 FR-006), even
		 * when the client app did not ask for `phr`. ID tokens and refresh tokens keep spec 142's rule.
		 */
		if (at.resourceServer.signIn?.passkey) {
			at.payload.acr = configuration.acrMap.phishing_resistant;
		}
		at.payload.scope = grant.getResourceScopeFiltered(resource, code.scopes);
		/* The user's groups, when the authorization granted them (specs/071 research R9). */
		Object.assign(
			at.payload,
			await resourceTokenGroups(
				grant.getOIDCScopeFiltered(code.scopes),
				code.payload.bucketId,
				at.payload.accountId,
				`${issuerFor(oidc.bucket)}${routeNames.userinfo}`
			)
		);
	} else {
		at.payload.claims = code.payload.claims;
		at.payload.scope = grant.getOIDCScopeFiltered(code.scopes);
	}

	// Absent rather than empty: a token that carries no details must not advertise the member at all,
	// so a request that asked for none is indistinguishable from one on a server with RAR off.
	if (
		ApplicationConfig['richAuthorizationRequests.enabled'] &&
		at.resourceServer &&
		code.payload.rar
	) {
		const rar = await rarForCodeResponse(oidc, at.resourceServer);
		if (rar.length) {
			at.payload.rar = rar;
		}
	}

	oidc.entity('AccessToken', at);
	const accessToken = await at.save();

	let refreshToken;
	if (await issueRefreshToken(oidc, oidc.client, code)) {
		const rt = new RefreshToken({
			bucketId: code.payload.bucketId,
			accountId: account.accountId,
			acr: code.payload.acr,
			signInAcr: code.payload.signInAcr,
			amr: code.payload.amr,
			authTime: code.payload.authTime,
			claims: code.payload.claims,
			client: oidc.client,
			expiresWithSession: code.payload.expiresWithSession,
			grantId: code.payload.grantId,
			gty,
			nonce: code.payload.nonce,
			resource: code.payload.resource,
			rotations: 0,
			scope: code.payload.scope,
			sessionUid: code.payload.sessionUid,
			sid: code.payload.sid,
			rar: code.payload.rar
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
	if (code.scopes.has('openid')) {
		const claims = filterClaims(code.payload.claims, 'id_token', grant);
		const rejected = grant.getRejectedOIDCClaims();
		const token = new IdToken(
			oidc.client,
			{
				...(await account.claims(
					'id_token',
					code.payload.scope,
					claims,
					rejected
				)),
				acr: code.payload.acr,
				amr: code.payload.amr,
				auth_time: code.payload.authTime
			},
			/* The bucket the grant was established in — a relying party compares this token's `iss`
			 * against the metadata it discovered for that bucket, not for whichever address this
			 * redemption arrived at. */
			await issuingBucket(code.payload.bucketId)
		);

		if (
			ApplicationConfig.conformIdTokenClaims &&
			ApplicationConfig['userinfo.enabled'] &&
			!at.payload.aud
		) {
			token.scope = conformedIdTokenScope(
				grant.getOIDCScopeFiltered(code.scopes)
			);
		} else {
			token.scope = grant.getOIDCScopeFiltered(code.scopes);
		}

		token.mask = claims;
		token.rejected = rejected;

		token.set('nonce', code.payload.nonce);
		token.set('sid', code.payload.sid);
		/* IPSIE SL1 §3.2.1: every ID token says when the person authenticated and which context that
		 * satisfied, asked for or not; never invented where the sign-in did not record one. */
		if (code.payload.authTime !== undefined) {
			token.set('auth_time', code.payload.authTime);
		}
		if (code.payload.acr) token.set('acr', code.payload.acr);
		token.sessionExpiry = await sessionExpiryInput(code.payload.sessionUid);
		if (code.payload.amr?.length) token.set('amr', code.payload.amr);

		idToken = await token.issue('idtoken');
	}

	return {
		access_token: accessToken,
		expires_in: at.expiration,
		id_token: idToken,
		refresh_token: refreshToken,
		scope: code.payload.scope || at.payload.scope || undefined,
		token_type: at.tokenType,
		authorization_details: at.payload.rar
	};
};
