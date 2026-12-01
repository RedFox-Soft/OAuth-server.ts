import type { OIDCContext } from 'lib/helpers/oidc_context.js';
import type { TokenParams } from 'lib/actions/token.js';
import { InvalidRequest, UnauthorizedClient } from '../../helpers/errors.js';
import {
	ACCESS_TOKEN_TYPE,
	ID_JAG_TOKEN_TYPE
} from '../../consts/assertion_grants.js';
import { ApplicationConfig } from '../../configs/application.js';
import certificateThumbprint from '../../helpers/certificate_thumbprint.js';
import { upstreamExchange } from '../../connected_services/upstream_exchange.js';
import type { TokenResponse } from '../../shared/response_schemas.js';
import type { DPoPProof } from 'lib/helpers/validate_dpop.js';
import { issueIdJag } from '../../assertions/id_jag.js';
import { vouchingFor } from '../../assertions/policy.js';
import { subjectOf } from '../../assertions/subject_token.js';
import { noteOutsideServerUse } from '../../assertions/usage.js';

/*
 * OAuth 2.0 Token Exchange (RFC 8693), for two things and nothing else, told apart by the token asked for:
 *
 * - an Identity Assertion JWT Authorization Grant (ID-JAG §4.3; specs/108): an application a project allows on an
 *   outside authorization server exchanges a person's ID token or refresh token for an assertion that server
 *   honours, while `tokenExchange.enabled` is on;
 * - a person's access token at one of the project's connected services (specs/118), which an allowed agent obtains
 *   with the person's access token here.
 *
 * General exchange of access tokens for delegation or impersonation is not implemented. The person's activity is
 * not counted: no token for this project's resources is issued, so no Account entity is set on the context.
 */
export async function tokenExchange(
	oidc: OIDCContext<TokenParams>,
	dPoP: DPoPProof
): Promise<(typeof TokenResponse)['static']> {
	if (oidc.params.requested_token_type === ACCESS_TOKEN_TYPE) {
		return upstreamExchange(oidc, dPoP);
	}
	/*
	 * The grant is advertised whatever this setting says, so a switched-off profile is an unacceptable token type,
	 * never `unsupported_grant_type`: an advertised grant is never refused as unsupported (discoverySupport.ts).
	 */
	if (
		oidc.params.requested_token_type === ID_JAG_TOKEN_TYPE &&
		!ApplicationConfig['tokenExchange.enabled']
	) {
		throw new InvalidRequest('this server does not issue ID-JAGs');
	}
	return idJagExchange(oidc, dPoP);
}

async function idJagExchange(oidc: OIDCContext<TokenParams>, dPoP: DPoPProof) {
	const { client, params } = oidc;

	/*
	 * ID-JAG §5 and §9.1: confidential clients only, so that the IdP cannot be made to vouch for whichever
	 * client merely names itself. The confidential-only list is not enforced at /token, so each grant checks.
	 */
	if (client.tokenEndpointAuthMethod === 'none') {
		throw new UnauthorizedClient(
			'token exchange requires a client that authenticates'
		);
	}

	/* ID-JAG §4.3 and §9.7 define no processing for an actor, and RFC 8693 §2.1 requires one to be validated. */
	if (
		params.actor_token !== undefined ||
		params.actor_token_type !== undefined
	) {
		throw new InvalidRequest('actor_token is not supported');
	}
	if (params.requested_token_type !== ID_JAG_TOKEN_TYPE) {
		throw new InvalidRequest(
			`requested_token_type must be ${ID_JAG_TOKEN_TYPE} or ${ACCESS_TOKEN_TYPE}`
		);
	}

	const subject = await subjectOf(oidc, dPoP);
	const vouching = await vouchingFor({
		bucketId: oidc.bucket._id,
		audience: params.audience,
		clientId: client.clientId,
		accountId: subject.account.accountId,
		resource: params.resource,
		scope: params.scope
	});

	const cert = ApplicationConfig['mTLS.enabled']
		? oidc.getClientCertificate()
		: undefined;
	const { value, expiresIn } = await issueIdJag({
		bucket: oidc.bucket,
		vouching,
		account: subject.account,
		subject,
		jkt: dPoP?.thumbprint,
		x5t: cert ? certificateThumbprint(cert) : undefined
	});
	noteOutsideServerUse(vouching.connection._id, client.clientId);

	const asked = params.scope?.split(' ').filter(Boolean);
	const narrowed =
		asked === undefined ||
		asked.length !== vouching.scopes.length ||
		asked.some((scope) => !vouching.scopes.includes(scope));
	return {
		issued_token_type: ID_JAG_TOKEN_TYPE,
		access_token: value,
		/* RFC 8693 §2.2.1: the issued token is not an access token, so no token type applies. */
		token_type: 'N_A',
		expires_in: expiresIn,
		/* ID-JAG §4.3.4: REQUIRED when the granted scope differs from the requested one. */
		scope:
			narrowed && vouching.scopes.length ? vouching.scopes.join(' ') : undefined
	};
}
