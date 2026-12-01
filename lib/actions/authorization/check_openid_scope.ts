import type { OIDCContext } from 'lib/helpers/oidc_context.js';
import type { PipelineParams } from 'lib/consts/param_list.js';
import type { Client } from 'lib/models/client.js';
import { InvalidRequest } from '../../helpers/errors.ts';

const GATED_CLIENT: [keyof Client, string][] = [
	['defaultAcrValues', 'default_acr_values'],
	['defaultMaxAge', 'default_max_age'],
	['requireAuthTime', 'require_auth_time']
];

/*
 * Parameters that belong exclusively to OpenID Connect. `acr_values` and `max_age` are deliberately
 * absent: RFC 9470 §4 defines them for OAuth 2.0 step-up authentication requests without `openid`.
 */
const GATED: (keyof PipelineParams)[] = [
	'claims',
	'claims_locales',
	'id_token_hint',
	'nonce'
];

/*
 * Validates that openid scope is requested when openid specific parameters are provided
 */
export default function checkOpenIdScope(oidc: OIDCContext<PipelineParams>) {
	if (oidc.params.scope?.split(' ').includes('openid')) {
		return;
	}

	GATED_CLIENT.forEach(([prop, msg]) => {
		if (oidc.client[prop]) {
			throw new InvalidRequest(
				`openid scope must be requested for clients with ${msg}`
			);
		}
	});

	GATED.forEach((param) => {
		if (oidc.params[param] !== undefined) {
			throw new InvalidRequest(
				`openid scope must be requested when using the ${param} parameter`
			);
		}
	});

	if (oidc.route === 'backchannel_authentication') {
		throw new InvalidRequest('openid scope must be requested for this request');
	}
}
