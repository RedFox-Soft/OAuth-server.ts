import type { OIDCContext } from 'lib/helpers/oidc_context.js';
import type { PipelineParams } from 'lib/consts/param_list.js';
import { InvalidScope } from '../../helpers/errors.ts';
import { ApplicationConfig, configuration } from 'lib/configs/application.js';
import { grantTypeAllowed } from 'lib/models/client.js';

function hasRequestedResource(
	resource: string | string[] | undefined
): boolean {
	if (!ApplicationConfig['resourceIndicators.enabled']) return false;
	return Array.isArray(resource)
		? resource.some((r) => r.length > 0)
		: typeof resource === 'string' && resource.length > 0;
}

/*
 * Validates that all requested scopes are supported by the provider, and that offline_access
 * is only granted when consent is ensured.
 */
export default function checkScope(
	oidc: OIDCContext<PipelineParams>,
	isAuth = false
) {
	const { scopes: statics } = configuration;
	const { prompts, client } = oidc;

	const scopes = [...new Set(oidc.params.scope?.split(' '))];

	const responseType = oidc.params.response_type;

	/*
	 * Upon receipt of a scope parameter containing the offline_access value, the Authorization Server
	 *
	 * MUST ensure that the prompt parameter contains consent unless other conditions for processing
	 *  the request permitting offline access to the requested resources are in place (OIDC Core §11):
	 *  an OAuth 2.1 / MCP client naming a RFC 8707 `resource` has no `prompt` parameter in OAuth 2.1,
	 *  and when `consent.require` holds the consent screen explicitly prompts for `offline_access`
	 *  whenever the grant does not already include it.
	 * MUST ignore the offline_access request unless the Client is using a response_type value that
	 *  would result in an Authorization Code being returned,
	 *
	 * Furthermore no offline_access will be granted if the client doesn't have the grant allowed
	 */
	const resourceConsentCoversOffline =
		hasRequestedResource(oidc.params.resource) && client['consent.require'];

	if (scopes.includes('offline_access')) {
		if (
			(isAuth && !responseType?.includes('code')) ||
			(isAuth && !prompts.has('consent') && !resourceConsentCoversOffline) ||
			!grantTypeAllowed(client, 'refresh_token')
		) {
			scopes.splice(scopes.indexOf('offline_access'), 1);
		}
	}

	if (scopes.length) {
		oidc.params.scope = scopes.join(' ');
	} else {
		oidc.params.scope = undefined;
	}

	if (client.scope) {
		const allowList = new Set(client.scope.split(' '));

		for (const scope of scopes.filter(Set.prototype.has.bind(statics))) {
			if (!allowList.has(scope)) {
				throw new InvalidScope('requested scope is not allowed', scope);
			}
		}
	}
}
