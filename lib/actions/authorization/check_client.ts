import type { OIDCContext } from 'lib/helpers/oidc_context.js';
import type { PipelineParams } from 'lib/consts/param_list.js';
import presence from '../../helpers/validate_presence.ts';
import { InvalidClient } from '../../helpers/errors.ts';
import { Client } from 'lib/models/client.js';
import { ApplicationConfig } from '../../configs/application.js';
import { parseClientIdentifierUrl } from '../../client_metadata_document/identifier.js';
import { isMcpResource } from '../../mcp/resource_server.js';
import { noteBlockedMcpAttempt } from '../../mcp/blocked_attempts.js';

function targetsMcpResource(resource: unknown): boolean {
	if (isMcpResource(resource)) return true;
	return Array.isArray(resource) && resource.some((r) => isMcpResource(r));
}

/*
 * Checks client_id
 */
export default async function checkClient(oidc: OIDCContext<PipelineParams>) {
	presence(oidc, 'client_id');
	try {
		const client = await Client.find(oidc.params.client_id, {
			error: new InvalidClient('client is invalid', 'client not found')
		});
		oidc.entity('Client', client);
	} catch (err) {
		if (
			err instanceof InvalidClient &&
			ApplicationConfig['mcp.enabled'] &&
			!ApplicationConfig['clientIdMetadataDocument.enabled'] &&
			targetsMcpResource(oidc.params.resource) &&
			typeof oidc.params.client_id === 'string' &&
			parseClientIdentifierUrl(oidc.params.client_id).ok
		) {
			noteBlockedMcpAttempt('cimd_disabled', oidc.params.client_id);
		}
		throw err;
	}
}
