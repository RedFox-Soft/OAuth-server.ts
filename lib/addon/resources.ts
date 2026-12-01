import { getBucketStore } from '../adapters/index.js';
import { ADMIN_BUCKET_ID } from '../admin/consts.js';
import { ApplicationConfig, configuration } from '../configs/application.js';
import { mustChange } from './_warn.ts';
import * as errors from '../helpers/errors.ts';
import { MCP_RESOURCE_SERVER, isMcpResource } from '../mcp/resource_server.js';
import { mcpClientRefusal } from '../mcp/admission.js';
import { noteBlockedMcpAttempt } from '../mcp/blocked_attempts.js';
import { resolveDeclaredResource } from '../resources/registry.js';
import { namespaceOf, ROOT_NAMESPACE } from '../resources/namespace.js';
import { scimBaseUrl } from '../provisioning/addresses.js';
import { isAdministratorsApplication } from '../admin/administrators_application.js';
import {
	assertConnectionMayMint,
	isScimResourceOf,
	scimResourceServer
} from '../provisioning/token_policy.js';
import type { OIDCContext } from '../helpers/oidc_context.ts';
import type { ResourceServerInfo } from '../helpers/resource_server.ts';
import type { Client } from '../models/client.ts';
import type { AuthorizationCode } from '../models/authorization_code.ts';
import type { BackchannelAuthenticationRequest } from '../models/backchannel_authentication_request.ts';
import type { DeviceCode } from '../models/device_code.ts';
import type { RefreshToken } from '../models/refresh_token.ts';

export async function defaultResource(
	oidc: OIDCContext,
	client: Client,
	oneOf?: string | string[]
): Promise<string | string[] | undefined> {
	// @param oidc - the request context (OIDCContext)
	// @param client - client making the request
	// @param oneOf {string[]} - The authorization server needs to select **one** of the values provided.
	//                           Default is that the array is provided so that the request will fail.
	//                           This argument is only provided when called during
	//                           Authorization Code / Refresh Token / Device Code exchanges.

	if (oneOf) return oneOf;
	/*
	 * A provisioning connection's client asks for one thing only, and neither Entra nor Okta sends a
	 * `resource` — so it is supplied here, as the addressed bucket's SCIM resource. Whether this client may
	 * have it is still decided where every other request is (lib/provisioning/token_policy.ts).
	 */
	if (client.provisioningConnectionId) {
		return scimBaseUrl(oidc.bucket) ?? undefined;
	}
	return undefined;
}

export async function useGrantedResource(
	oidc: OIDCContext,
	model:
		| AuthorizationCode
		| BackchannelAuthenticationRequest
		| RefreshToken
		| DeviceCode
) {
	// @param oidc - the request context (OIDCContext)
	// @param model - depending on the request's grant_type this can be either an AuthorizationCode, BackchannelAuthenticationRequest,
	//                RefreshToken, or DeviceCode model instance.
	// When a grant carries a single RFC 8707 resource (e.g. an MCP server or declared API), keep
	// targeting it on `grant_type=refresh_token` (and always for `/mcp`) when the client omits
	// `resource` at `/token`, instead of silently downgrading to a UserInfo token without `aud`.
	// For non-MCP APIs, an explicit narrowing to OIDC-only scopes (e.g. `scope=openid`) still renews
	// a UserInfo token without touching the API.
	const granted = model.payload.resource;
	if (typeof granted !== 'string') return false;
	if (isMcpResource(granted)) return true;

	const params = oidc.params as
		{ grant_type?: unknown; scope?: unknown } | undefined;
	if (params?.grant_type !== 'refresh_token') return false;

	const requestedScope = params.scope;
	if (typeof requestedScope !== 'string' || !requestedScope.trim()) {
		return true;
	}
	return requestedScope
		.split(' ')
		.some((scope) => scope.length > 0 && !configuration.scopes.has(scope));
}

export async function getResourceServerInfo(
	oidc: OIDCContext,
	resourceIndicator: string,
	client: Client
): Promise<ResourceServerInfo> {
	// @param oidc - the request context (OIDCContext)
	// @param resourceIndicator - resource indicator value either requested or resolved by the defaultResource helper.
	// @param client - client making the request

	/*
	 * This server's own MCP endpoint is answered here rather than left to a deployment, because it is
	 * not a deployment's resource: it identifies an endpoint this server serves, and an operator who
	 * could configure it could only get it wrong. Without this arm the stub below would throw for
	 * `resource=<issuer>/mcp`, so no audience-bound token could be minted and the administrative MCP
	 * surface would be unreachable until someone wrote an override — a configuration burden that would
	 * also make self-hosted and cloud-managed deployments differ.
	 *
	 * A deployment override still wins for every other indicator, because the registry resolves this
	 * whole function; only the MCP identifier is claimed.
	 */
	/*
	 * An application a super administrator registered for an internal tool in the administrators' bucket
	 * (specs/109) signs administrators in and nothing else, first, before any arm could answer it. Without
	 * this the MCP arm would mint it an administrative-audience token that `/mcp` then refuses, and — the
	 * administrators' bucket being served at the root — the declared-resource lookup would hand it the
	 * default project's root APIs.
	 */
	if (isAdministratorsApplication(client)) {
		throw new errors.InvalidTarget(
			'an application of the Administrators project is granted no resource'
		);
	}

	/*
	 * The addressed bucket's SCIM endpoint, built in for the reason the MCP arm below is: it is an endpoint
	 * this server serves, so no deployment could declare it correctly. Only that bucket's enabled
	 * connections may hold it — any other client, on any flow, is refused here rather than handed a token a
	 * SCIM principal would then have to reject. And a connection's client holds nothing else, so for it
	 * every other indicator is refused too — first, before the MCP arm could hand it an administrative
	 * audience.
	 */
	if (
		isScimResourceOf(oidc.bucket, resourceIndicator) ||
		client.provisioningConnectionId
	) {
		await assertConnectionMayMint(client, oidc.bucket, resourceIndicator);
		return scimResourceServer(resourceIndicator);
	}

	if (isMcpResource(resourceIndicator)) {
		/*
		 * Refused here — before sign-in, consent or token issuance — whenever the administrative MCP
		 * surface is off, the request arrived at a tenant issuer rather than the root, another resource
		 * was requested alongside it, or the client is not admitted to the administrative plane
		 * (RFC 8707 §2, specs/039 FR-018/FR-019b/FR-020). Every cause throws the same bare InvalidTarget
		 * an unknown resource gets, so the refusal neither routes an unpermitted agent into `redfox`'s
		 * login form nor discloses whether `mcp.enabled` is on or which clients are on the allowlist.
		 */
		const requested = (oidc.params as { resource?: unknown } | undefined)
			?.resource;
		/*
		 * `namespaceOf` rather than `oidc.bucket._id === DEFAULT_BUCKET_ID`: during interaction resumption
		 * `oidc.bucket` is the derived `issuingBucket(ADMIN_BUCKET_ID)`, which is still served at the root
		 * and maps to `ROOT_NAMESPACE`, while any tenant-addressed issuer maps to its own bucket id.
		 */
		if (
			!ApplicationConfig['mcp.enabled'] ||
			namespaceOf(oidc.bucket) !== ROOT_NAMESPACE ||
			(Array.isArray(requested) && requested.length > 1)
		) {
			throw new errors.InvalidTarget();
		}
		const refusal = await mcpClientRefusal(client);
		if (refusal !== null) {
			noteBlockedMcpAttempt(
				client.registeredDynamically
					? 'dcr_not_allowed'
					: refusal === 'key_proof_required'
						? 'key_proof_required'
						: 'client_not_permitted',
				client.clientId
			);
			throw new errors.InvalidTarget();
		}
		const adminBucket = await getBucketStore().find(ADMIN_BUCKET_ID);
		if (adminBucket?.consolePasskeyRequired === true) {
			return {
				...MCP_RESOURCE_SERVER,
				signIn: { passkey: true, code: true }
			};
		}
		return MCP_RESOURCE_SERVER;
	}

	/*
	 * A resource an administrator declared in one of their buckets. Second, not first: the arm above
	 * claims this server's own MCP audience, and a declaration must never be able to take it over —
	 * which is also why `${ISSUER}/mcp` is refused at declaration time rather than only here.
	 *
	 * This is what makes the capability data rather than code. Before it, an audience this server had
	 * not been compiled to know about fell to the stub below, so protecting a third-party MCP server
	 * meant writing an override in this repository.
	 *
	 * Looked up only in the namespace of the address this request arrived at: the same identifier may be
	 * declared by another tenant with an issuer of its own, and that declaration is not this one.
	 */
	const declared = await resolveDeclaredResource(
		resourceIndicator,
		namespaceOf(oidc.bucket)
	);
	if (declared) {
		return declared;
	}

	mustChange(
		'features.resourceIndicators.getResourceServerInfo',
		'to provide details about the Resource Server identified by the Resource Indicator'
	);
	throw new errors.InvalidTarget();
}
