import { mcpClientPermissionStore } from '../adapters/index.js';
import {
	refreshLifetimePolicy,
	type RefreshLifetimePolicy
} from '../configs/liveTime.js';
import epochTime from '../helpers/epoch_time.js';
import { ADMIN_MCP_CLIENT_ID } from '../mcp/consts.js';
import { isMcpResource } from '../mcp/resource_server.js';
import type { Client } from '../models/client.js';
import type { Grant } from '../models/grant.js';
import type { RefreshToken } from '../models/refresh_token.js';

function targetsMcpResource(resource: string | string[] | undefined): boolean {
	if (typeof resource === 'string') return isMcpResource(resource);
	if (Array.isArray(resource)) return resource.some(isMcpResource);
	return false;
}

/*
 * A grant's establishment timestamp in epoch seconds. `iat` is always stamped on save; `createdAt`
 * covers legacy records or in-memory instances constructed before saving.
 */
export function grantOriginOf(grant: Grant): number {
	return grant.payload.iat ?? Math.floor(grant.payload.createdAt / 1000);
}

export function grantAbsoluteCap(
	grant: Grant,
	policy: RefreshLifetimePolicy = refreshLifetimePolicy()
): number {
	return grantOriginOf(grant) + policy.maxTtlSeconds;
}

/*
 * Permitted administrative MCP clients (built-in `admin-mcp` and allowlisted CIMD/host agents
 * authorized for the MCP control plane) often omit `application_type` and register HTTPS callbacks,
 * which defaults `applicationType` to `'web'`. Treating them as browser SPAs capped them to 14 days
 * despite not running inside an untrusted web page, so MCP resource grants for permitted agents get
 * the configured offline-access sliding lifecycle while keeping mandatory rotation.
 */
export async function isPermittedAdminMcpAgent(
	client: Client,
	resource: string | string[] | undefined
): Promise<boolean> {
	if (!targetsMcpResource(resource)) return false;
	if (client.clientId === ADMIN_MCP_CLIENT_ID) return true;
	return (await mcpClientPermissionStore.findFor(client.clientId)) !== null;
}

export interface BrowserSpaCapInput {
	client: Client;
	isSenderConstrained: boolean;
	resource?: string | string[] | undefined;
}

export async function isBrowserSpaCapped(
	input: BrowserSpaCapInput
): Promise<boolean> {
	const { client, isSenderConstrained, resource } = input;
	if (
		client.applicationType !== 'web' ||
		client.tokenEndpointAuthMethod !== 'none' ||
		isSenderConstrained
	) {
		return false;
	}
	return !(await isPermittedAdminMcpAgent(client, resource));
}

export function isTokenBrowserSpaCapped(
	client: Client,
	token: RefreshToken
): Promise<boolean> {
	return isBrowserSpaCapped({
		client,
		isSenderConstrained: token.isSenderConstrained(),
		resource: token.payload.resource
	});
}

export function nextSlidingGrantExpiry(
	grant: Grant,
	now: number = epochTime(),
	policy: RefreshLifetimePolicy = refreshLifetimePolicy()
): number {
	return Math.min(now + policy.idleTtlSeconds, grantAbsoluteCap(grant, policy));
}

export async function applyInitialRefreshTokenHints(
	rt: RefreshToken,
	client: Client,
	grant: Grant
): Promise<void> {
	const spaCapped = await isBrowserSpaCapped({
		client,
		isSenderConstrained: rt.isSenderConstrained(),
		resource: rt.payload.resource
	});
	if (!spaCapped) {
		rt.adminMcpExempt = true;
		rt.grantAbsoluteCap = grantAbsoluteCap(grant);
	}
}

export async function initialRefreshTokenTtl(
	client: Client,
	input: {
		isSenderConstrained: boolean;
		resource?: string | string[] | undefined;
		grant?: Grant;
	},
	now: number = epochTime(),
	policy: RefreshLifetimePolicy = refreshLifetimePolicy()
): Promise<number> {
	if (
		await isBrowserSpaCapped({
			client,
			isSenderConstrained: input.isSenderConstrained,
			resource: input.resource
		})
	) {
		return Math.min(policy.idleTtlSeconds, policy.browserMaxTtlSeconds);
	}
	if (input.grant) {
		return Math.max(
			1,
			Math.min(
				policy.idleTtlSeconds,
				grantAbsoluteCap(input.grant, policy) - now
			)
		);
	}
	return policy.idleTtlSeconds;
}

export function rotatedRefreshTokenTtl(
	grant: Grant,
	token: RefreshToken,
	browserSpaCapped: boolean,
	now: number = epochTime(),
	policy: RefreshLifetimePolicy = refreshLifetimePolicy()
): number {
	if (browserSpaCapped) {
		const browserCap = token.payload.iiat + policy.browserMaxTtlSeconds;
		return Math.max(1, Math.min(policy.idleTtlSeconds, browserCap - now));
	}
	return Math.max(
		1,
		Math.min(policy.idleTtlSeconds, grantAbsoluteCap(grant, policy) - now)
	);
}
