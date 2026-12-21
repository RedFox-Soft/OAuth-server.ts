import { Elysia } from 'elysia';

import { ISSUER } from '../../configs/env.js';
import { hostOfRequest } from '../../consts/request_host.js';
import { isDispatched } from '../../mcp/channel.js';
import { isCanonicalHost } from './bucketAddress.js';
import { AdminError } from './rbac.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const ADMIN_API_PREFIX = '/admin/api';
const REFUSED_MESSAGE = 'cross-origin request refused';

function isAdminApiPath(url: string): boolean {
	const parsed = URL.parse(url);
	if (parsed === null) return false;
	const { pathname } = parsed;
	return (
		pathname === ADMIN_API_PREFIX || pathname.startsWith(`${ADMIN_API_PREFIX}/`)
	);
}

function isAllowedOrigin(request: Request, origin: string): boolean {
	const requestHost = hostOfRequest(request);
	if (requestHost !== null && isCanonicalHost(requestHost)) {
		const canonicalOrigin = URL.parse(ISSUER)?.origin;
		return canonicalOrigin !== undefined && origin === canonicalOrigin;
	}

	const originUrl = URL.parse(origin);
	if (
		originUrl === null ||
		(originUrl.protocol !== 'http:' && originUrl.protocol !== 'https:')
	) {
		return false;
	}

	const requestUrl = URL.parse(request.url);
	const rawHost = request.headers.get('host') ?? requestUrl?.host;
	if (!rawHost) return false;
	const servedHost = rawHost.trim().toLowerCase();
	return originUrl.host.toLowerCase() === servedHost;
}

/*
 * Same-origin and content-type guard for state-changing requests to `/admin/api/*`.
 *
 * `_admin_session` uses `SameSite=Strict`, which stops cross-site requests but still attaches the cookie to
 * requests sent from a sibling subdomain of the same eTLD+1 (e.g. a compromised app or tenant subdomain).
 * This closes that gap by checking `Sec-Fetch-Site`, `Origin`, and any declared `Content-Type` on every
 * mutating call that did not arrive through the in-process MCP dispatch channel.
 */
export function assertAdminSameOrigin(request: Request): void {
	if (SAFE_METHODS.has(request.method.toUpperCase())) return;
	if (!isAdminApiPath(request.url)) return;
	if (isDispatched(request)) return;

	const site = request.headers.get('sec-fetch-site');
	if (site !== null && site.trim().toLowerCase() !== 'same-origin') {
		throw new AdminError(403, REFUSED_MESSAGE);
	}

	const rawOrigin = request.headers.get('origin');
	if (rawOrigin !== null) {
		const origin = rawOrigin.trim();
		if (
			!origin ||
			origin.toLowerCase() === 'null' ||
			!isAllowedOrigin(request, origin)
		) {
			throw new AdminError(403, REFUSED_MESSAGE);
		}
	}

	const contentType = request.headers.get('content-type');
	if (contentType !== null && contentType.trim() !== '') {
		const mediaType = contentType.split(';', 1)[0].trim().toLowerCase();
		if (mediaType !== 'application/json') {
			throw new AdminError(403, REFUSED_MESSAGE);
		}
	}
}

export const adminCsrfGuard = new Elysia({
	name: 'admin-csrf-guard'
}).onTransform({ as: 'scoped' }, ({ request }) => {
	assertAdminSameOrigin(request);
});
