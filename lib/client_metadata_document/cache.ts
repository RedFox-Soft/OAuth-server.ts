import { onSettingsApplied } from '../configs/application.js';

/*
 * How long a retrieved client description document may be reused.
 *
 * The draft asks an authorization server to respect HTTP cache headers and permits it to impose its
 * own bounds, and it forbids two things outright: an error response must never be cached, and neither
 * must a document that proved invalid or malformed. Both prohibitions matter for the same reason —
 * without them a transient failure, or one malformed document served once, would be pinned in front
 * of a working one for as long as the entry lived.
 *
 * The lower bound exists because a document with `no-store` would otherwise be fetched on every
 * authorization, turning one end-user sign-in into a chain of outbound requests. The upper bound
 * exists because a document is how a client's redirect targets are known: a host that says
 * `max-age=31536000` must not be able to make a year-old copy authoritative after they have changed
 * it.
 *
 * `stale-if-error` (RFC 5861 §4) adds a bounded fallback window past freshness expiry when a
 * subsequent refresh encounters a transient network or 5xx/429 failure, preventing vendor CDN blips
 * from immediately rejecting active tokens as `invalid_client`.
 */

export const MIN_CACHE_SECONDS = 60;
export const MAX_CACHE_SECONDS = 60 * 60;
/* Applied when a host says nothing about caching, which most will not. */
export const DEFAULT_CACHE_SECONDS = 5 * 60;
export const DEFAULT_STALE_IF_ERROR_SECONDS = 60 * 60;
export const MAX_STALE_IF_ERROR_SECONDS = 24 * 60 * 60;

/* Bounded so a stream of distinct identifiers cannot grow this without limit. */
const MAX_ENTRIES = 500;

export interface CachedDocumentEntry {
	readonly metadata: Record<string, unknown>;
	readonly freshUntil: number;
	readonly staleUntil: number;
}

export type CacheLookup =
	| { readonly state: 'fresh'; readonly metadata: Record<string, unknown> }
	| { readonly state: 'stale'; readonly metadata: Record<string, unknown> };

const entries = new Map<string, CachedDocumentEntry>();

interface ParsedCacheControl {
	readonly noStore: boolean;
	readonly noCache: boolean;
	readonly mustRevalidate: boolean;
	readonly maxAge?: number;
	readonly sMaxAge?: number;
	readonly staleIfError?: number;
}

function parseCacheControl(header: string): ParsedCacheControl {
	let noStore = false;
	let noCache = false;
	let mustRevalidate = false;
	let maxAge: number | undefined;
	let sMaxAge: number | undefined;
	let staleIfError: number | undefined;

	for (const rawPart of header.toLowerCase().split(',')) {
		const part = rawPart.trim();
		if (!part) continue;
		if (part === 'no-store') {
			noStore = true;
			continue;
		}
		if (part === 'no-cache') {
			noCache = true;
			continue;
		}
		if (part === 'must-revalidate') {
			mustRevalidate = true;
			continue;
		}
		const eq = part.indexOf('=');
		if (eq === -1) continue;
		const key = part.slice(0, eq).trim();
		const value = part
			.slice(eq + 1)
			.trim()
			.replace(/^"(.*)"$/, '$1');
		if (!/^\d+$/.test(value)) continue;
		const seconds = Number(value);
		if (key === 'max-age') maxAge = seconds;
		else if (key === 's-maxage') sMaxAge = seconds;
		else if (key === 'stale-if-error') staleIfError = seconds;
	}

	return { noStore, noCache, mustRevalidate, maxAge, sMaxAge, staleIfError };
}

/*
 * Reads `cache-control` first and `expires` only as a fallback, which is the HTTP precedence rule.
 * `no-store` and `no-cache` are honoured as "the shortest reuse we allow" rather than as zero: a
 * document is not a private response, and treating them literally would trade a real availability
 * problem for a privacy property nobody asked for. When a host advertises `max-age=0` alongside a
 * positive `s-maxage` (common on CDN-fronted MCP metadata documents), `s-maxage` supplies the bounded
 * fresh window instead of forcing re-retrieval every minute.
 */
export function reuseSecondsFor(
	cacheControl: string | null,
	expires: string | null,
	now: number = Date.now()
): number {
	const clamp = (seconds: number) =>
		Math.min(MAX_CACHE_SECONDS, Math.max(MIN_CACHE_SECONDS, seconds));

	if (cacheControl) {
		const directives = parseCacheControl(cacheControl);
		if (directives.noStore || directives.noCache) {
			return MIN_CACHE_SECONDS;
		}
		if (directives.maxAge !== undefined && directives.maxAge > 0) {
			return clamp(directives.maxAge);
		}
		if (directives.sMaxAge !== undefined && directives.sMaxAge > 0) {
			return clamp(directives.sMaxAge);
		}
		if (directives.maxAge === 0) {
			return MIN_CACHE_SECONDS;
		}
	}

	if (expires) {
		const at = Date.parse(expires);
		if (Number.isFinite(at)) {
			return clamp(Math.floor((at - now) / 1000));
		}
	}

	return DEFAULT_CACHE_SECONDS;
}

export function staleSecondsFor(cacheControl: string | null): number {
	if (cacheControl) {
		const directives = parseCacheControl(cacheControl);
		if (directives.noStore || directives.mustRevalidate) {
			return 0;
		}
		if (directives.staleIfError !== undefined) {
			return Math.min(
				MAX_STALE_IF_ERROR_SECONDS,
				Math.max(0, directives.staleIfError)
			);
		}
	}
	return DEFAULT_STALE_IF_ERROR_SECONDS;
}

export function readCachedDocument(
	identifier: string,
	now: number = Date.now()
): CacheLookup | undefined {
	const entry = entries.get(identifier);
	if (!entry) return undefined;
	if (now >= entry.staleUntil) {
		entries.delete(identifier);
		return undefined;
	}
	if (now < entry.freshUntil) {
		return { state: 'fresh', metadata: entry.metadata };
	}
	return { state: 'stale', metadata: entry.metadata };
}

export function cachedDocument(
	identifier: string,
	now: number = Date.now()
): Record<string, unknown> | undefined {
	const hit = readCachedDocument(identifier, now);
	return hit?.state === 'fresh' ? hit.metadata : undefined;
}

/*
 * Only ever called with metadata that already passed validation, which is how the draft's "never
 * cache an invalid document" rule is kept: there is no code path that could store one. A failure is
 * not offered a store function at all, rather than being offered one and asked not to use it.
 */
export function rememberDocument(
	identifier: string,
	metadata: Record<string, unknown>,
	reuseSeconds: number,
	staleSeconds: number = DEFAULT_STALE_IF_ERROR_SECONDS,
	now: number = Date.now()
): void {
	if (entries.size >= MAX_ENTRIES && !entries.has(identifier)) {
		/*
		 * Evicts the oldest insertion, which a Map iterates first. Not an LRU: the entries are
		 * indistinguishable in value and a true LRU would need a touch on every read, on the request
		 * path, to defend against a case that only arises if 500 distinct clients are in flight at once.
		 */
		const oldest = entries.keys().next();
		if (!oldest.done) entries.delete(oldest.value);
	}
	const freshUntil = now + reuseSeconds * 1000;
	entries.set(identifier, {
		metadata,
		freshUntil,
		staleUntil: freshUntil + staleSeconds * 1000
	});
}

export function evictCachedDocument(identifier: string): void {
	entries.delete(identifier);
}

/* Test seam, and the reason the module holds no other mutable state. */
export function clearDocumentCache(): void {
	entries.clear();
}

/*
 * Cached document metadata includes the auth method negotiated against this server's currently
 * supported methods (draft-03 §5), so applying new settings drops cached entries immediately.
 */
onSettingsApplied(() => clearDocumentCache());
