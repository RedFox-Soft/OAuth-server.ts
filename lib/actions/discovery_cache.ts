/*
 * Pure leaf cache for OIDC Discovery / RFC 8414 metadata and per-bucket passkey acceptance.
 *
 * Kept separate from `lib/actions/discovery.ts` so `lib/admin/buckets/routes.ts` can invalidate a
 * bucket's entry without pulling the discovery/model import graph into route evaluation order
 * (wiki: model-graph-import-order).
 *
 * Bypassed by default under `NODE_ENV=test` unless a spec opts in via `setDiscoveryCacheInTest(true)`.
 */
export const PASSKEY_CACHE_MS = 30_000;

export interface CachedDiscovery<T = unknown> {
	keysRef: unknown;
	passkeys: boolean;
	promptsKey: string;
	slug: string | undefined;
	host: string | undefined;
	settingsVersion: number;
	doc: T;
}

let cacheEnabledInTest = false;
let settingsVersion = 0;

const passkeyCache = new Map<string, { value: boolean; loadedAt: number }>();
const discoveryCache = new Map<string, CachedDiscovery>();

export function discoveryCacheActive(): boolean {
	return process.env.NODE_ENV !== 'test' || cacheEnabledInTest;
}

export function discoverySettingsVersion(): number {
	return settingsVersion;
}

export function bumpDiscoverySettingsVersion(): void {
	settingsVersion += 1;
	passkeyCache.clear();
	discoveryCache.clear();
}

export function getCachedPasskeys(bucketId: string): boolean | undefined {
	if (!discoveryCacheActive()) return undefined;
	const cached = passkeyCache.get(bucketId);
	if (!cached || Date.now() - cached.loadedAt >= PASSKEY_CACHE_MS) {
		return undefined;
	}
	return cached.value;
}

export function setCachedPasskeys(bucketId: string, value: boolean): void {
	if (!discoveryCacheActive()) return;
	passkeyCache.set(bucketId, { value, loadedAt: Date.now() });
}

export function getCachedDiscovery<T>(
	key: string
): CachedDiscovery<T> | undefined {
	if (!discoveryCacheActive()) return undefined;
	return discoveryCache.get(key) as CachedDiscovery<T> | undefined;
}

export function setCachedDiscovery<T>(
	key: string,
	entry: CachedDiscovery<T>
): void {
	if (!discoveryCacheActive()) return;
	discoveryCache.set(key, entry);
}

export function invalidateDiscoveryPasskeys(bucketId?: string): void {
	if (bucketId === undefined) {
		passkeyCache.clear();
		discoveryCache.clear();
		return;
	}
	passkeyCache.delete(bucketId);
	discoveryCache.delete(`oidc:${bucketId}`);
	discoveryCache.delete(`oauth:${bucketId}`);
}

export function clearDiscoveryCacheForTest(): void {
	settingsVersion = 0;
	passkeyCache.clear();
	discoveryCache.clear();
}

export function setDiscoveryCacheInTest(enabled: boolean): void {
	cacheEnabledInTest = enabled;
	if (!enabled) {
		clearDiscoveryCacheForTest();
	}
}
