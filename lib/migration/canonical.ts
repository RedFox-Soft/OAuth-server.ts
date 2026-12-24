import crypto from 'node:crypto';

function sortRecursively(value: unknown): unknown {
	if (Array.isArray(value)) {
		return value.map(sortRecursively);
	}
	if (value !== null && typeof value === 'object') {
		const record = value as Record<string, unknown>;
		const out: Record<string, unknown> = {};
		for (const key of Object.keys(record).sort()) {
			const member = record[key];
			if (member !== undefined) {
				out[key] = sortRecursively(member);
			}
		}
		return out;
	}
	return value;
}

/*
 * Deterministic JSON serialization with recursively sorted object keys and stripped `undefined` fields,
 * so equal inputs always produce identical digests regardless of property insertion order.
 */
export function canonicalJson(value: unknown): string {
	return JSON.stringify(sortRecursively(value));
}

export function sha256Hex(input: string | Uint8Array): string {
	return crypto.createHash('sha256').update(input).digest('hex');
}

/*
 * Normalizes an issuer URL for `same-issuer` vs `new-issuer` comparison: lowercases scheme and host,
 * preserves path casing, and strips trailing slashes.
 */
export function normalizeIssuer(raw: string): string {
	const parsed = new URL(raw);
	const base = `${parsed.protocol.toLowerCase()}//${parsed.host.toLowerCase()}${parsed.pathname}${parsed.search}`;
	return base.replace(/\/+$/, '');
}

export function jwkKidOf(jwk: unknown): string {
	if (jwk !== null && typeof jwk === 'object' && 'kid' in jwk) {
		const kid = (jwk as { kid?: unknown }).kid;
		return typeof kid === 'string' ? kid : '';
	}
	return '';
}
