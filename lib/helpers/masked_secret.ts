/*
 * Detects placeholder or redacted credential strings produced by UI/partial exports (e.g. Keycloak
 * partial exports using repeated asterisks, or Auth0 Deploy CLI v8.9+ dummy placeholders) so an
 * import never stores a mask as a live secret.
 */
const MASKED_LITERALS = new Set([
	'redacted',
	'<redacted>',
	'[redacted]',
	'masked',
	'<masked>',
	'[masked]',
	'hidden',
	'<hidden>',
	'changeme',
	'***'
]);

const PLACEHOLDER_PATTERNS = [
	/^\*{3,}$/,
	/\*{4,}/,
	/^[•●▪]{3,}$/,
	/[•●▪]{4,}/,
	/^##[A-Z0-9_]+##$/,
	/^\*\*[A-Z0-9_]+\*\*$/,
	/^REPLACE_WITH_[A-Z0-9_]+$/i
];

export function isMaskedSecret(value: string): boolean {
	const trimmed = value.trim();
	if (trimmed === '') return false;
	if (MASKED_LITERALS.has(trimmed.toLowerCase())) return true;
	return PLACEHOLDER_PATTERNS.some((pattern) => pattern.test(trimmed));
}
