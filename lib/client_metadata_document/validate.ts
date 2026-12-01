import { ApplicationConfig } from '../configs/application.js';
import { deriveClientAuthMethods } from '../configs/discoverySupport.js';
import { snakeToCanonical } from '../models/client/wire.js';
import { isLoopbackRedirect } from './identifier.js';

/*
 * Turning a retrieved document into client metadata, or refusing it.
 *
 * Deliberately separate from `fetch.ts`: that file answers "may this server talk to it", this one
 * answers "may this document speak for a client". Keeping them apart is what lets the egress boundary
 * be reviewed on its own, and it is why nothing here knows about addresses or redirects.
 *
 * Also deliberately separate from `validateClient`. This checks the rules that come from the document
 * *being* a document — the identifier equality, the required properties, the forbidden authentication
 * methods, and auth method negotiation (draft-03 §5) — and hands back plain metadata. Whether that
 * metadata makes a usable client is the client model's own question, asked afterwards, so a document
 * cannot bypass a single check a registered client faces.
 */

export type DocumentFailure =
	| 'not_json'
	| 'not_an_object'
	| 'missing_property'
	| 'identifier_mismatch'
	| 'bad_redirect_uris'
	| 'bad_auth_methods'
	| 'auth_method_mismatch'
	| 'unsupported_auth_method'
	| 'symmetric_secret'
	| 'secret_published'
	| 'missing_jwks';

export type DocumentResult =
	| { readonly ok: true; readonly metadata: Record<string, unknown> }
	| {
			readonly ok: false;
			readonly reason: DocumentFailure;
			/* Which property was at fault, where naming one helps. */
			readonly detail?: string;
	  };

const REQUIRED = ['client_id', 'client_name', 'redirect_uris'] as const;

/*
 * §4.1, a MUST NOT: no method built on a shared symmetric secret. A client identified by a document
 * it hosts itself was never issued a secret, so a document claiming one of these is either mistaken
 * or trying to have this server accept a credential nobody holds.
 *
 * Matched by shape rather than by list membership, because the draft's wording is "or any other
 * method based around a shared symmetric secret" — an enumeration would go stale the first time a new
 * one is registered.
 */
function usesSymmetricSecret(method: string): boolean {
	return method.startsWith('client_secret_');
}

export function validateClientDocument(
	body: string,
	identifier: string,
	supportedAuthMethods: readonly string[] = deriveClientAuthMethods(
		ApplicationConfig
	)
): DocumentResult {
	let parsed: unknown;
	try {
		parsed = JSON.parse(body);
	} catch {
		return { ok: false, reason: 'not_json' };
	}

	if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
		return { ok: false, reason: 'not_an_object' };
	}

	const document = { ...(parsed as Record<string, unknown>) };

	for (const property of REQUIRED) {
		if (document[property] === undefined) {
			return { ok: false, reason: 'missing_property', detail: property };
		}
	}

	/*
	 * Byte-for-byte, against the URL the document was retrieved from — no canonicalization, no case
	 * folding, no trailing-slash tolerance. This is the check that makes a document identifier mean
	 * anything: without it, hosting a document that names somebody else's identifier would let an
	 * attacker borrow a well-known client's name while supplying their own redirect target.
	 *
	 * Tolerating near matches here would undo the strictness the identifier rules established. Two
	 * spellings that resolve to one document are exactly the case `identifier.ts` refuses, and the
	 * reason it refuses on the raw input rather than the parsed URL.
	 */
	if (document.client_id !== identifier) {
		return { ok: false, reason: 'identifier_mismatch' };
	}

	const redirectUris = document.redirect_uris;
	if (
		!Array.isArray(redirectUris) ||
		redirectUris.length === 0 ||
		redirectUris.some(
			(uri) => typeof uri !== 'string' || uri.trim().length === 0
		)
	) {
		return { ok: false, reason: 'bad_redirect_uris' };
	}

	/*
	 * §4.1: the secret properties "MUST NOT be used", listed beside private key material, which the client
	 * model refuses too. Refused rather than dropped: a document that publishes a secret was written by
	 * someone expecting confidential authentication, and admitting it as a public client would hand them
	 * something other than what they described, with nothing to tell them so.
	 */
	if (
		document.client_secret !== undefined ||
		document.client_secret_expires_at !== undefined
	) {
		return { ok: false, reason: 'secret_published' };
	}

	/*
	 * Draft -03 §5 (Client Authentication):
	 * - `token_endpoint_auth_methods_supported` (array) is RECOMMENDED; `token_endpoint_auth_method`
	 *   (string) is retained for backwards compatibility.
	 * - When both are present, `token_endpoint_auth_method` MUST appear in `token_endpoint_auth_methods_supported`.
	 * - Shared symmetric secret methods (`client_secret_*`) MUST NOT be used in either property.
	 * - The authorization server selects a mutually supported method (in client preference order) and
	 *   MUST reject the client if it supports none of the declared methods.
	 * - When neither property is present, the method defaults to `none`.
	 */
	const rawMethods = document.token_endpoint_auth_methods_supported;
	const rawMethod = document.token_endpoint_auth_method;
	const supported = new Set(supportedAuthMethods);

	let declaredMethods: string[] | undefined;
	if (rawMethods !== undefined) {
		if (
			!Array.isArray(rawMethods) ||
			rawMethods.length === 0 ||
			rawMethods.some(
				(entry) => typeof entry !== 'string' || entry.trim().length === 0
			)
		) {
			return { ok: false, reason: 'bad_auth_methods' };
		}
		if (rawMethods.some((entry: string) => usesSymmetricSecret(entry))) {
			return { ok: false, reason: 'symmetric_secret' };
		}
		declaredMethods = rawMethods as string[];
	}

	if (rawMethod !== undefined) {
		if (typeof rawMethod !== 'string' || rawMethod.trim().length === 0) {
			return { ok: false, reason: 'bad_auth_methods' };
		}
		if (usesSymmetricSecret(rawMethod)) {
			return { ok: false, reason: 'symmetric_secret' };
		}
		if (declaredMethods && !declaredMethods.includes(rawMethod)) {
			return { ok: false, reason: 'auth_method_mismatch' };
		}
	}

	let chosenMethod: string | undefined;
	if (declaredMethods) {
		chosenMethod = declaredMethods.find((entry) => supported.has(entry));
	} else if (typeof rawMethod === 'string') {
		chosenMethod = supported.has(rawMethod) ? rawMethod : undefined;
	} else {
		chosenMethod = supported.has('none') ? 'none' : undefined;
	}

	if (!chosenMethod) {
		return { ok: false, reason: 'unsupported_auth_method' };
	}

	/*
	 * A key-proving method with no published key location would be accepted here and then fail at
	 * the token endpoint, where an operator has no way to trace the refusal back to the document.
	 */
	if (
		(chosenMethod === 'private_key_jwt' ||
			chosenMethod === 'self_signed_tls_client_auth') &&
		typeof document.jwks_uri !== 'string' &&
		document.jwks === undefined
	) {
		return { ok: false, reason: 'missing_jwks' };
	}

	document.token_endpoint_auth_method = chosenMethod;
	delete document.token_endpoint_auth_methods_supported;

	/*
	 * A document that names no application type and offers only plain-http loopback redirect targets describes a
	 * native client: nothing but a program on the person's own machine can receive a code there. The registration
	 * default, web, kept the port exact, so a client that binds an ephemeral port when the sign-in starts, as RFC 8252
	 * §7.3 expects and Claude Code's published document does (`http://localhost/callback`, then port 3118 at sign-in),
	 * was refused with a redirect_uri mismatch. A document that names its type keeps it, and one with any other
	 * redirect target stays web, so no real host gains a port it did not register.
	 */
	if (
		document.application_type === undefined &&
		redirectUris.every(
			(uri: string) =>
				URL.parse(uri)?.protocol === 'http:' && isLoopbackRedirect(uri)
		)
	) {
		document.application_type = 'native';
	}

	return { ok: true, metadata: snakeToCanonical(document) };
}
