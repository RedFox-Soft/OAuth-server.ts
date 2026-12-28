import { configuration } from '../configs/application.ts';
import { meets } from '../helpers/acr_satisfaction.ts';

/*
 * Whether an application that requires a code from an authenticator app is being reached without one (specs/127).
 * The one answer the login prompt's check and every grant that acts for a person share, so the browser sign-in and
 * the token side cannot drift apart: a refresh token, a device or CIBA result, an assertion or an exchange is held to
 * the same rule a sign-in is.
 *
 * A context that meets the multi-factor one meets it (lib/consts/acr.ts SATISFIED_BY): a code, or a full passkey. A
 * federated sign-in never asks for this server's code, and an absent or unknown context — a grant from before contexts
 * were recorded, an outside assertion — is not evidence of one. Callers hand the context the sign-in reached
 * (`reachedAcr`), never the value reported to the application (specs/142 research R2).
 */
/*
 * Whether `amr` proves an email-only second factor (specs/155): Email OTP reports RFC 8176 `mca`
 * (multiple-channel authentication) and satisfies adaptive risk step-up, never an explicit
 * authenticator-app code requirement (`signIn.requireCode`, `resource_code`, or proxy code).
 */
export function isEmailOtpOnlyAmr(amr: readonly string[] | undefined): boolean {
	return amr !== undefined && amr.includes('mca');
}

export function codeRequiredAndMissing(
	client: { readonly 'signIn.requireCode'?: boolean } | undefined,
	acr: string | undefined,
	amr?: readonly string[]
): boolean {
	if (client?.['signIn.requireCode'] !== true) return false;
	if (!meets(acr, 'multi_factor')) return true;
	return !meets(acr, 'phishing_resistant') && isEmailOtpOnlyAmr(amr);
}

/*
 * Whether the sign-in for a path behind the proxy that asks for a code (specs/128 research R4) is being reached without
 * one. The proxy's own client writes `acr_values` with the multi-factor value into its request, and for that client
 * alone the request binds: for any other client `acr_values` stays the voluntary request OIDC Core §3.1.2.1 makes it.
 * Binding it here gives nobody anything — the proxy checks the context of the code it is handed whatever the request
 * said, so removing the value only earns a refusal at the proxy's callback.
 */
export function proxyAsksForCode(
	client: { readonly behindProxyBucketId?: string } | undefined,
	acrValues: unknown,
	acr: string | undefined,
	amr?: readonly string[]
): boolean {
	if (client?.behindProxyBucketId === undefined) return false;
	if (typeof acrValues !== 'string') return false;
	if (!acrValues.split(' ').includes(configuration.acrMap.multi_factor)) {
		return false;
	}
	if (!meets(acr, 'multi_factor')) return true;
	return !meets(acr, 'phishing_resistant') && isEmailOtpOnlyAmr(amr);
}

/*
 * What a refusal says, at the token endpoint and to an application its sign-in hands back. "Two-step": a code from an
 * authenticator app, or a passkey where the project accepts them (specs/139 research R22), both of which meet it.
 */
export const REQUIRE_CODE_DESCRIPTION =
	'the application requires two-step sign-in';
