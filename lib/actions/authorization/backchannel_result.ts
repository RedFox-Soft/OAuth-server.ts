import { passkeyRequiredAndMissing } from '../../client_policy/require_passkey.ts';
import { sl1, sl1Exempt } from '../../sl1/rules.ts';
import {
	capForOtherBrowser,
	reportedAcr,
	satisfiesAny
} from '../../helpers/acr_satisfaction.ts';
import { codeRequiredAndMissing } from '../../client_policy/require_code.ts';
import { OIDCProviderError } from '../../helpers/errors.ts';
import { BackchannelAuthenticationRequest } from '../../models/backchannel_authentication_request.js';
import { Client } from '../../models/client.js';
import { Grant } from '../../models/grant.js';
import { clientNotifications } from '../../shared/client_notifications.ts';

/*
 * backchannelResult
 *
 * The counterpart to backchannel_request_response.ts. That module creates the
 * BackchannelAuthenticationRequest and hands it to the `triggerAuthenticationDevice` addon; this one
 * completes it once the end-user's authentication device answers — with a Grant when they approved,
 * or an OIDCProviderError when they did not. The client learns the outcome by polling the token
 * endpoint, or immediately via a ping notification when it registered for ping delivery.
 *
 * Deployments call this (re-exported from lib/index.ts), which is why it takes ids as readily as
 * instances: the code that resolves an authentication device callback usually holds an auth_req_id
 * and a grant id, not the objects. It lives here rather than on the provider because it is CIBA
 * request lifecycle, not provider state — nothing it touches is per-provider.
 */
/* An individual `acr` claim request, in either of the two forms §5.5.1 gives it. */
interface RequestedAcr {
	essential?: boolean;
	value?: string;
	values?: string[];
}

/*
 * Whether the context the authentication device reported meets a context the client *required*.
 * A merely preferred one — `acr_values`, or a claim without `essential: true` — never fails the
 * transaction: the specification has the server return the context that was satisfied instead.
 */
function satisfiesRequiredAcr(
	claims: { id_token?: { acr?: RequestedAcr } } | undefined,
	acr: string | undefined
): boolean {
	const request = claims?.id_token?.acr;
	if (!request?.essential) {
		return true;
	}
	/* By the table: a stronger authentication meets a weaker essential value (specs/142 research R1, R3). */
	if (Array.isArray(request.values)) {
		return satisfiesAny(request.values, acr);
	}
	if (request.value !== undefined) {
		return satisfiesAny([request.value], acr);
	}
	// Essential, but naming no acceptable value: any context satisfies it, absence does not.
	return acr !== undefined;
}

/*
 * IPSIE SL1 §3.2.1: under the profile `acr_values` binds on the backchannel as it does at `/auth`, so an authentication
 * that satisfies none of them fails the transaction rather than yielding tokens for a weaker sign-in.
 */
function satisfiesSl1AcrValues(
	acrValues: unknown,
	acr: string | undefined,
	client: Parameters<typeof sl1Exempt>[0]
): boolean {
	if (!sl1() || sl1Exempt(client) || typeof acrValues !== 'string') {
		return true;
	}
	return satisfiesAny(acrValues.split(' '), acr);
}

/*
 * The names the client asked for: its `acr` claim request, or `acr_values` when it made none, the precedence the
 * authorization endpoint gives them (lib/actions/authorization/assign_claims.ts).
 */
function requestedClaims(payload: {
	claims?: { id_token?: { acr?: RequestedAcr } };
	params?: { acr_values?: unknown };
}): unknown {
	if (payload.claims?.id_token?.acr) return payload.claims;
	const values = payload.params?.acr_values;
	return typeof values === 'string'
		? { id_token: { acr: { values: values.split(' ') } } }
		: undefined;
}

/* What the end user's authentication device reports with a successful result (see the addon's notes). */
export type BackchannelOutcome = {
	acr?: string;
	amr?: string[];
	authTime?: number;
	sessionUid?: string;
	expiresWithSession?: boolean;
	sid?: string;
};

export async function backchannelResult(
	requestOrId: BackchannelAuthenticationRequest | string,
	resultOrId: Grant | OIDCProviderError | string,
	{
		acr,
		amr,
		authTime,
		sessionUid,
		expiresWithSession,
		sid
	}: BackchannelOutcome = {}
) {
	// Checked at runtime too: a deployment calls this from its own code, typed or not.
	let request: unknown = requestOrId;
	if (typeof request === 'string' && request) {
		request = await BackchannelAuthenticationRequest.find(request, {
			ignoreExpiration: true,
			error: new Error('BackchannelAuthenticationRequest not found')
		});
	}
	if (!(request instanceof BackchannelAuthenticationRequest)) {
		throw new TypeError('invalid "request" argument');
	}

	const client = await Client.find(request.payload.clientId, {
		error: new Error('Client not found')
	});

	const result =
		typeof resultOrId === 'string' && resultOrId
			? await Grant.find(resultOrId, { error: new Error('Grant not found') })
			: resultOrId;

	let reached: string | undefined;
	switch (true) {
		case result instanceof Grant:
			if (request.payload.clientId !== result.payload.clientId) {
				throw new Error('client mismatch');
			}

			if (request.payload.accountId !== result.payload.accountId) {
				throw new Error('accountId mismatch');
			}

			/*
			 * The person authenticated on a device of their own and the tokens go to the client, so the authentication
			 * reaches no more than the multi-factor context, whatever the addon reports (specs/142 research R4).
			 */
			reached = capForOtherBrowser(acr);

			/*
			 * OIDC Core §5.5.1.1 requires an essential acr the authentication did not satisfy to be
			 * treated as a failed authentication attempt. There is no login page to return to here, so
			 * the failure this prevents is the opposite of the redirect flow's loop: a token issued
			 * quietly, carrying a context that does not match what the client required, or none at all.
			 *
			 * Recorded at this point rather than at token issuance because this is when the outcome
			 * becomes known: leaving the request marked successful would tell a ping-mode client to
			 * collect a token that will never exist.
			 */
			if (
				!satisfiesRequiredAcr(request.payload.claims, reached) ||
				!satisfiesSl1AcrValues(
					request.payload.params?.acr_values,
					reached,
					client
				) ||
				// The application requires a passkey (specs/142) or a code (specs/127), whatever the request asked.
				passkeyRequiredAndMissing(client, reached) ||
				codeRequiredAndMissing(client, reached, request.payload.amr)
			) {
				Object.assign(request.payload, {
					error: 'transaction_failed',
					errorDescription:
						'the authentication performed did not satisfy the requested acr'
				});
				break;
			}

			Object.assign(request.payload, {
				grantId: result.jti,
				/* What the client is told, and what the authentication reached (research R2, R3). */
				acr: reportedAcr(reached, requestedClaims(request.payload)),
				signInAcr: reached,
				amr,
				authTime,
				sessionUid,
				expiresWithSession,
				sid,
				/*
				 * The deployment calling this is the one that authenticated the person on their own device, so a
				 * completed back-channel request is a sign-in rather than a renewal (specs/076). It says nothing
				 * of an upstream provider, so the sign-in is this server's.
				 */
				signIn: 'local'
			});
			break;
		case result instanceof OIDCProviderError:
			Object.assign(request.payload, {
				error: result.error,
				errorDescription: result.error_description
			});
			break;
		default:
			throw new TypeError('invalid "result" argument');
	}

	await request.save();

	if (client.backchannelTokenDeliveryMode === 'ping') {
		await clientNotifications.ping(client, request);
	}
}
