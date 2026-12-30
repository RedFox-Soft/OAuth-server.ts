import { hostOfRequest } from 'lib/consts/request_host.js';
import { AMR_FOR_METHOD, DISTINCTION_FOR_METHOD } from 'lib/consts/amr.js';
import {
	ADMIN_PASSWORD_MIN_LENGTH,
	END_USER_PASSWORD_MIN_LENGTH,
	PASSWORD_MAX_LENGTH
} from 'lib/consts/password_policy.js';
import { hashPassword, verifyPassword } from 'lib/helpers/password.js';
import { isScheduledForDeletion } from 'lib/consts/bucket_deletion.js';
import { verifyWithConnector } from 'lib/migration/lazy/connectors.js';
import {
	bucketAtHost,
	bucketIsScheduled,
	isCanonicalHost
} from 'lib/admin/auth/bucketAddress.js';
// Aliased: this module already imports a `NotFoundError` from helpers/re_render_errors.js, which is the
// device-flow re-render error and a different thing entirely. Elysia's is the one that produces the same
// answer the server gives for a path it does not serve, which is what an unknown provider must look like.
import { Elysia, NotFoundError as UnservedPath, t } from 'elysia';
import { PageResponses } from 'lib/shared/response_schemas.js';
import { eventBus } from 'lib/event_bus.js';
import { DiscoveryError } from 'lib/federation/discovery.js';
import { upstreamMetadata } from 'lib/federation/upstream.js';
import { authorizationUrl, supportsPkce } from 'lib/federation/flow.js';
import { findEnabledProvider } from 'lib/federation/providers.js';
import { consumeHandoff, openPending } from 'lib/federation/state.js';
import {
	keepRequest,
	serviceKeepingFor
} from 'lib/connected_services/link_signin.js';
import { activeKeyring } from 'lib/sealing/keyring.js';
import { keepFromSignIn } from 'lib/connected_services/accounts.js';
import { settlePendingLink } from 'lib/federation/pending_link.js';
import {
	federationExpiredPage,
	federationInactivePage,
	federationUpstreamPage,
	passwordLoginClosedPage
} from 'lib/federation/pages.js';
import {
	loginOptionsForBucket,
	loginOptionsForClient,
	type LoginOptions
} from './loginOptions.js';
import {
	clearFailures,
	isThrottled,
	recordAttempt
} from '../login_throttle/throttle.js';
import {
	codeRequiredServer,
	consentServer,
	emailOtpServer,
	loginServer,
	passkeyOfferServer,
	passkeyRequiredServer,
	registrationServer,
	stepUpPasskeyServer,
	totpServer
} from './serverRender.js';
import type { SignInFace } from './signInMasthead.js';
import type { CodeRequiredVariant } from './codeRequiredPage.js';
import { knownProviderByIssuer } from 'lib/consts/known_providers.js';
import { REQUIRE_CODE_DESCRIPTION } from 'lib/client_policy/require_code.js';
import { REQUIRE_PASSKEY_DESCRIPTION } from 'lib/client_policy/require_passkey.js';
import type { PasskeyRequiredVariant } from './passkeyRequiredPage.js';
import { verifyForAccount } from 'lib/totp/verify.js';
import {
	confirm as confirmEnrollment,
	offer as offerEnrollment,
	waitingOffer
} from 'lib/totp/enrollment.js';
import {
	enrolAtSignIn,
	followLink,
	freshPassword,
	selfServiceState,
	sendLink,
	warnOfGuessing
} from 'lib/totp/self_service.js';
import { MAX_ATTEMPTS_PER_INTERACTION } from 'lib/totp/consts.js';
import {
	CustomOIDCProviderError,
	errorForCode,
	InvalidClient,
	InvalidRedirectUri,
	InvalidRequest,
	SessionNotFound
} from 'lib/helpers/errors.js';
import {
	deliverAuthorizationError,
	getObjFromError,
	refusesRedirect,
	type DeliveryCapture
} from 'lib/shared/authorization_error_delivery.js';
import { captureFault } from 'lib/error_store/capture.js';
import sessionHandler from 'lib/shared/session.js';
import respond from 'lib/actions/authorization/respond.js';
import getResume from 'lib/actions/authorization/resume.js';
import {
	noteAdaptiveStepUp,
	noteSignInRefused,
	noteSignedIn
} from 'lib/person_activity/record.js';
import { evaluateAdaptiveMfa } from 'lib/adaptive_mfa/evaluate.js';
import { chooseStepUpFactor } from 'lib/adaptive_mfa/factor_ladder.js';
import {
	findActiveEmailOtp,
	issueEmailOtpChallenge,
	maskEmail,
	resendEmailOtpChallenge,
	verifyEmailOtpChallenge
} from 'lib/adaptive_mfa/email_otp.js';
import type { AdaptiveSignal } from 'lib/adaptive_mfa/types.js';
import {
	noteSecurityAdaptiveChallenged,
	noteSecurityAdaptiveCounted,
	noteSecurityAdaptiveEmailOtp,
	noteSecurityAdaptiveOutcome
} from 'lib/security_tally/counters.js';
import { sendAdaptiveEmailOtpEmail } from 'lib/mail/send.js';
import { emailLanguage } from 'lib/i18n/resolve.js';
import { prepareCeremony, takeCeremony } from 'lib/passkeys/ceremonies.js';
import { readAssertion, verifySignIn } from 'lib/passkeys/ceremony.js';
import { generateAuthenticationOptions } from '@simplewebauthn/server';
import { isoBase64URL } from '@simplewebauthn/server/helpers';
import checkClient from 'lib/actions/authorization/check_client.js';
import checkResource from 'lib/shared/check_resource.js';
import assignClaims from 'lib/actions/authorization/assign_claims.js';
import loadAccount from 'lib/actions/authorization/load_account.js';
import { canSignIn } from 'lib/end_users/can_sign_in.js';
import loadGrant from 'lib/actions/authorization/load_grant.js';
import interactions, {
	CODE_REQUIRED_PAGE,
	expiredInteractionCookie
} from 'lib/actions/authorization/interactions.js';
import {
	endUserCookieAttributes,
	type PipelineParams
} from 'lib/consts/param_list.js';
import presence from 'lib/helpers/validate_presence.js';
import constantEquals from 'lib/helpers/constant_equals.js';
import { unusablePassword } from 'lib/helpers/unusable_password.js';
import {
	AlreadyUsedError,
	ExpiredError,
	NotFoundError,
	AbortedError,
	ReRenderError,
	UnfinishedError
} from 'lib/helpers/re_render_errors.js';
import { deviceInputPage } from 'lib/html/device.js';
import deviceVerificationResponse from 'lib/actions/authorization/device_user_flow_response.js';
import * as crypto from 'node:crypto';
import { issuingBucket } from 'lib/admin/auth/bucketAddress.js';
import { OIDCContext, type OIDCCookies } from 'lib/helpers/oidc_context.js';
import { Session } from 'lib/models/session.js';
import { DeviceCode } from 'lib/models/device_code.js';
import { Interaction } from 'lib/models/interaction.js';
import {
	getUserStore,
	getBucketStore,
	getPasskeyStore
} from 'lib/adapters/index.js';
import {
	DuplicateEndUserError,
	type User,
	type UserBucket
} from 'lib/adapters/types.js';
import { issueAndSend, sendOnDemand } from 'lib/verification/challenge.js';
import { request as requestPasswordReset } from 'lib/password_reset/challenge.js';
import { resetRequestPage, resetRequestAcceptedPage } from './resetPages.js';
import { Grant } from 'lib/models/grant.js';
import { Client, redirectUriAllowed } from 'lib/models/client.js';
import { resolveBucketForRequest } from 'lib/admin/auth/resolveBucket.js';
import { ADMIN_BUCKET_ID } from 'lib/admin/consts.js';
import { registeredAdministrator } from 'lib/admin/administrators.js';
import {
	buildConsentView,
	type ConsentView,
	type DeclaredResourceFacts,
	type GrantedSoFar,
	type PromptDetails
} from './consentView.js';
import {
	consentChoices,
	type ConsentChoices,
	type SelectableItem
} from './consentChoices.js';
import {
	recordAnswers,
	type ConnectedOffer
} from '../connected_services/consent.js';
import { adapter } from 'lib/adapters/index.js';
import { grantTypeAllowed } from 'lib/models/client.js';
import { readLogo } from 'lib/models/client/logo.js';
import { brandingFor, signInLook } from 'lib/interactions/branding.js';
import type { PaintedAccent } from 'lib/html/theme/accent.js';
import { profileClaims } from 'lib/consts/profile_claims.js';
import { hasOwnOrigin, issuerFor, shownNameOf } from 'lib/configs/issuer.js';
import { refreshLifetimePolicy } from 'lib/configs/liveTime.js';
import {
	grantOriginOf,
	isBrowserSpaCapped
} from 'lib/shared/refresh_lifetime.js';
import epochTime from 'lib/helpers/epoch_time.js';
import { denormalize } from 'lib/helpers/user_codes.js';
import { versionedAsset } from 'lib/html/versionedAsset.js';
import {
	accountPageClientId,
	accountPageUrl
} from 'lib/account_page/client.js';
import { findDeclaredResource } from 'lib/resources/registry.js';
import { namespaceOf } from 'lib/resources/namespace.js';
import { isMcpResource } from 'lib/mcp/resource_server.js';
import { isLoopbackRedirect } from 'lib/client_metadata_document/identifier.js';
import {
	NOTICE_FEDERATION_ABORTED,
	NOTICE_FEDERATION_LINK,
	NOTICE_FEDERATION_LINK_PASSKEY,
	NOTICE_VERIFY,
	NOTICE_VERIFY_RECENT,
	NOTICE_VERIFY_RESENT,
	NOTICE_VERIFY_UNSENT,
	NOTICE_MAIL_LIMITED,
	NOTICE_PASSKEY,
	resolveNotice
} from './notices.js';
import {
	registrationClosedPage,
	registrationSendFailedPage
} from './registrationPages.js';
import { buildUILoginPath, buildUIPath } from './buildUIPath.js';
import type { Language } from '../i18n/languages.js';
import { lookup } from '../i18n/languages.js';
import {
	formatDate,
	formatDuration,
	formatMinutesAgo
} from '../i18n/format.js';
import { plural, text } from '../i18n/message.js';
import { asksForCode } from '../consts/code_reasons.js';
import {
	API_CODE_DESCRIPTION,
	API_PASSKEY_DESCRIPTION
} from '../resources/sign_in_requirement.js';
import { isBehindProxyClient } from '../behind_proxy/client.js';
import { uiLocalesRanges } from '../i18n/resolve.js';
import { CONSENT_TEXTS } from '../i18n/texts/consent/index.js';
import {
	passwordTooLong,
	passwordTooShort,
	SIGN_IN_TEXTS
} from '../i18n/texts/signIn/index.js';
import { PLAIN_TEXTS } from '../i18n/texts/plain/index.js';
import {
	SWITCH_PAGES,
	switcherFor,
	type SwitcherProps,
	type SwitchPage
} from './languageSwitch.js';
import { LANGUAGE_COOKIE, languageCookie } from '../i18n/cookie.js';

/*
 * The page language of this sign-in, decided when the interaction was created
 * (lib/actions/authorization/interactions.ts) and read by every page and message of it, so no step changes
 * language halfway. A record written before the field existed falls back to the application's request.
 */
function languageOf(interaction: Interaction): Language {
	return (
		interaction.payload.language ??
		lookup(uiLocalesRanges(interaction.payload.params?.ui_locales)) ??
		'en'
	);
}

/*
 * The single answer to every failed code, whatever went wrong: a guess, a replay, an expired step, or a
 * throttle. One catalogue entry, so no future branch can accidentally be more informative than the others —
 * which is the only way an attacker learns anything here.
 */
function switcherOf(
	interaction: Interaction,
	page: SwitchPage
): SwitcherProps | undefined {
	return switcherFor(
		interaction.id,
		page,
		languageOf(interaction),
		interaction.payload.alternative
	);
}

function invalidCode(interaction: Interaction): string {
	return SIGN_IN_TEXTS[languageOf(interaction)].errors.invalidCode;
}

import { ApplicationConfig, configuration } from 'lib/configs/application.js';
import { isPlainObject } from 'lib/helpers/_/object.js';
import { signUpsPaused } from '../plans/signups.js';
import { CREATE_PROMPT_REASON } from '../consts/prompt_create.js';
import { callerAddressOf } from '../helpers/caller_address.js';
import { noteAttack } from '../attack_reports/tally.js';
import {
	guessingAtDoor,
	noteGuessingFailure,
	noteGuessingRefusal,
	refusalLine,
	type GuessingAtDoor
} from '../attacker_list/at_sign_in.js';
import { noteListed } from '../attacker_list/counters.js';
import {
	judgePasskey,
	offerFor,
	type PasskeyOffer,
	type UnknownPasskey
} from '../passkeys/sign_in.js';
import { passkeysAccepted } from '../passkeys/accepted.js';
import { CREDENTIAL_FIELD_MAX } from '../passkeys/consts.js';
import { completeOffer, prepareOffer } from '../passkeys/offer.js';
import {
	campaignDue,
	campaignSkipState,
	mayCreateAfterSignIn,
	offerable,
	type OfferKind
} from '../passkeys/offerable.js';
import { isRecoveryCapped } from '../passkeys/recovery_cap.js';
import {
	completePasskeyRegistration,
	loadRegistrationLink,
	prepareRegistrationCeremony,
	startPasskeyRegistration,
	verifyRegistrationCode
} from '../passkeys/registration.js';
import {
	completePasskeyRecovery,
	loadRecoveryLink,
	prepareRecoveryCeremony,
	requestPasskeyRecovery,
	selfServicePasskeyRecoveryAllowed
} from '../passkeys/recovery.js';
import {
	declineOffers,
	noteCampaignShown,
	noteCampaignSkip,
	noteOfferShown
} from '../end_users/passkey_offer.js';
import { recordEndUserAudit } from '../admin/audit/record.js';
import { mailDeliveryConfigured } from '../mail/mailer.js';
import { holderOfSession } from '../totp/self_service.js';
import { relyingPartyOf } from '../passkeys/relying_party.js';
import { admitMailRequest, mailLimitedResponse } from '../mail_limit/tally.js';
import { noteSecurityNetwork } from '../security_tally/counters.js';
import {
	factsOf as networkFactsOf,
	personAddressOf
} from '../person_activity/address.js';
import { now as foxtrustNow } from '../telemetry/clock.js';
import {
	passkeyRecoveryCreatePage,
	passkeyRecoveryDonePage,
	passkeyRecoveryInvalidPage,
	passkeyRecoveryRequestPage,
	passkeyRecoverySentPage,
	passkeyRecoveryTotpPage,
	passkeyRegisterCodePage,
	passkeyRegisterCreatePage,
	passkeyRegisterEmailPage,
	passkeyRegisterErrorPage,
	passkeyRegisterSentPage
} from './passkeyFlowsPages.js';

/*
 * Returns an error that ended a resumed authorization request to the client that made it.
 *
 * The stored request passed redirect-URI validation when it began, but delivery goes to the
 * registration as it stands now: a client deleted, or a redirect URI withdrawn, while the end user was
 * signing in is no longer one this server may redirect to (RFC 6749 §4.1.2.1, RFC 9700 §4.11.2). The
 * refusal that says so is thrown instead, and the shared handler renders it on this server's page.
 *
 * The client is resolved here even when the pipeline already did, because an error can end the
 * request before it did — and a JWT response mode cannot be signed without one.
 */
async function deliverToClient(
	oidc: OIDCContext<PipelineParams>,
	error: unknown,
	setCookies: () => Promise<void>,
	capture: DeliveryCapture
): Promise<Response> {
	if (refusesRedirect(error)) {
		throw error;
	}
	const unknownClient = new InvalidClient(
		'client is invalid',
		'client not found'
	);
	const { client_id: clientId, redirect_uri: redirectUri } = oidc.params;
	if (clientId === undefined) {
		throw unknownClient;
	}
	const client = await Client.find(clientId, { error: unknownClient });
	if (
		typeof redirectUri !== 'string' ||
		!redirectUriAllowed(client, redirectUri)
	) {
		throw new InvalidRedirectUri();
	}
	oidc.entity('Client', client);

	// Saved first, as for a successful response: a sign-in that happened during the interaction did
	// happen, and the expired interaction cookie has to reach the browser either way.
	await setCookies();
	return deliverAuthorizationError(
		oidc,
		redirectUri,
		'UNKNOWN',
		error,
		capture
	);
}

/*
 * A sign-in this interaction completed, for the person's activity (specs/133 research R2). Here rather than in
 * `resume.ts`, which never sees the request: the address and the browser are the caller's, and this is the one place
 * both the redirect and the device flow pass. Not once a confirmation page was answered: the sign-in is not applied
 * until it is confirmed, which comes back through here.
 */
function noteResumedSignIn(
	interaction: Interaction,
	bucketId: string,
	login: NonNullable<Interaction['payload']['result']>['login'],
	request: Request
): void {
	if (!login) return;
	noteSignedIn({
		bucketId,
		accountId: login.accountId,
		clientId: clientIdOf(interaction),
		redirectUri: redirectUriOf(interaction),
		login,
		request
	});
	/* Recorded independently of `personActivity.enabled` so the Security dashboard sees Tor/VPN/hosting sign-ins. */
	const callerAddress = personAddressOf(callerAddressOf(request));
	const categories = callerAddress
		? (networkFactsOf(callerAddress, foxtrustNow().getTime())?.categories ?? [])
		: [];
	if (categories.length > 0) {
		noteSecurityNetwork(bucketId, categories);
	}
}

async function resume(
	interaction: Interaction,
	cookie: OIDCCookies,
	{ route, request }: { route: string; request: Request }
) {
	/*
	 * An interaction begun from a device request is finished by the device flow, never by the redirect
	 * flow below. Every page that completes an interaction calls this function, and a device request
	 * carries no redirect URI — so before this line, a person who had to sign in or consent to approve a
	 * device was shown `invalid_redirect_uri` and the device was told nothing. Decided here, on the
	 * interaction, so no completing page has to remember it.
	 */
	if (interaction.payload.deviceCode) {
		return completeDeviceInteraction(interaction, cookie, { route, request });
	}

	/*
	 * The population this interaction belongs to, recovered from the request that started it.
	 *
	 * Nothing about the original address survives into a resumption — the browser arrives here from a
	 * sign-in screen, not from the bucket's endpoint — so the context built here would otherwise be the
	 * default bucket's, and this is where the authorization response is produced. The result was a code
	 * whose `iss` named the instance while the metadata the client discovered named the bucket, which
	 * clients reject with an error naming neither cause.
	 *
	 * The stored parameters are the ones the sign-in screen resolved its own bucket from, so the two
	 * cannot disagree.
	 */
	const signInBucketId = await resolveBucketForRequest(
		clientIdOf(interaction),
		resourceOf(interaction),
		await addressedBucketOf(interaction)
	);
	const bucket = await issuingBucket(signInBucketId);
	const caller = callerAddressOf(request);
	const oidc = new OIDCContext<PipelineParams>({
		params: {},
		route: 'ui.resume',
		bucket,
		cookie,
		callerAddress: caller.from === 'unattributed' ? null : caller.address,
		userAgent: request.headers.get('user-agent')
	});

	const setCookies = await sessionHandler(oidc);
	const login = interaction.payload.result?.login;
	const confirmPage = await getResume(oidc, interaction);
	if (confirmPage) {
		// Saved first: the sign-out confirmation this page posts to reads the state it just recorded.
		await setCookies();
		return confirmPage;
	}
	noteResumedSignIn(interaction, signInBucketId, login, request);
	cookie._interaction.set(expiredInteractionCookie(interaction.uid));

	/*
	 * From here on, anything that ends the authorization request is the client's to receive.
	 *
	 * The boundary is the restored request rather than a list of errors. Every way an interaction can
	 * fail to belong to this browser, this address or this session is raised before this line — by the
	 * guard on the route, or by `getResume` before it assigns the stored parameters — and before it there
	 * is no redirect URI to deliver to in any case. After it, an error nobody anticipated is delivered as
	 * surely as one somebody did, which a list could only promise for the errors it named.
	 */
	const capture = { surface: 'interaction' as const, route, request };
	try {
		/*
		 * The stored parameters are the ones the authorization pipeline kept after `presence` established
		 * `redirect_uri` there, so this cannot refuse a request that began at the authorization endpoint;
		 * it is what lets the response below be addressed without taking that on trust.
		 */
		presence(oidc, 'redirect_uri');

		if (oidc.result?.error) {
			const { error, error_description: errorDescription } = oidc.result;
			throw new CustomOIDCProviderError(error, errorDescription ?? '');
		}

		await checkClient(oidc);
		/*
		 * Judged against the registration as it stands now, for a code as much as for an error: the
		 * stored request was checked when it began, and a redirect URI an administrator withdrew while
		 * the end user was signing in is no longer one this server may send an authorization code to.
		 */
		const { redirect_uri: redirectUri } = oidc.params;
		if (
			typeof redirectUri !== 'string' ||
			!redirectUriAllowed(oidc.client, redirectUri)
		) {
			throw new InvalidRedirectUri();
		}
		await checkResource(oidc);
		eventBus.emit('interaction.ended', oidc);
		assignClaims(oidc);
		await loadAccount(oidc);
		await loadGrant(oidc);
		const nextStep = await interactions(oidc);
		await setCookies();
		if (nextStep) {
			return Response.redirect(nextStep, 303);
		}
		return await respond(oidc);
	} catch (err) {
		return deliverToClient(oidc, err, setCookies, capture);
	}
}

/*
 * The device flow's completion: binding the approved sign-in to the device code, or recording why it
 * failed, so the device learns the outcome on its next poll (RFC 8628 §3.5).
 *
 * Reached from `resume()` for every completing page, and from `GET /ui/:uid/device_resume`; the route
 * guard has already run in both cases.
 *
 * An outcome is recorded only after `getResume()` has restored the stored request — the boundary spec
 * 065 draws for the redirect flow. Every way a request can fail to belong to this browser, address or
 * session is raised before it, so writing an outcome onto someone's code stays out of reach of a
 * request that could not prove it is theirs. After it, every error that ends the request is recorded
 * with its own code: RFC 8628 §3.5 tells a client to stop polling on any code but the two "keep going"
 * ones, so a specific code is more use to it than a blanket `access_denied` — and the alternative was a
 * device left waiting for its code to expire.
 */
async function completeDeviceInteraction(
	interaction: Interaction,
	cookie: OIDCCookies,
	{ route, request }: { route: string; request: Request }
) {
	/* Recovered from the interaction for the reason given in `resume()` above. */
	const signInBucketId = await resolveBucketForRequest(
		clientIdOf(interaction),
		resourceOf(interaction),
		await addressedBucketOf(interaction)
	);
	const bucket = await issuingBucket(signInBucketId);
	const oidc = new OIDCContext<PipelineParams>({
		params: {},
		route: 'ui.device_resume',
		bucket,
		cookie
	});

	const setCookies = await sessionHandler(oidc);
	const action = oidc.urlFor('code_verification');
	let code: DeviceCode | undefined;
	let restored = false;

	try {
		const login = interaction.payload.result?.login;
		const confirmPage = await getResume(oidc, interaction);
		if (confirmPage) {
			// subject changed — logout confirmation self-submitting form, whose state must be saved
			await setCookies();
			return confirmPage;
		}
		restored = true;
		noteResumedSignIn(interaction, signInBucketId, login, request);

		if (oidc.result?.error) {
			throw errorForCode(oidc.result.error, oidc.result.error_description);
		}

		cookie._interaction.set(expiredInteractionCookie(interaction.uid));

		const { deviceCode } = interaction.payload;
		if (!deviceCode) {
			throw new NotFoundError();
		}
		code = await DeviceCode.find(deviceCode, {
			ignoreExpiration: true,
			ignoreSessionBinding: true,
			error: new NotFoundError()
		});

		if (code.isExpired) {
			throw new ExpiredError();
		} else if (code.payload.error || code.payload.accountId) {
			throw new AlreadyUsedError();
		}
		oidc.entity('DeviceCode', code);

		await checkClient(oidc);
		await checkResource(oidc);
		eventBus.emit('interaction.ended', oidc);
		assignClaims(oidc);
		await loadAccount(oidc);
		await loadGrant(oidc);
		const destination = await interactions(oidc);
		await setCookies();

		if (destination) {
			return Response.redirect(destination, 303);
		}

		return await deviceVerificationResponse(oidc);
	} catch (err) {
		let renderErr = err;

		if (restored && !(err instanceof ReRenderError)) {
			const errored =
				code ??
				(interaction.payload.deviceCode
					? await DeviceCode.tryFind(interaction.payload.deviceCode, {
							ignoreExpiration: true,
							ignoreSessionBinding: true
						})
					: undefined);
			// The first outcome wins, and an expired code has already answered `expired_token`.
			if (
				errored &&
				!errored.isExpired &&
				!errored.payload.error &&
				!errored.payload.accountId
			) {
				const { error, error_description: description } = getObjFromError(
					'UNKNOWN',
					err
				);
				Object.assign(errored.payload, {
					error,
					errorDescription:
						description ??
						(error === 'access_denied'
							? 'End-User aborted interaction'
							: undefined)
				});
				await errored.save();
				/*
				 * Filed here, where the fault happened. The device's poll later answers it as a 400 — a stored
				 * outcome the token endpoint is reporting, not a failure of its own — so it is not filed twice.
				 */
				if (error === 'server_error') {
					captureFault({
						surface: 'interaction',
						route,
						method: request.method,
						status: 500,
						errorCode: 'server_error',
						error: err,
						callerAddress: callerAddressOf(request).address,
						headers: request.headers
					});
				}
				renderErr =
					error === 'access_denied'
						? new AbortedError()
						: new UnfinishedError();
			}
		}

		// The page offers the code form again, so it needs a secret the next submission can be checked against.
		const secret = crypto.randomBytes(24).toString('hex');
		oidc.session.payload.state = { secret };
		oidc.session.keep();
		await setCookies();
		return deviceInputPage({
			action,
			secret,
			err: renderErr,
			language: languageOf(interaction)
		});
	}
}

async function createGrant(
	interaction: Interaction,
	signsInto: string,
	refuse: SelectableItem[] = [],
	connected: ReadonlySet<string> = new Set()
) {
	const grantId = interaction.payload.grantId;
	const details: PromptDetails = interaction.payload.prompt?.details ?? {};

	/*
	 * `tryFind`, because the interaction's grantId is a hint and not proof that a grant was stored. The
	 * Interaction constructor copies the id off whatever Grant instance the authorization pipeline put
	 * in the context (lib/models/interaction.ts), and `loadGrant` puts an *unsaved* one there whenever
	 * the account has no grant for this client yet — nothing persists it until the line below. So on a
	 * first consent the id names nothing, and `find` would raise its notFoundError at the instant the
	 * user clicks approve. base_model declares that error as InvalidToken, so the refusal read
	 * `401 invalid token provided` — a message about credentials for what is actually a missing record,
	 * on a request that carries no token at all.
	 *
	 * A grantId that resolves to nothing is the same state as no grantId: there is no prior consent to
	 * extend, so a new grant is established and its id is what the resume pipeline reads back below.
	 */
	const stored = grantId ? await Grant.tryFind(grantId) : undefined;
	const grant =
		stored ??
		// establish a new grant for this account/client
		new Grant({
			accountId: interaction.payload.session?.accountId,
			clientId: clientIdOf(interaction),
			bucketId: signsInto
		});

	if (details.missingOIDCScope) {
		grant.addOIDCScope(details.missingOIDCScope.join(' '));
	}
	if (details.missingOIDCClaims) {
		grant.addOIDCClaims(details.missingOIDCClaims);
	}
	if (details.missingResourceScopes) {
		for (const [indicator, scope] of Object.entries(
			details.missingResourceScopes
		)) {
			grant.addResourceScope(indicator, scope.join(' '));
		}
	}
	// The arm whose absence kept grant.rar permanently empty, and with it the shaping seams' principal
	// input. `details.rar` is the not-yet-granted subset, so this plus what the grant already held is
	// every requested detail.
	if (details.rar) {
		for (const detail of details.rar) {
			// Each member was validated as an object when the request was checked (check_rar.ts).
			if (isPlainObject(detail)) grant.addRar(detail);
		}
	}
	/*
	 * What the person left unticked (specs/093). Added above and refused here, so exactly the ticked rows
	 * remain granted; `details` holds only what was not granted before, so refusing from it never withdraws
	 * an earlier allowance.
	 */
	for (const item of refuse) {
		if (item.resource) {
			grant.rejectResourceScope(item.resource, item.scopes);
			continue;
		}
		if (item.scopes.length) grant.rejectOIDCScope(item.scopes);
		if (item.claims.length) grant.rejectOIDCClaims(item.claims);
	}
	/* The person's accounts at other services: what was ticked allowed, the rest declined (specs/118 R8). */
	recordAnswers(grant, connectedOffersOf(interaction), connected);

	await grant.save();
	// record the consent outcome the resume pipeline (loadExistingGrant) reads back
	interaction.payload.result = {
		...(interaction.payload.result ?? {}),
		consent: { grantId: grant.id }
	};
}

/*
 * The date until which an app keeps access it was given with `offline_access`: the grant's expiry, which
 * every refresh is bounded by and which re-consenting never extends. Formatted here, once, so the server
 * render and the browser show the same string whatever the browser's locale or clock.
 */
function lifetimeDate(exp: number, language: Language): string {
	return formatDate(language, exp * 1000);
}

function requestedAgo(iat: number | undefined, language: Language): string {
	const minutes = iat === undefined ? 0 : Math.floor((epochTime() - iat) / 60);
	if (minutes < 1) return CONSENT_TEXTS[language].warning.justNow;
	return formatMinutesAgo(language, minutes);
}

/*
 * Whether the request named the account it wants, in a way the sign-in enforces: then switching accounts
 * on the consent page can only lead back to a sign-in demanding the first one.
 */
function accountNamedByRequest(params: Record<string, unknown>): boolean {
	if (params.id_token_hint) return true;
	const raw = params.claims;
	let claims: unknown = raw;
	if (typeof raw === 'string') {
		try {
			claims = JSON.parse(raw);
		} catch {
			return false;
		}
	}
	const idToken = isPlainObject(claims)
		? (claims as { id_token?: unknown }).id_token
		: undefined;
	return isPlainObject(idToken) && idToken.sub !== undefined;
}

function asList(value: string | string[] | undefined): string[] {
	if (value === undefined) return [];
	return Array.isArray(value) ? value : [value];
}

/*
 * Declining finishes the interaction rather than throwing out of it. A throw here was rendered to the
 * browser and left the interaction standing, so the client never heard and the same uid could still be
 * resumed into a code; as a result it is consumed and delivered like any other.
 */
function decline(
	interaction: Interaction,
	cookie: OIDCCookies,
	context: { route: string; request: Request }
) {
	interaction.payload.result = {
		...(interaction.payload.result ?? {}),
		error: 'access_denied',
		error_description: 'End-User denied consent'
	};
	return resume(interaction, cookie, context);
}

/* The accounts at other services this interaction's page offered; none in the device flow (specs/118 FR-023). */
function connectedOffersOf(interaction: Interaction): ConnectedOffer[] {
	if (interaction.payload.deviceCode) return [];
	const details: PromptDetails = interaction.payload.prompt?.details ?? {};
	return details.connectedOffers ?? [];
}

/* What the person may leave out on this interaction's page — the same answer the page was drawn from. */
async function choicesFor(interaction: Interaction): Promise<ConsentChoices> {
	const clientId = clientIdOf(interaction);
	const client = clientId ? await Client.tryFind(clientId) : undefined;
	return consentChoices({
		details: interaction.payload.prompt?.details ?? {},
		partial: client?.['consent.partial'] === true,
		device: !!interaction.payload.deviceCode
	});
}

/*
 * An "Allow" that would leave the application with nothing: nothing for signing in was asked, nothing was
 * ticked, no authorization details ride along, and nothing allowed before covers this request. Answered as
 * the refusal it amounts to, without recording refusals the person expressed only by ticking nothing.
 */
async function allowsNothing(
	interaction: Interaction,
	choices: ConsentChoices,
	ticked: string[]
): Promise<boolean> {
	if (
		ticked.length ||
		choices.rar.length ||
		choices.fixed.scopes.length ||
		choices.fixed.claims.length ||
		Object.keys(choices.fixed.resourceScopes).length
	) {
		return false;
	}
	const existing = interaction.payload.grantId
		? await Grant.tryFind(interaction.payload.grantId)
		: undefined;
	if (!existing) return true;
	const params = (interaction.payload.params ?? {}) as Record<string, unknown>;
	const scopes = (typeof params.scope === 'string' ? params.scope : '')
		.split(' ')
		.filter(Boolean);
	return (
		!existing.getOIDCScopeFiltered(scopes) &&
		asList(params.resource as string | string[] | undefined).every(
			(resource) => !existing.getResourceScopeFiltered(resource, scopes)
		)
	);
}

/*
 * Everything the consent page shows, gathered from the interaction, the client, the bucket being signed
 * into, the person and their existing grant. The decisions about what to say are buildConsentView's; this
 * only reads. The application's colour comes back beside the view rather than in it: it is the page's theme,
 * decided with the other pages of the sign-in (specs/106), not something the page says.
 */
async function consentViewFor(
	uid: string,
	interaction: Interaction,
	signsInto: string
): Promise<{ view: ConsentView; accent?: PaintedAccent }> {
	const clientId = clientIdOf(interaction) ?? '';
	const client = clientId ? await Client.tryFind(clientId) : undefined;
	const params = (interaction.payload.params ?? {}) as Record<string, unknown>;
	const details: PromptDetails = interaction.payload.prompt?.details ?? {};

	const bucket = await getBucketStore().find(signsInto);
	const service = {
		...(bucket?.displayName ? { displayName: bucket.displayName } : {}),
		host: new URL(issuerFor(bucket ?? (await issuingBucket(signsInto)))).host
	};

	const accountId = interaction.payload.session?.accountId ?? '';
	const user = accountId ? await getUserStore(signsInto).find(accountId) : null;
	const profile = user ? profileClaims(user) : {};
	// `groups` is never read from stored claims (lib/addon/account.ts says why); membership decides it.
	const { groups: _groups, ...storedClaims } = user?.claims ?? {};
	const userClaims: Record<string, unknown> = user
		? { ...storedClaims, ...profile, email: user.email }
		: {};

	const branding = await brandingFor(client, bucket, interaction);
	const { tier } = branding;
	// Read only where it could be shown: no other app's logo ever reaches the page (specs/094, specs/106).
	const logo = branding.showsBranding ? await readLogo(clientId) : undefined;
	/*
	 * A client nobody registered here and that did not come through dynamic registration was resolved from
	 * its metadata document, so its client_id is a URL whose host the document proved control of.
	 */
	const documentHost =
		client &&
		tier === 'self-registered' &&
		!client.registeredDynamically &&
		!(await adapter('Client').find(clientId))
			? URL.parse(clientId)?.hostname
			: undefined;

	const existing = interaction.payload.grantId
		? await Grant.tryFind(interaction.payload.grantId)
		: undefined;
	const granted: GrantedSoFar | undefined = existing
		? {
				oidcScopes: existing.getOIDCScope().split(' ').filter(Boolean),
				oidcClaims: existing.getOIDCClaims(),
				resourceScopes: Object.fromEntries(
					Object.keys(existing.payload.resources ?? {}).map((indicator) => [
						indicator,
						existing.getResourceScope(indicator).split(' ').filter(Boolean)
					])
				),
				rar: existing.payload.rar ?? []
			}
		: undefined;
	const refused: GrantedSoFar | undefined = existing?.payload.rejected
		? {
				oidcScopes: existing.getRejectedOIDCScope().split(' ').filter(Boolean),
				oidcClaims: existing.getRejectedOIDCClaims(),
				resourceScopes: Object.fromEntries(
					Object.keys(existing.payload.rejected.resources ?? {}).map(
						(indicator) => [
							indicator,
							existing
								.getRejectedResourceScope(indicator)
								.split(' ')
								.filter(Boolean)
						]
					)
				),
				rar: []
			}
		: undefined;

	const addressed = await addressedBucketOf(interaction);
	const indicators = new Set([
		...Object.keys(details.missingResourceScopes ?? {}),
		...Object.keys(granted?.resourceScopes ?? {})
	]);
	const resources: Record<string, DeclaredResourceFacts> = {};
	for (const indicator of indicators) {
		const declared = await findDeclaredResource(
			indicator,
			namespaceOf(addressed)
		);
		if (declared) {
			resources[indicator] = {
				name: declared.name,
				...(declared.scopeDescriptions
					? { scopeDescriptions: declared.scopeDescriptions }
					: {})
			};
		}
	}

	/*
	 * Long-lived access is mentioned only when a refresh token will really be issued. `offline_access`
	 * survives on the stored request only where the request may have it (check_scope.ts), and the token
	 * endpoint issues one only to a client allowed refresh tokens while the instance supports the scope —
	 * the default refresh-token rule (lib/addon/tokens.ts). A deployment that overrides that rule is not
	 * second-guessed here.
	 */
	const requestedScopes = new Set(
		(typeof params.scope === 'string' ? params.scope : '')
			.split(' ')
			.filter(Boolean)
	);
	const refreshIssued =
		requestedScopes.has('offline_access') &&
		configuration.scopes.has('offline_access') &&
		!!client &&
		grantTypeAllowed(client, 'refresh_token');
	const lang = languageOf(interaction);
	const policy = refreshLifetimePolicy();
	const browserCapped = refreshIssued
		? await isBrowserSpaCapped({
				client,
				isSenderConstrained: Boolean(
					client.dpopBoundAccessTokens ||
					client.tlsClientCertificateBoundAccessTokens
				),
				resource: params.resource as string | string[] | undefined
			})
		: false;
	const maxExpiry = existing
		? browserCapped
			? (existing.payload.exp ?? epochTime() + policy.browserMaxTtlSeconds)
			: grantOriginOf(existing) + policy.maxTtlSeconds
		: epochTime() +
			(browserCapped
				? Math.min(policy.idleTtlSeconds, policy.browserMaxTtlSeconds)
				: policy.maxTtlSeconds);
	const keepsAccessUntil = refreshIssued
		? lifetimeDate(maxExpiry, lang)
		: undefined;
	const offlineLifetime =
		refreshIssued && keepsAccessUntil
			? browserCapped
				? { kind: 'fixed' as const, until: keepsAccessUntil }
				: {
						kind: 'sliding' as const,
						idleDuration: formatDuration(lang, policy.idleTtlSeconds),
						maxUntil: keepsAccessUntil
					}
			: undefined;

	let device: ConsentView['device'];
	if (interaction.payload.deviceCode) {
		const code = await DeviceCode.tryFind(interaction.payload.deviceCode, {
			ignoreExpiration: true,
			ignoreSessionBinding: true
		});
		if (code?.payload.userCode) {
			device = {
				userCode: denormalize(
					code.payload.userCode,
					ApplicationConfig['deviceFlow.mask']
				),
				requestedAgo: requestedAgo(code.payload.iat, languageOf(interaction))
			};
		}
	}

	/*
	 * Recognised by the resource the token will be minted for, not by what the prompt found missing: the
	 * administrative MCP's only scope is `openid`, so once that is granted it vanishes from the details,
	 * and a second agent asking for the same power would be shown nothing at all.
	 */
	const adminResource = asList(
		params.resource as string | string[] | undefined
	).find(isMcpResource);

	// The view builder reads no configuration, so the type → label map is resolved here and handed in.
	const rarLabels = Object.fromEntries(
		Object.entries(ApplicationConfig['richAuthorizationRequests.types']).map(
			([type, descriptor]) => [type, descriptor.label]
		)
	);

	const view = buildConsentView({
		uid,
		logoSrc: versionedAsset('logo.svg'),
		service,
		client: {
			id: clientId,
			...(client?.clientName ? { name: client.clientName } : {}),
			tier,
			...(documentHost ? { documentHost } : {}),
			...(client?.redirectUris.length &&
			client.redirectUris.every(isLoopbackRedirect)
				? { loopbackOnly: true }
				: {}),
			...(logo ? { logo } : {}),
			...(client?.policyUri ? { policyUri: client.policyUri } : {}),
			...(client?.tosUri ? { tosUri: client.tosUri } : {}),
			redirectUris: client?.redirectUris ?? []
		},
		redirectUri: redirectUriOf(interaction),
		account: {
			id: accountId,
			...(user?.email ? { email: user.email } : {}),
			...(profile.name ? { name: profile.name } : {}),
			...(user?.userName ? { login: user.userName } : {})
		},
		userClaims,
		details,
		...(granted ? { granted } : {}),
		resources,
		scopeDescriptions: ApplicationConfig['consent.scopeDescriptions'],
		rarLabels,
		...(adminResource ? { adminResource } : {}),
		...(keepsAccessUntil ? { keepsAccessUntil } : {}),
		...(offlineLifetime ? { offlineLifetime } : {}),
		canSwitchAccount: !accountNamedByRequest(params),
		...(device ? { device } : {}),
		...(client?.['consent.partial'] ? { partial: true } : {}),
		...(refused ? { refused } : {}),
		/* The administrators' bucket has no connected-applications page (specs/095), so nothing to point at. */
		...(signsInto === ADMIN_BUCKET_ID
			? {}
			: {
					revokeHref: accountPageUrl(bucket ?? (await issuingBucket(signsInto)))
				})
	});
	return { view, ...(branding.accent ? { accent: branding.accent } : {}) };
}

// Whether the authorization request asked for the account-creation page (`prompt=create`).
function createRequested(interaction: Interaction): boolean {
	return (
		interaction.payload.prompt?.reasons.includes(CREATE_PROMPT_REASON) ?? false
	);
}

/*
 * The password-only doors of a federated-only bucket.
 *
 * Returned as a page rather than checked inline at five call sites, so "closed means closed everywhere" is
 * one function. Each caller invokes it **before** any other check — including registration's deliberately
 * non-committal handling of an address that already exists: with the door shut there is nothing to be
 * non-committal about, and the refusal reveals a bucket setting rather than anything about an account.
 * Registration's GET first sends a `prompt=create` request to the sign-in page instead, which reveals no
 * more than this page would.
 */
/*
 * Takes the interaction rather than the client id so the bucket is resolved the way the sign-in resolves
 * it — with the resource the request names. Resolved from the client alone it was the default bucket for
 * a client that belongs to no bucket, so a federated-only bucket reached through a declared resource had its password,
 * reset and registration doors judged by the default bucket's policy and left open.
 */
/*
 * The login page's options for an address the attacker list refuses: the password form and its links go, the other
 * ways to sign in stay, and the refusal carries the person's own support line (specs/125 contracts/sign-in.md).
 */
function listRefusalOf(guessing: GuessingAtDoor):
	| {
			passwordLogin: false;
			listRefusal: { line: string; disputeUrl: string | null };
	  }
	| Record<string, never> {
	if (guessing.decision !== 'refuse' || guessing.shown === null) return {};
	return {
		passwordLogin: false,
		listRefusal: {
			line: refusalLine(guessing.shown),
			disputeUrl: guessing.dispute
		}
	};
}

/*
 * The passkey offer of one render of the sign-in page (specs/139 research R7), for every render: the GET, each
 * refusal of either door, the attacker list's refusal and the unconfirmed-address page. Each render writes a fresh
 * challenge, so a page re-rendered after a refusal can be answered with a passkey at once. `passwordForm` is whether
 * this render has a password form, whose "Remember me" the passkey sign-in then follows.
 */
async function passkeyOfferOf(
	interaction: Interaction,
	bucketId: string,
	passwordForm: boolean
): Promise<{ passkey: PasskeyOffer } | Record<string, never>> {
	const bucket = await getBucketStore().find(bucketId);
	const offer = bucket
		? await offerFor(interaction, bucket, { remember: passwordForm })
		: undefined;
	return offer ? { passkey: offer } : {};
}

/*
 * The sign-in page as the GET renders it, and as the passkey door re-renders it after a refusal: the project's ways to
 * sign in, the attacker list's refusal for an address it refuses here (specs/125; nothing is counted on a page view,
 * only an attempt is an attempt), and the passkey offer unless `passkeys` is false.
 *
 * The bucket is resolved on the GET as well as the POST, exactly as the registration route already does: what this
 * page offers — a password form, provider buttons, or only the latter — is a property of the bucket, and a page that
 * offered what the POST would refuse is a dead end dressed as an invitation.
 */
async function signInPage(
	uid: string,
	interaction: Interaction,
	signsInto: string,
	request: Request,
	shown: {
		look?: Awaited<ReturnType<typeof signInLook>>;
		notice?: string;
		providersOpen?: boolean;
		errorMessage?: string;
		status?: number;
		passkeys?: boolean;
		unknownPasskey?: UnknownPasskey;
	} = {}
): Promise<Response> {
	const options = await loginOptionsForBucket(signsInto);
	const guessing = guessingAtDoor(
		request,
		await getBucketStore().find(signsInto)
	);
	const page = { ...options, ...listRefusalOf(guessing) };
	return loginServer(uid, {
		notice: shown.notice,
		errorMessage: shown.errorMessage,
		status: shown.status,
		providersOpen: shown.providersOpen,
		// Only once this sign-in has proved the password of an unverified account (see the resend route).
		verificationResend: interaction.payload.pendingVerification !== undefined,
		handOffTo: redirectUriOf(interaction),
		language: languageOf(interaction),
		switcher: switcherOf(interaction, 'login'),
		...(shown.look ?? (await signInLook(interaction, signsInto))),
		...page,
		...(shown.passkeys === false
			? {}
			: await passkeyOfferOf(interaction, signsInto, page.passwordLogin)),
		...(shown.unknownPasskey ? { unknownPasskey: shown.unknownPasskey } : {})
	});
}

async function passwordDoorClosed(
	interaction: Interaction,
	uid: string
): Promise<Response | undefined> {
	const bucket = await getBucketStore().find(
		await resolveBucketForRequest(
			clientIdOf(interaction),
			resourceOf(interaction),
			await addressedBucketOf(interaction)
		)
	);
	// `=== false` exactly: absent means available, which is what a bucket predating the field must get.
	return bucket?.passwordLogin === false
		? passwordLoginClosedPage(uid, languageOf(interaction))
		: undefined;
}

/*
 * A correct password for an account that has not proven its address. It is told what happened and sent
 * what it needs, rather than pointed at an inbox: an account that existed before its bucket required
 * verification was never sent anything, and "check your inbox" was a dead end for it.
 *
 * Reachable only after the password was proven, so naming the address and saying a message went to it
 * reveals nothing an attacker did not already have.
 */
async function unverifiedAtSignIn(
	uid: string,
	interaction: Interaction,
	user: Pick<User, '_id' | 'email'>,
	bucket: UserBucket,
	loginOptions: LoginOptions
): Promise<Response> {
	const sent = await sendOnDemand(user, bucket, {
		reuseOutstanding: true,
		language: languageOf(interaction)
	});
	if (
		(sent.outcome === 'sent' || sent.outcome === 'outstanding') &&
		sent.method === 'code'
	) {
		return Response.redirect(
			`/verify-email/code?ref=${encodeURIComponent(sent.id)}`,
			303
		);
	}
	/*
	 * Remembered so the page can offer "send the link again" — for the person whose letter went astray
	 * while the link it carried is still valid, who otherwise could only wait for it to expire.
	 */
	interaction.payload.pendingVerification = {
		accountId: user._id,
		bucketId: bucket._id
	};
	await interaction.persist();
	const T = SIGN_IN_TEXTS[languageOf(interaction)].errors;
	const errorMessage =
		sent.outcome === 'sent'
			? text(T.verificationSent, { email: user.email })
			: sent.outcome === 'outstanding'
				? text(T.verificationOutstanding, { email: user.email })
				: sent.outcome === 'rate_limited'
					? T.verificationRecent
					: T.verificationUnsent;
	return loginServer(uid, {
		errorMessage,
		verificationResend: true,
		handOffTo: redirectUriOf(interaction),
		language: languageOf(interaction),
		switcher: switcherOf(interaction, 'login'),
		...(await signInLook(interaction, bucket._id)),
		...loginOptions,
		...(await passkeyOfferOf(
			interaction,
			bucket._id,
			loginOptions.passwordLogin
		))
	});
}

/*
 * The gates an account passes at every door that proves who someone is, after the proof (specs/139 research R9):
 * the password door and the passkey door call this one function, so neither can drift from the other in what it lets
 * through or in what the person's activity records. First whether the account may sign in at all (a lock, a
 * deactivation), then the confirmed address where the project requires one, which re-mails the link and answers the
 * page that says so. Answers the refusal, or undefined when the account may go on.
 *
 * Each door brings its own words for the first refusal (`refuse`): the password door's is the one sentence an unknown
 * address and a wrong password share, which must not change; the passkey door's never mentions a password.
 */
/*
 * What follows a proved credential of the "something you know" kind (specs/141 research R2): a password, or a
 * conditional passkey, which is no more than the password it was made after. A person who holds a code, or a project
 * that requires one, is asked for it, and nothing is established before it arrives; otherwise the sign-in completes
 * with the method's own context. The password door may carry the offer of a passkey on (research R3).
 */
async function dispatchAdaptiveFactor(
	interaction: Interaction,
	input: {
		bucket: UserBucket;
		user: User;
		signals: AdaptiveSignal[];
		fromSsoSession: boolean;
		baseMethod: 'password' | 'passkey_conditional';
		remember: boolean;
		offer: boolean;
		cookie: OIDCCookies;
		route: string;
		request: Request;
	}
): Promise<Response | null> {
	const { bucket, user, signals } = input;
	const chosen = await chooseStepUpFactor(bucket, user);
	if (chosen.kind === 'fail_open') {
		console.warn('adaptive mfa failed open: mail delivery not configured', {
			bucketId: bucket._id
		});
		return null;
	}
	if (chosen.kind === 'verify_email') {
		const options = await loginOptionsForBucket(bucket._id);
		return unverifiedAtSignIn(
			interaction.uid,
			interaction,
			user,
			bucket,
			options
		);
	}
	interaction.payload.adaptiveStepUp = {
		accountId: user._id,
		bucketId: bucket._id,
		signals: [...signals].slice(0, 7),
		fromSsoSession: input.fromSsoSession,
		baseMethod: input.baseMethod
	};
	if (chosen.kind === 'passkey') {
		if (chosen.hasTotp) {
			interaction.payload.secondFactor = {
				accountId: user._id,
				transient: !input.remember,
				attempts: 0,
				...(input.baseMethod === 'passkey_conditional'
					? { passkey: true as const }
					: {}),
				...(input.offer ? { offer: true as const } : {})
			};
		}
		await interaction.persist();
		return Response.redirect(
			buildUIPath(interaction.uid, 'step-up-passkey'),
			303
		);
	}
	if (chosen.kind === 'totp' || chosen.kind === 'totp_enroll') {
		interaction.payload.secondFactor = {
			accountId: user._id,
			transient: !input.remember,
			attempts: 0,
			...(input.baseMethod === 'passkey_conditional'
				? { passkey: true as const }
				: {}),
			...(input.offer ? { offer: true as const } : {})
		};
		await interaction.persist();
		return Response.redirect(
			buildUIPath(
				interaction.uid,
				chosen.kind === 'totp' ? 'totp' : 'totp/enroll'
			),
			303
		);
	}
	const issued = await issueEmailOtpChallenge({
		accountId: user._id,
		bucketId: bucket._id,
		interactionUid: interaction.uid,
		signals
	});
	await sendAdaptiveEmailOtpEmail({
		email: user.email,
		appName: shownNameOf(bucket),
		code: issued.code,
		language: emailLanguage(user, languageOf(interaction))
	});
	noteSecurityAdaptiveEmailOtp(bucket._id);
	interaction.payload.adaptiveStepUp = {
		...interaction.payload.adaptiveStepUp,
		emailOtpId: issued.id
	};
	await interaction.persist();
	return Response.redirect(buildUIPath(interaction.uid, 'email-otp'), 303);
}

async function afterKnowledge(
	interaction: Interaction,
	input: {
		user: User;
		bucketId: string;
		totpRequired: boolean;
		remember: boolean;
		method: 'password' | 'passkey_conditional';
		offer: boolean;
		cookie: OIDCCookies;
		route: string;
		request: Request;
	}
): Promise<Response> {
	const { user, bucketId, method } = input;
	/*
	 * Adaptive MFA evaluation runs strictly after credential proof and BEFORE the existing `user.totp`
	 * branch (specs/155), so TOTP-enrolled users also receive accurate counters and the `passkey > totp` ladder.
	 */
	const adaptiveBucket = await getBucketStore().find(bucketId);
	if (adaptiveBucket) {
		const decision = await evaluateAdaptiveMfa({
			bucket: adaptiveBucket,
			accountId: user._id,
			request: input.request,
			fromSsoSession: false
		});
		if (decision.action === 'count') {
			noteSecurityAdaptiveCounted(bucketId, decision.signals);
			noteAdaptiveStepUp({
				bucketId,
				accountId: user._id,
				clientId: clientIdOf(interaction),
				outcome: 'counted',
				signals: decision.signals,
				request: input.request
			});
		} else if (decision.action === 'step_up') {
			noteSecurityAdaptiveChallenged(bucketId, decision.signals);
			const routed = await dispatchAdaptiveFactor(interaction, {
				bucket: adaptiveBucket,
				user,
				signals: decision.signals,
				fromSsoSession: false,
				baseMethod: method,
				remember: input.remember,
				offer: input.offer,
				cookie: input.cookie,
				route: input.route,
				request: input.request
			});
			if (routed) return routed;
		}
	}
	/*
	 * A person who set up an authenticator is asked for it at every password sign-in, whatever the project
	 * requires (specs/126 research R1): a factor that is not asked for protects nothing, and makes them believe
	 * it does. It is also what lets a request for a multi-factor sign-in be met for them, through this ordinary
	 * sign-in. Without one, only a project that requires a factor leads on, to setting one up.
	 *
	 * Last, after every refusal the door made. The order is the point: an inactive or unverified account is turned
	 * away exactly as it was, so the second factor never becomes the step at which an account reveals that it exists.
	 */
	if (input.totpRequired || user.totp !== undefined) {
		/*
		 * `result` is deliberately NOT written here. That is the whole of "a correct password
		 * alone establishes nothing": no session is created, no token is issued, and the
		 * authorization request stays where it is until a code arrives.
		 */
		interaction.payload.secondFactor = {
			accountId: user._id,
			/*
			 * An unchecked checkbox submits nothing, so an absent field is the decline. `transient`
			 * is the negative of what the control says, which is the trap this expression fell into:
			 * it read `=== 'on'`, marking a sign-in the end user asked to keep as one to discard.
			 */
			transient: !input.remember,
			attempts: 0,
			...(method === 'passkey_conditional' ? { passkey: true as const } : {}),
			...(input.offer ? { offer: true as const } : {})
		};
		await interaction.persist();
		/*
		 * A redirect rather than a render, and that is forced rather than stylistic:
		 * loginClient.tsx reads the page name out of window.location.pathname, so a code page
		 * served at the login path hydrates into an empty root. The federated decline path
		 * redirects for the same reason.
		 */
		return Response.redirect(
			buildUIPath(interaction.uid, user.totp ? 'totp' : 'totp/enroll'),
			303
		);
	}

	interaction.payload.result = {
		login: {
			accountId: user._id,
			transient: !input.remember,
			/*
			 * The context this sign-in satisfied: the method alone, because a bucket that demands a second factor,
			 * and a person who holds one, never reach here; they stage `secondFactor` above, and the context is
			 * decided once the code is verified.
			 */
			amr: [...AMR_FOR_METHOD[method]],
			acr: configuration.acrMap[DISTINCTION_FOR_METHOD[method]],
			...(input.offer ? { passkeyOffer: 'conditional' as const } : {})
		}
	};
	await settlePendingLink(interaction.payload, bucketId);
	return resume(interaction, input.cookie, {
		route: input.route,
		request: input.request
	});
}

/*
 * Whether a password sign-in may lead to the passkey offer or campaign prompt (specs/141 research R3, specs/145 US4):
 * under the `passkeyRequired` campaign every password sign-in (even on an unsupported device, so the person sees the
 * unsupported-device message without burning a skip) reaches the prompt; under the voluntary offer only a remembered
 * sign-in on a passkey-capable device does. Never on the account page's own sign-in, which has its own "Add a passkey".
 */
function offersPasskey(
	interaction: Interaction,
	bucketId: string,
	body: { remember?: string; passkeyDevice?: string },
	passkeyRequired = false
): boolean {
	if (clientIdOf(interaction) === accountPageClientId(bucketId)) return false;
	if (passkeyRequired) return true;
	return body.passkeyDevice === '1' && body.remember === 'on';
}

async function accountGates(input: {
	uid: string;
	interaction: Interaction;
	user: User;
	bucketId: string;
	loginOptions: LoginOptions;
	request: Request;
	refuse: () => Response | Promise<Response>;
	/* The passkey door's refusals are recorded as its own, so the record says what the person was shown there. */
	method?: 'passkey';
}): Promise<Response | undefined> {
	const { uid, interaction, user, bucketId, loginOptions, request } = input;
	const door = input.method === undefined ? {} : { method: input.method };
	if (!canSignIn(user)) {
		noteSignInRefused({
			bucketId,
			accountId: user._id,
			reason: user.lockedLocally ? 'locked' : 'deactivated',
			clientId: clientIdOf(interaction),
			request,
			...door
		});
		return input.refuse();
	}
	const loginBucket = await getBucketStore().find(bucketId);
	/*
	 * The administrators' bucket is gated like any other. Its lockout guard sits at the setting — the requirement
	 * cannot be turned on without mail delivery, or by an administrator whose own address is unproven — so the door
	 * has no exception to make.
	 */
	if (loginBucket?.emailVerificationRequired === true && !user.verified) {
		noteSignInRefused({
			bucketId,
			accountId: user._id,
			reason: 'email_unverified',
			clientId: clientIdOf(interaction),
			request,
			...door
		});
		return unverifiedAtSignIn(
			uid,
			interaction,
			user,
			loginBucket,
			loginOptions
		);
	}
	return undefined;
}

/* The client that began an interaction — the only trustworthy route to a bucket. */
/*
 * Why the login page appears to a person who is already signed in (specs/124 FR-022): an app behind the proxy asked
 * for a recent sign-in to open a page. Named by the app's host, taken from the callback the sign-in returns to.
 */
function freshSignInNotice(interaction: Interaction): string | undefined {
	const host = proxyHostOf(interaction);
	if (host === undefined) return undefined;
	const params = (interaction.payload.params ?? {}) as Record<string, unknown>;
	const reasons = interaction.payload.prompt?.reasons ?? [];
	/* The path also asks for a passkey (specs/143) or a code (specs/128): one notice says both. */
	const acrValues =
		typeof params.acr_values === 'string' ? params.acr_values.split(' ') : [];
	const asksForPasskey = acrValues.includes(
		configuration.acrMap.phishing_resistant
	);
	const asksForCode = acrValues.includes(configuration.acrMap.multi_factor);
	const fresh = params.max_age !== undefined && reasons.includes('max_age');
	if (
		!fresh &&
		!(asksForPasskey && reasons.includes('app_passkey')) &&
		!(asksForCode && reasons.includes('second_factor'))
	) {
		return undefined;
	}
	const T = SIGN_IN_TEXTS[languageOf(interaction)].notices;
	return text(
		asksForPasskey
			? T.freshSignInPasskey
			: asksForCode
				? T.freshSignInCode
				: T.freshSignIn,
		{ host }
	);
}

/*
 * The host of the app behind the proxy an interaction signs in to, taken from the callback the sign-in returns to;
 * undefined for any other client. It is what the person typed, and the project declared it.
 */
function proxyHostOf(interaction: Interaction): string | undefined {
	if (!isBehindProxyClient(clientIdOf(interaction))) return undefined;
	const params = (interaction.payload.params ?? {}) as Record<string, unknown>;
	try {
		return new URL(String(params.redirect_uri)).host;
	} catch {
		return undefined;
	}
}

/*
 * The look of a page that names the app a sign-in is for (the refusal page, the set-up that continues it): an app behind
 * the proxy is named by its host, as the proxy's own pages name it (specs/128 research R7).
 */
/*
 * The offer this interaction stands at (specs/141): its prompt, the project and the person the session signed in, and
 * the holder of that browser session, which a ceremony and a conditional passkey's confirmation are bound to.
 */
async function offerAt(interaction: Interaction): Promise<
	| {
			kind: OfferKind;
			mode: 'offer' | 'campaign';
			bucket: UserBucket;
			user: User;
			holder: string;
	  }
	| undefined
> {
	const prompt = interaction.payload.prompt;
	const kind = prompt?.details.kind;
	const mode = prompt?.details.mode === 'campaign' ? 'campaign' : 'offer';
	const session = interaction.payload.session;
	if (
		prompt?.name !== 'passkey-offer' ||
		(kind !== 'full' && kind !== 'conditional') ||
		!session?.uid
	) {
		return undefined;
	}
	const bucketId = await resolveBucketForRequest(
		clientIdOf(interaction),
		resourceOf(interaction),
		await addressedBucketOf(interaction)
	);
	const bucket = await getBucketStore().find(bucketId);
	const user = bucket
		? await getUserStore(bucketId).find(session.accountId)
		: null;
	if (!bucket || !user) return undefined;
	return { kind, mode, bucket, user, holder: holderOfSession(session.uid) };
}

async function offerPage(
	interaction: Interaction,
	offer: NonNullable<Awaited<ReturnType<typeof offerAt>>>,
	shown: {
		askNever?: boolean;
		refused?: 'failed' | 'exists';
		created?: { conditional: boolean };
	}
): Promise<Response> {
	const look = await lookNamingApp(interaction, offer.bucket._id);
	const common = {
		handOffTo: redirectUriOf(interaction),
		language: languageOf(interaction),
		...look
	};
	if (shown.created) {
		return passkeyOfferServer(
			{
				uid: interaction.uid,
				state: 'created',
				email: offer.user.email,
				conditional: shown.created.conditional
			},
			common
		);
	}
	const campaign =
		offer.mode === 'campaign'
			? (() => {
					const skips = campaignSkipState(offer.user);
					return {
						canSkip: skips.canSkip,
						skipsLeft: skips.skipsLeft,
						maxSkips: skips.maxSkips,
						...(offer.user.verified ? {} : { unverified: true })
					};
				})()
			: undefined;
	const options =
		campaign?.unverified === true
			? undefined
			: await prepareOffer(
					offer.bucket,
					offer.user,
					offer.holder,
					offer.kind,
					interaction.uid
				);
	return passkeyOfferServer(
		{
			uid: interaction.uid,
			state: 'offer',
			email: offer.user.email,
			...(options ? { options } : {}),
			silent: offer.kind === 'full',
			askNever: offer.mode === 'offer' && shown.askNever === true,
			...(campaign ? { campaign } : {}),
			...(shown.refused ? { refused: shown.refused } : {})
		},
		{ ...common, ...(shown.refused ? { status: 400 } : {}) }
	);
}

async function lookNamingApp(
	interaction: Interaction,
	bucketId: string
): Promise<Awaited<ReturnType<typeof signInLook>>> {
	const look = await signInLook(interaction, bucketId);
	const host = proxyHostOf(interaction);
	return host === undefined
		? look
		: { ...look, face: { ...look.face, app: { name: host } } };
}

/*
 * Why the login page appears to a person who may already be signed in (specs/127): the application requires a code
 * from an authenticator app, and this sign-in has none yet. Named only where the page may name the app at all.
 */
function codeAskedNotice(
	interaction: Interaction,
	face: SignInFace
): string | undefined {
	const reasons = interaction.payload.prompt?.reasons ?? [];
	if (!reasons.includes('second_factor')) return undefined;
	/* A path behind the proxy says it in its own notice (freshSignInNotice). */
	if (proxyHostOf(interaction) !== undefined) return undefined;
	const T = SIGN_IN_TEXTS[languageOf(interaction)].notices;
	return face.app
		? text(T.codeAskedByApp, { app: face.app.name })
		: T.codeAsked;
}

/*
 * An interaction that stopped because the application (specs/127) or a requested API (specs/130) requires a code this
 * sign-in did not give.
 */
function refusalOf(interaction: Interaction): boolean {
	return asksForCode(interaction.payload.prompt?.reasons ?? []);
}

/*
 * The API a sign-in is asked a code or a recent sign-in for (specs/130 research R14), by the name its project declared
 * it under: the project stands behind it, so the page may name it. Undefined when no API asked, or it is gone.
 */
async function apiAsking(
	interaction: Interaction
): Promise<string | undefined> {
	const api = interaction.payload.prompt?.details.api;
	const bucketId = interaction.payload.bucketId;
	if (typeof api !== 'string' || bucketId === undefined) return undefined;
	const bucket = await getBucketStore().find(bucketId);
	if (!bucket) return undefined;
	return (await findDeclaredResource(api, namespaceOf(bucket)))?.name;
}

/* Whether the application's requirement of a passkey (specs/142) is what stopped this sign-in. */
function appRequiresPasskey(interaction: Interaction): boolean {
	return (interaction.payload.prompt?.reasons ?? []).includes('app_passkey');
}

/* Whether the application or a requested API requires a passkey (specs/142, specs/143). */
function requiresPasskey(interaction: Interaction): boolean {
	const reasons = interaction.payload.prompt?.reasons ?? [];
	return (
		reasons.includes('app_passkey') || reasons.includes('resource_passkey')
	);
}

/*
 * What the page for an application requiring a passkey offers (specs/142 research R8): the one step that gets the person
 * in from where they stand. A device flow never can (research R4). A full passkey for the project's current site is
 * signed in with; a conditional one is confirmed first; someone who signed in with a password may create one where the
 * offer's safety conditions hold; anyone else is told to ask.
 */
async function passkeyRefusalVariant(
	interaction: Interaction,
	{ bucket, user, session }: RefusedSignIn
): Promise<PasskeyRequiredVariant> {
	if (interaction.payload.deviceCode) return 'device';
	if (!bucket || !passkeysAccepted(bucket)) return 'passkeyAsk';
	const { rpId } = relyingPartyOf(bucket);
	const held = (await getPasskeyStore().listOf(bucket._id, user._id)).filter(
		(passkey) => passkey.rpId === rpId && passkey.copiedAt === undefined
	);
	if (
		held.some(
			(passkey) => passkey.conditional !== true && !isRecoveryCapped(passkey)
		)
	) {
		return 'passkeySignIn';
	}
	if (held.length > 0) return 'passkeyConfirm';
	if (!(session.payload.amr ?? []).includes('pwd')) return 'passkeyAsk';
	return (await mayCreateAfterSignIn(bucket, user))
		? 'passkeyCreate'
		: 'passkeyAsk';
}

/* A passkey made on that page is full after a password and a code, conditional after a password alone (specs/141). */
function creationKindOf(session: Session): OfferKind {
	return (session.payload.amr ?? []).includes('otp') ? 'full' : 'conditional';
}

/* The page for an application requiring a passkey, with a fresh creation ceremony where creating is the step. */
async function passkeyRequiredPage(
	interaction: Interaction,
	refused: RefusedSignIn,
	bucketId: string,
	shown: {
		created?: 'full' | 'conditional';
		refused?: 'failed' | 'exists';
	} = {}
): Promise<Response> {
	const variant = await passkeyRefusalVariant(interaction, refused);
	const holder = interaction.payload.session?.uid;
	const options =
		variant === 'passkeyCreate' && refused.bucket && holder
			? await prepareOffer(
					refused.bucket,
					refused.user,
					holderOfSession(holder),
					creationKindOf(refused.session),
					interaction.uid
				)
			: undefined;
	const api = appRequiresPasskey(interaction)
		? undefined
		: await apiAsking(interaction);
	return passkeyRequiredServer(
		{
			uid: interaction.uid,
			variant,
			email: refused.user.email,
			...(api ? { api } : {}),
			...(options ? { options } : {}),
			...(shown.created ? { created: shown.created } : {}),
			...(shown.refused ? { refused: shown.refused } : {})
		},
		{
			handOffTo: redirectUriOf(interaction),
			language: languageOf(interaction),
			switcher: switcherOf(interaction, CODE_REQUIRED_PAGE),
			...(await lookNamingApp(interaction, bucketId))
		}
	);
}

/* Whether the application itself requires the code (specs/127), as against only a requested API (specs/130). */
function appRequiresCode(interaction: Interaction): boolean {
	return (interaction.payload.prompt?.reasons ?? []).includes('second_factor');
}

/*
 * The API the refusal page names, when only an API asks for the code: an application's own requirement is its own
 * page's subject (specs/127), whatever an API also asks.
 */
async function apiRefusing(
	interaction: Interaction
): Promise<{ api: string } | Record<string, never>> {
	if (appRequiresCode(interaction)) return {};
	const api = await apiAsking(interaction);
	return api === undefined ? {} : { api };
}

/* "every day", "every 7 days", "every 12 hours", in the page's language, about the API that asks. */
function apiSignInEveryNotice(
	language: Language,
	api: string,
	seconds: number
): string {
	const T = SIGN_IN_TEXTS[language].apiNotices;
	const hours = Math.max(1, Math.round(seconds / 3600));
	if (hours % 24 === 0) {
		const days = hours / 24;
		return days === 1
			? text(T.everyDay, { api })
			: text(plural(T.everyDays, days, language), { api, count: days });
	}
	return hours === 1
		? text(T.everyHour, { api })
		: text(plural(T.everyHours, hours, language), { api, count: hours });
}

/*
 * Why the login page appears for an API (specs/130): it asks for a code, or for a sign-in every so often. The only
 * explanation a person gets in the middle of a conversation with an agent, which will not tell them.
 */
function apiNotice(
	interaction: Interaction,
	api: string | undefined
): string | undefined {
	if (api === undefined) return undefined;
	const reasons = interaction.payload.prompt?.reasons ?? [];
	const language = languageOf(interaction);
	if (reasons.includes('resource_passkey')) {
		return text(SIGN_IN_TEXTS[language].apiNotices.passkeyAsked, { api });
	}
	if (reasons.includes('resource_code')) {
		return text(SIGN_IN_TEXTS[language].apiNotices.codeAsked, { api });
	}
	const maxAge = interaction.payload.prompt?.details.apiMaxAge;
	if (reasons.includes('resource_max_age') && typeof maxAge === 'number') {
		return apiSignInEveryNotice(language, api, maxAge);
	}
	return undefined;
}

/*
 * Who a refused sign-in is about and how they signed in, read from the session itself rather than from the snapshot
 * the interaction keeps: the snapshot has no sign-in time and no provider, and those decide what the page may offer.
 */
async function refusedSignIn(interaction: Interaction, bucketId: string) {
	if (!refusalOf(interaction)) return undefined;
	const kept = interaction.payload.session;
	const accountId = kept?.accountId;
	const session = kept?.cookie ? await Session.tryFind(kept.cookie) : undefined;
	if (!accountId || !session || session.payload.accountId !== accountId) {
		return undefined;
	}
	const user = await getUserStore(bucketId).find(accountId);
	if (!user) return undefined;
	/*
	 * A bucket that cannot be read is read as the sign-in options read it — password sign-in open — but nothing is
	 * offered that depends on its settings: no setting up, no provider named.
	 */
	const bucket = await getBucketStore().find(bucketId);
	return { session, bucket, user };
}

type RefusedSignIn = NonNullable<Awaited<ReturnType<typeof refusedSignIn>>>;

/*
 * What the refusal page may offer (specs/127 data-model). A provider sign-in is never sent to set up a code — it would
 * not be asked for one — and is offered a password only where one would work. A password sign-in of someone who holds
 * a factor needs no page: signing in again asks for it.
 */
async function refusalVariant({
	session,
	bucket,
	user
}: RefusedSignIn): Promise<CodeRequiredVariant | 'signIn'> {
	const amr = session.payload.amr ?? [];
	const hasPassword = user.passwordSet !== false;
	if (!amr.includes('pwd')) {
		return hasPassword && bucket?.passwordLogin !== false
			? 'provider'
			: 'providerAsk';
	}
	if (user.totp) return 'signIn';
	return hasPassword && bucket && (await selfServiceState(bucket)) === 'on'
		? 'setUp'
		: 'askOperators';
}

/*
 * Where the two-step sign-in page offers a passkey sign-in (specs/139 research R22): in a project that accepts
 * passkeys, first when the account holds one that still works here (made for the project's current site, not marked
 * as possibly copied), after the page's own action otherwise; nowhere else.
 */
async function passkeyPlacement({
	bucket,
	user
}: RefusedSignIn): Promise<{ passkey?: 'primary' | 'secondary' }> {
	if (!bucket || !passkeysAccepted(bucket)) return {};
	const { rpId } = relyingPartyOf(bucket);
	const held = await getPasskeyStore().listOf(bucket._id, user._id);
	return {
		passkey: held.some(
			(passkey) => passkey.rpId === rpId && passkey.copiedAt === undefined
		)
			? 'primary'
			: 'secondary'
	};
}

/* The provider as its sign-in button names it: the catalogue's name for a recognised one, the administrator's otherwise. */
function providerNameOf({ session, bucket }: RefusedSignIn): string {
	const id = session.payload.upstream?.providerId;
	const provider = bucket?.federation.find((p) => p.id === id);
	if (!provider) return '';
	return (
		knownProviderByIssuer(provider.issuer)?.displayName ?? provider.displayName
	);
}

/*
 * Setting up a code from the refusal page (specs/127 research R4): only where it is the person's to choose and the
 * proofs of their own page hold — self-service on, a password on the account, and the password typed in this browser
 * within fifteen minutes. The mailed link is asked for next, by the enrolment page.
 */
async function stageSelfServiceEnrolment(
	interaction: Interaction,
	bucketId: string
): Promise<Interaction['payload']['secondFactor']> {
	const refused = await refusedSignIn(interaction, bucketId);
	if (!refused || !freshPassword(refused.session)) return undefined;
	if ((await refusalVariant(refused)) !== 'setUp') return undefined;
	const staged = {
		accountId: refused.user._id,
		attempts: 0,
		selfService: true
	};
	interaction.payload.secondFactor = staged;
	await interaction.persist();
	return staged;
}

async function selfServiceStillOn(bucketId: string): Promise<boolean> {
	const bucket = await getBucketStore().find(bucketId);
	return bucket !== null && (await selfServiceState(bucket)) === 'on';
}

/* The parameters that ask an upstream provider for a fresh sign-in, when this one was asked for a fresh sign-in. */
function freshSignInParams(interaction: Interaction): Record<string, string> {
	const params = (interaction.payload.params ?? {}) as Record<string, unknown>;
	const reasons = interaction.payload.prompt?.reasons ?? [];
	const prompts =
		typeof params.prompt === 'string' ? params.prompt.split(' ') : [];
	const out: Record<string, string> = {};
	const apiMaxAge = reasons.includes('resource_max_age')
		? interaction.payload.prompt?.details.apiMaxAge
		: undefined;
	if (
		prompts.includes('login') ||
		reasons.includes('max_age') ||
		typeof apiMaxAge === 'number'
	) {
		out.prompt = 'login';
	}
	/*
	 * The stricter of what the request asked and what a requested API asks (specs/130 research R4): a provider is never
	 * asked for a looser sign-in than the API's.
	 */
	const asked = Number(params.max_age);
	const ages = [
		...(typeof params.max_age === 'string' || typeof params.max_age === 'number'
			? Number.isFinite(asked)
				? [asked]
				: []
			: []),
		...(typeof apiMaxAge === 'number' ? [apiMaxAge] : [])
	];
	if (ages.length > 0) out.max_age = String(Math.min(...ages));
	return out;
}

function clientIdOf(interaction: Interaction): string | undefined {
	return interaction.payload.params?.client_id;
}

/*
 * The resource indicator the pending authorization request named, if it named one.
 *
 * Read from the stored interaction, never from the current request. By the time a user is typing a
 * password the original parameters live only here, and the bucket they sign in against has to be the
 * one the authorization request implied — a bucket taken from the login POST would let anyone aim an
 * interaction at another tenant's accounts, which is the same reason `clientId` above is read here too.
 */
function resourceOf(interaction: Interaction): string | string[] | undefined {
	return interaction.payload.params?.resource;
}

/*
 * The bucket whose address the authorization request that began this interaction arrived at. Recorded
 * on the interaction when it was created, and read back rather than taken from the current request for
 * the reason `clientIdOf` gives: these screens are served at the root, whatever address began them.
 * An interaction written before the field existed began at the root.
 */
async function addressedBucketOf(interaction: Interaction) {
	return issuingBucket(interaction.payload.bucketId);
}

/*
 * Where the pending authorization request hands off once this interaction resolves. Every page rendered
 * inside an interaction needs it: the browser checks that address against the policy of the document
 * whose form was submitted, because the submission's redirect chain ends there — see lib/html/csp.ts.
 */
function redirectUriOf(interaction: Interaction): string | undefined {
	return interaction.payload.params?.redirect_uri;
}

export const ui = new Elysia()
	.guard({
		params: t.Object({
			uid: t.String(),
			/*
			 * Declared on the shared guard, not merely on the one route that has it in its path, because the
			 * app runs `normalize: false`: an undeclared path parameter is *refused* rather than stripped, and
			 * the guard's schema is merged with the route's rather than replaced by it. A route-level
			 * declaration alone answers 422 with "Property 'providerId' should not be provided" and never
			 * reaches the handler — measured (specs/022-oidc-federation-login/research.md D2).
			 *
			 * Optional, so the routes that do not take one are unaffected: a request can only carry it if its
			 * matched path declares it.
			 */
			providerId: t.Optional(t.String())
		}),
		/*
		 * The attribute set is shared with the authorization routes' schema rather than restated, because
		 * Elysia merges a schema's options into every `cookie.set()` on the routes it guards and this
		 * family writes `_session` too: `resume()` runs the session handler on *this* jar, so the login
		 * POST is where the authenticated cookie is first issued. Declared with no options, it went out
		 * with no `HttpOnly`, no `SameSite` and no `Secure` — the weakest write of the cookie decided what
		 * the browser stored.
		 */
		cookie: t.Cookie(
			{
				_interaction: t.String({
					error: 'Invalid interaction cookie'
				})
			},
			endUserCookieAttributes
		),
		/*
		 * What these routes answer, for the typed client. Every handler returns a built `Response` (a page,
		 * or a redirect), which Elysia does not validate, so this describes the traffic without checking
		 * it: a page is HTML, and a refusal is the shared error body — or an HTML page, when the form is
		 * re-rendered with its error or the caller's Accept asks for a page.
		 */
		response: PageResponses
	})
	.resolve(async ({ cookie, params, request }) => {
		const interaction = await Interaction.find(params.uid, {
			error: new SessionNotFound('interaction session not found')
		});

		/*
		 * The interaction belongs to the browser it began in.
		 *
		 * The uid is in every URL of the flow, so it is not a secret: it reaches access logs, browser
		 * history and screenshots. The cookie carries a second value, minted beside the uid and never put in
		 * a URL, and this comparison is the only thing that makes it mean anything — the guard above checks
		 * that a cookie is present, not what it says. Without it, anyone holding the uid could continue the
		 * flow from their own browser with a cookie of their choosing: after the end user's correct password
		 * that meant reading their authenticator secret off the enrolment page, enrolling their own, and
		 * leaving with a session for the account.
		 *
		 * The same refusal as an unknown uid, so the answer does not say whether the uid exists.
		 */
		const expected = interaction.payload.cookieID;
		if (!expected || !constantEquals(cookie._interaction.value, expected)) {
			throw new SessionNotFound('interaction session not found');
		}

		/*
		 * An interaction belongs to the address it began at.
		 *
		 * Before buckets had hostnames this needed no guard: every interaction was served from one origin,
		 * so carrying a uid "elsewhere" meant editing a path prefix that nothing read. A bucket host makes
		 * it a real boundary, and the failure without this check is quiet rather than loud — the sign-in
		 * completes, and the session cookie it writes lands on the origin the request arrived at while
		 * being named for the bucket the interaction belonged to. That is the shape
		 * `sessionCookieName` already warns about: the sign-in completes and then does not exist.
		 *
		 * Compared against the *interaction's* bucket rather than re-derived from the client, so this
		 * stays one comparison rather than a second opinion about which population a request concerns.
		 */
		const startedAt = interaction.payload.bucketId;
		if (startedAt) {
			const host = hostOfRequest(request);
			const arrivedAt =
				host !== null && !isCanonicalHost(host)
					? await bucketAtHost(host)
					: null;
			const startedBucket = await issuingBucket(startedAt);

			/*
			 * Checked only when a hostname is involved on one side or the other, and that qualifier is what
			 * makes this correct rather than merely strict. These pages are mounted at the root and are NOT
			 * repeated beneath a bucket's path — a path-addressed bucket's sign-in screen is served from the
			 * canonical origin, by design — so comparing the request's address against the interaction's
			 * would refuse every path-addressed sign-in there has ever been.
			 *
			 * What is genuinely new is the origin: an interaction begun at a bucket's own host may be
			 * completed only there, and a request arriving at a bucket's host may complete only that
			 * bucket's interactions.
			 */
			if (hasOwnOrigin(startedBucket) || arrivedAt) {
				if (arrivedAt?._id !== startedBucket._id) {
					throw new SessionNotFound(
						'interaction session not found at this address'
					);
				}
			}
		}

		/*
		 * A bucket scheduled for deletion has no sign-in (specs/090 R5): neither the one this interaction began
		 * at nor the one it signs into may continue a flow begun before the schedule. Answered as an
		 * interaction that does not exist, which is what its address answers too.
		 */
		const signsInto = await resolveBucketForRequest(
			clientIdOf(interaction),
			resourceOf(interaction),
			await addressedBucketOf(interaction)
		);
		if (
			(startedAt && (await bucketIsScheduled(startedAt))) ||
			(await bucketIsScheduled(signsInto))
		) {
			throw new SessionNotFound('interaction session not found');
		}

		if (interaction.payload.session?.uid) {
			const session = await Session.findByUid(interaction.payload.session.uid);
			if (!session) {
				throw new SessionNotFound('session not found');
			}
			if (interaction.payload.session.accountId !== session.payload.accountId) {
				throw new SessionNotFound('session principal changed');
			}
		}

		return { interaction, signsInto };
	})
	/*
	 * `notice` is typed as an optional string rather than a literal union on purpose: a value the server
	 * did not mint must render the ordinary login page, and a union would answer 422 instead — which is
	 * what a stale bookmark or an old email link would hit.
	 */
	.get(
		'ui/:uid/login',
		async ({
			params: { uid },
			query,
			interaction,
			signsInto,
			cookie,
			route,
			request
		}) => {
			/*
			 * When an existing weak SSO session triggered `adaptive_step_up` at `/auth` (specs/155 US3),
			 * skip the password form and jump directly into the step-up factor ladder.
			 */
			if (
				interaction.payload.prompt?.reasons.includes('adaptive_step_up') &&
				interaction.payload.session?.accountId &&
				!interaction.payload.result?.login
			) {
				const ssoBucket = await getBucketStore().find(signsInto);
				const ssoUser = await getUserStore(signsInto).find(
					interaction.payload.session.accountId
				);
				if (ssoBucket && ssoUser && canSignIn(ssoUser)) {
					const decision = await evaluateAdaptiveMfa({
						bucket: ssoBucket,
						accountId: ssoUser._id,
						request,
						fromSsoSession: true
					});
					if (decision.action === 'step_up') {
						noteSecurityAdaptiveChallenged(signsInto, decision.signals);
						const routed = await dispatchAdaptiveFactor(interaction, {
							bucket: ssoBucket,
							user: ssoUser,
							signals: decision.signals,
							fromSsoSession: true,
							baseMethod: interaction.payload.session.amr?.includes('pop')
								? 'passkey_conditional'
								: 'password',
							remember: true,
							offer: false,
							cookie,
							route,
							request
						});
						if (routed) return routed;
					}
					const method = interaction.payload.session.amr?.includes('pop')
						? 'passkey_conditional'
						: 'password';
					interaction.payload.result = {
						login: {
							accountId: ssoUser._id,
							amr: [...AMR_FOR_METHOD[method]],
							acr: configuration.acrMap[DISTINCTION_FOR_METHOD[method]]
						}
					};
					return resume(interaction, cookie, { route, request });
				}
			}
			/*
			 * The bucket is resolved on the GET as well as the POST, exactly as the registration route already
			 * does: what this page offers — a password form, provider buttons, or only the latter — is a
			 * property of the bucket, and a page that offered what the POST would refuse is a dead end dressed
			 * as an invitation.
			 */
			const look = await signInLook(interaction, signsInto);
			/* "Sign in with your passkey" only where the page still offers one (the project may have turned them off). */
			const asked =
				query.notice === NOTICE_PASSKEY &&
				!(await loginOptionsForBucket(signsInto)).passkeyLogin
					? undefined
					: query.notice;
			return signInPage(uid, interaction, signsInto, request, {
				look,
				notice:
					resolveNotice(asked, languageOf(interaction)) ??
					freshSignInNotice(interaction) ??
					codeAskedNotice(interaction, look.face) ??
					apiNotice(interaction, await apiAsking(interaction)),
				/*
				 * Back from a provider that was cancelled or refused: the notice says so, and the provider may be one
				 * of those folded away (specs/105), so the fold opens. The notice does not name the provider, so it
				 * opens whichever was chosen — harmless when that one was in sight.
				 */
				providersOpen: query.notice === NOTICE_FEDERATION_ABORTED
			});
		},
		{ query: t.Object({ notice: t.Optional(t.String()) }) }
	)
	.post(
		'ui/:uid/login',
		async ({ body, params: { uid }, interaction, cookie, route, request }) => {
			const clientId = clientIdOf(interaction);
			// Before the lookup, so this cannot be used to probe which addresses exist.
			const closed = await passwordDoorClosed(interaction, uid);
			if (closed) return closed;

			const bucketId = await resolveBucketForRequest(
				clientId,
				resourceOf(interaction),
				await addressedBucketOf(interaction)
			);
			/*
			 * Resolved once, and used twice: the throttle needs to know whether a password alone can
			 * complete a sign-in here, and the second-factor step below needs the same answer. Reading it
			 * once is not only cheaper — two lookups are two chances to disagree about one bucket.
			 */
			const loginOptions = await loginOptionsForBucket(bucketId);
			const branded = await signInLook(interaction, bucketId);

			/*
			 * The one refusal this door gives about an account; the attacker list's refusal below is decided by
			 * the address alone (specs/125). Every path that turns a sign-in away for something about the account
			 * shares this expression rather than repeating its wording, which is what keeps them byte-identical: an unknown
			 * address, a wrong password, a deactivated account and a throttled attempt must be
			 * indistinguishable, and a copy of the string is a copy that can drift.
			 */
			/*
			 * The options travel with the refusal. Without them this re-render fell back to `loginServer`'s
			 * defaults — a password form and *no providers* — so every mistyped password silently removed
			 * the bucket's provider buttons from a page that had just shown them. The resolver above exists
			 * precisely so the four renderings of this page cannot disagree; it was resolved here and then
			 * not passed.
			 */
			const refuse = async () =>
				loginServer(uid, {
					errorMessage:
						SIGN_IN_TEXTS[languageOf(interaction)].errors.invalidCredentials,
					handOffTo: redirectUriOf(interaction),
					language: languageOf(interaction),
					switcher: switcherOf(interaction, 'login'),
					...branded,
					...loginOptions,
					...(await passkeyOfferOf(
						interaction,
						bucketId,
						loginOptions.passwordLogin
					))
				});

			/*
			 * FoxTrust's attacker list (specs/125), decided by the caller's address before the throttle, the account
			 * lookup and any verification. It is the second refusal this door gives, and the only one decided by the
			 * address rather than the account: it never reads the account, so it is identical for any email typed
			 * and says nothing about which accounts exist. It is not an attack report (a person refused by mistake
			 * would otherwise keep their own address listed), and it never reaches the per-email throttle, so an
			 * attacker on the list cannot lock an account owner out either.
			 */
			const guessingBucket = await getBucketStore().find(bucketId);
			const guessing = guessingAtDoor(request, guessingBucket);
			if (guessing.decision === 'refuse') {
				noteGuessingRefusal(guessing);
				noteListed(bucketId, 'refused');
				eventBus.emit('password_guessing_refused', { bucketId });
				const page = { ...loginOptions, ...listRefusalOf(guessing) };
				return loginServer(uid, {
					handOffTo: redirectUriOf(interaction),
					language: languageOf(interaction),
					switcher: switcherOf(interaction, 'login'),
					...branded,
					...page,
					// The refusal is about passwords from this address: a passkey is still offered beside it (FR-011).
					...(await passkeyOfferOf(interaction, bucketId, page.passwordLogin))
				});
			}
			if (guessing.decision === 'count' || guessing.decision === 'step_up') {
				noteListed(bucketId, 'attempt');
			}

			/*
			 * Before the account lookup and before any verification, so a refused attempt costs neither —
			 * which is what stops this door doubling as a CPU-exhaustion vector, since every guess against
			 * a known address used to buy a full password hash. Placed after passwordDoorClosed because a
			 * bucket with no password door has nothing to throttle.
			 */
			if (
				await isThrottled(bucketId, body.username, loginOptions.totpRequired)
			) {
				/* The address is deliberately not carried: an operator needs to see which population is
				 * under attack, not a log they could read names out of. */
				eventBus.emit('login_throttled', { bucketId });
				noteAttack(request, 'signin_failures', undefined, bucketId);
				noteGuessingFailure(request, guessingBucket);
				return refuse();
			}

			/*
			 * Counted before the lookup and the verification, and for an address with no account too, so
			 * the counter's existence — and any future divergence in this refusal — can never be read as
			 * evidence that an account exists. The check above is the cheap path for a door already shut;
			 * this is the one that holds when a burst of attempts all found it open.
			 */
			if (
				!(await recordAttempt(
					bucketId,
					body.username,
					loginOptions.totpRequired
				))
			) {
				eventBus.emit('login_throttled', { bucketId });
				noteAttack(request, 'signin_failures', undefined, bucketId);
				noteGuessingFailure(request, guessingBucket);
				return refuse();
			}

			if (body.password.length > PASSWORD_MAX_LENGTH) {
				noteAttack(request, 'signin_failures', undefined, bucketId);
				noteGuessingFailure(request, guessingBucket);
				return refuse();
			}

			const userStore = getUserStore(bucketId);
			const user = await userStore.findByEmail(body.username);
			if (!user) {
				/*
				 * Verified against a hash no one can type, so a missing account costs the same argon2 work as a
				 * wrong password: answering sooner would tell which addresses exist, however alike the pages.
				 */
				await Bun.password.verify(body.password, await unusablePassword());
				noteAttack(request, 'signin_failures', undefined, bucketId);
				noteGuessingFailure(request, guessingBucket);
				return refuse();
			}
			const { valid: validPassword, needsRehash } = await verifyPassword(
				body.password,
				user.password
			);
			let activeUser = user;
			let lazyBucket = null;
			let verifiedViaLazy = false;
			if (!validPassword) {
				/*
				 * Pre-seeded lazy password verification (specs/153): runs only after throttling,
				 * account usability (`canSignIn`), and local hash verification failure.
				 */
				if (
					bucketId !== ADMIN_BUCKET_ID &&
					user.lazyPasswordPending === true &&
					user.passwordSet === false &&
					canSignIn(user)
				) {
					lazyBucket = await getBucketStore().find(bucketId);
					if (
						lazyBucket &&
						!isScheduledForDeletion(lazyBucket) &&
						lazyBucket.passwordLogin &&
						lazyBucket.lazyPasswordMigration?.enabled === true
					) {
						const outcome = await verifyWithConnector(
							lazyBucket.lazyPasswordMigration,
							user,
							body.password
						);
						void getBucketStore()
							.updateLazyMigrationHealth(bucketId, {
								category: outcome.ok ? 'ok' : outcome.category,
								at: new Date()
							})
							.catch(() => {});
						if (outcome.ok) {
							const upgraded = await hashPassword(body.password);
							const swapped = await userStore.completeLazyPasswordUpgrade(
								user._id,
								user.password,
								upgraded
							);
							if (swapped) {
								activeUser = {
									...user,
									password: upgraded,
									passwordSet: true,
									lazyPasswordPending: undefined
								};
								verifiedViaLazy = true;
							} else {
								/*
								 * Another sign-in or password reset won the race while the legacy check was
								 * in flight: re-verify against the latest stored hash so a concurrent reset
								 * is never bypassed by the retired legacy password.
								 */
								const latest = await userStore.find(user._id);
								if (
									latest &&
									latest.passwordSet !== false &&
									(await verifyPassword(body.password, latest.password)).valid
								) {
									activeUser = latest;
									verifiedViaLazy = true;
								}
							}
						}
					}
				}
				if (!verifiedViaLazy) {
					noteAttack(request, 'signin_failures', undefined, bucketId);
					noteGuessingFailure(request, guessingBucket);
					/* The account was found, so the person's activity keeps it; synchronous, so the answer times alike. */
					noteSignInRefused({
						bucketId,
						accountId: user._id,
						reason: 'wrong_password',
						clientId: clientIdOf(interaction),
						request
					});
					return refuse();
				}
			}
			/*
			 * The credential was proved, so it is not being guessed — cleared here, above the remaining
			 * gates rather than beside the success at the bottom, so that an account refused for being
			 * inactive or unverified clears it too. One call site instead of four, and the property holds
			 * by position rather than by remembering to repeat it.
			 */
			await clearFailures(bucketId, body.username);
			if (!verifiedViaLazy && needsRehash) {
				try {
					const upgraded = await hashPassword(body.password);
					await userStore.compareAndSwapPassword(
						user._id,
						user.password,
						upgraded
					);
				} catch {
					// A transient upgrade write failure never blocks a valid sign-in; the next login retries it.
				}
			}
			if (guessing.decision === 'count' || guessing.decision === 'step_up') {
				noteListed(bucketId, 'rightPassword');
			}
			const gated = await accountGates({
				uid,
				interaction,
				user: activeUser,
				bucketId,
				loginOptions,
				request,
				refuse
			});
			if (gated) return gated;
			const loginBucket = lazyBucket ?? (await getBucketStore().find(bucketId));
			return afterKnowledge(interaction, {
				user: activeUser,
				bucketId,
				totpRequired: loginOptions.totpRequired,
				remember: body.remember === 'on',
				method: 'password',
				offer: offersPasskey(
					interaction,
					bucketId,
					body,
					loginBucket?.passkeyRequired === true
				),
				cookie,
				route,
				request
			});
		},
		{
			body: t.Object({
				username: t.String(),
				password: t.String(),
				remember: t.Optional(t.Literal('on')),
				/* Set by the page's script where this device can make a passkey (specs/141 research R3). */
				passkeyDevice: t.Optional(t.String({ maxLength: 8 }))
			})
		}
	)
	/*
	 * The passkey door (specs/139 contracts/sign-in.md): the sign-in page's script posts the browser's answer here, as
	 * a native form post, and the answer is a redirect or the page itself exactly as at the password door. Everything
	 * about the passkey is judged in lib/passkeys/sign_in.ts; from the account on, this door and the password door are
	 * one: the same gates (`accountGates`), then the same completion through `resume`.
	 *
	 * No code is asked after a passkey, whatever the project requires and whether the person holds an authenticator
	 * app: a passkey is two factors already, and the sign-in reports the multi-factor context with its own methods.
	 * Nothing here reports an attack (a passkey has nothing to guess, research R9), and nothing tells the browser to
	 * forget a passkey (FR-010).
	 */
	.post(
		'ui/:uid/passkey',
		async ({
			body,
			params: { uid },
			interaction,
			signsInto,
			cookie,
			route,
			request
		}) => {
			const language = languageOf(interaction);
			const T = SIGN_IN_TEXTS[language];
			const look = await signInLook(interaction, signsInto);
			const page = (shown: Parameters<typeof signInPage>[4] = {}) =>
				signInPage(uid, interaction, signsInto, request, { look, ...shown });
			const attempt = await judgePasskey({
				interaction,
				bucket: await getBucketStore().find(signsInto),
				credential: body.credential,
				request,
				clientId: clientIdOf(interaction)
			});
			switch (attempt.kind) {
				case 'off':
					return page();
				case 'limited': {
					/* No offer on this page: its autofill would only send the next refused attempt. */
					const limited = await page({
						errorMessage: T.errors.passkeyLimited,
						status: 429,
						passkeys: false
					});
					limited.headers.set('retry-after', String(attempt.retryAfter));
					return limited;
				}
				case 'retry':
					return page({ notice: T.notices.passkeyRetry });
				case 'refused':
					/* The same sentence whether or not the browser is also told the passkey is unknown here. */
					return page({
						errorMessage: text(T.errors.passkeyRefused, {
							service: look.face.service
						}),
						...(attempt.unknown ? { unknownPasskey: attempt.unknown } : {})
					});
			}
			const { user } = attempt;
			const gated = await accountGates({
				uid,
				interaction,
				user,
				bucketId: signsInto,
				loginOptions: await loginOptionsForBucket(signsInto),
				request,
				method: 'passkey',
				refuse: () =>
					page({
						errorMessage: text(T.errors.passkeyAccount, {
							service: look.face.service
						})
					})
			});
			if (gated) return gated;
			/* A password proved earlier in this interaction and waiting for its code is overtaken by the passkey. */
			delete interaction.payload.secondFactor;
			/*
			 * A conditional passkey (specs/141 research R2) is no more than the password it was made after: the code step
			 * that would follow that password follows it, and alone it reports the password context.
			 */
			if (attempt.passkey.conditional === true) {
				return afterKnowledge(interaction, {
					user,
					bucketId: signsInto,
					totpRequired: (await loginOptionsForBucket(signsInto)).totpRequired,
					remember: body.remember === 'on',
					method: 'passkey_conditional',
					offer: false,
					cookie,
					route,
					request
				});
			}
			const recoveryCapped = isRecoveryCapped(attempt.passkey);
			interaction.payload.result = {
				login: {
					accountId: user._id,
					transient: body.remember !== 'on',
					amr: [...AMR_FOR_METHOD.passkey],
					acr: recoveryCapped
						? configuration.acrMap.multi_factor
						: configuration.acrMap[DISTINCTION_FOR_METHOD.passkey]
				}
			};
			if (!recoveryCapped) {
				/* Signing in with another full passkey confirms any recently recovered passkey early (specs/145 Q1=A). */
				const lifted = await getPasskeyStore().clearRecoveryCaps(
					signsInto,
					user._id
				);
				if (lifted > 0) {
					const bucket = await getBucketStore().find(signsInto);
					if (bucket) {
						await recordEndUserAudit(
							bucket._id,
							user._id,
							'enduser.passkey.confirm',
							{
								targetScope: bucket._id,
								ownerGroupId: bucket.ownerGroupId
							}
						);
					}
				}
			}
			await settlePendingLink(interaction.payload, signsInto);
			return resume(interaction, cookie, { route, request });
		},
		{
			body: t.Object({
				credential: t.String(),
				remember: t.Optional(t.Literal('on'))
			})
		}
	)
	/*
	 * The code step. Reached only with a `secondFactor` on the interaction, which is to say only after a
	 * password this server accepted — there is no way to arrive here by guessing a URL.
	 */
	.get('ui/:uid/totp', async ({ params: { uid }, interaction }) => {
		const pending = interaction.payload.secondFactor;
		if (!pending) {
			return Response.redirect(buildUILoginPath(uid), 303);
		}
		const bucketId = await resolveBucketForRequest(
			clientIdOf(interaction),
			resourceOf(interaction),
			await addressedBucketOf(interaction)
		);
		const user = await getUserStore(bucketId).find(pending.accountId);
		// Enrolment cleared between the password and now: send them to set one up rather than ask for a
		// code from an authenticator they no longer have.
		if (!user?.totp) {
			return Response.redirect(buildUIPath(uid, 'totp/enroll'), 303);
		}
		return totpServer(uid, {
			mode: 'verify',
			handOffTo: redirectUriOf(interaction),
			language: languageOf(interaction),
			switcher: switcherOf(interaction, 'totp'),
			...(await signInLook(interaction, bucketId))
		});
	})
	.post(
		'ui/:uid/totp',
		async ({ body, params: { uid }, interaction, cookie, route, request }) => {
			const pending = interaction.payload.secondFactor;
			if (!pending) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}

			const bucketId = await resolveBucketForRequest(
				clientIdOf(interaction),
				resourceOf(interaction),
				await addressedBucketOf(interaction)
			);
			const branded = await signInLook(interaction, bucketId);
			const refuse = (reused = false) =>
				totpServer(uid, {
					mode: 'verify',
					errorMessage: reused
						? SIGN_IN_TEXTS[languageOf(interaction)].errors.codeJustUsed
						: invalidCode(interaction),
					handOffTo: redirectUriOf(interaction),
					language: languageOf(interaction),
					switcher: switcherOf(interaction, 'totp'),
					...branded
				});

			const noteWrongCode = () =>
				noteSignInRefused({
					bucketId,
					accountId: pending.accountId,
					reason: 'wrong_code',
					clientId: clientIdOf(interaction),
					request
				});

			if (pending.attempts >= MAX_ATTEMPTS_PER_INTERACTION) {
				if (interaction.payload.adaptiveStepUp) {
					noteSecurityAdaptiveOutcome(bucketId, 'failed');
					noteAdaptiveStepUp({
						bucketId,
						accountId: pending.accountId,
						clientId: clientIdOf(interaction),
						outcome: 'failed',
						signals: interaction.payload.adaptiveStepUp.signals,
						stepUpMethod: 'totp',
						request
					});
				}
				noteAttack(request, 'signin_failures', undefined, bucketId);
				noteWrongCode();
				return refuse();
			}

			const outcome = await verifyForAccount(
				bucketId,
				pending.accountId,
				body.code
			);

			if (!outcome.ok) {
				if (outcome.reason === 'not_enrolled') {
					return Response.redirect(buildUIPath(uid, 'totp/enroll'), 303);
				}
				// Someone with this password ran out of guesses at the code: the person hears of it (specs/126).
				if (outcome.exhausted)
					await warnOfGuessing(bucketId, pending.accountId);
				interaction.payload.secondFactor = {
					...pending,
					attempts: pending.attempts + 1
				};
				await interaction.persist();
				/*
				 * One answer for every failure — wrong and throttled alike. A distinct "too many attempts" would
				 * confirm to someone guessing that the account is real and that their guesses are landing, which is
				 * the whole of what they wanted to learn. A code typed again after another window used it is named
				 * (specs/130): only someone who held a valid code can reach that, and it is the second window of an
				 * agent's sign-in, not a mistake, so it is not reported as an attack either.
				 */
				if (outcome.reason === 'reused') return refuse(true);
				noteAttack(request, 'signin_failures', undefined, bucketId);
				noteWrongCode();
				return refuse();
			}

			/*
			 * After a conditional passkey the methods are that passkey's and a code (specs/141 research R2). After a password
			 * whose door saw a device able to make one, the sign-in may lead to the offer of a full passkey (research R3).
			 */
			const method = pending.passkey
				? 'passkey_conditional_code'
				: 'password_code';
			interaction.payload.result = {
				login: {
					accountId: pending.accountId,
					transient: pending.transient,
					amr: [...AMR_FOR_METHOD[method]],
					acr: configuration.acrMap[DISTINCTION_FOR_METHOD[method]],
					...(pending.offer ? { passkeyOffer: 'full' as const } : {})
				}
			};
			if (interaction.payload.adaptiveStepUp) {
				noteSecurityAdaptiveOutcome(bucketId, 'passed');
				noteAdaptiveStepUp({
					bucketId,
					accountId: pending.accountId,
					clientId: clientIdOf(interaction),
					outcome: 'passed',
					signals: interaction.payload.adaptiveStepUp.signals,
					stepUpMethod: 'totp',
					request
				});
				delete interaction.payload.adaptiveStepUp;
			}
			delete interaction.payload.secondFactor;
			await settlePendingLink(interaction.payload, bucketId);
			return resume(interaction, cookie, { route, request });
		},
		{ body: t.Object({ code: t.String() }) }
	)
	/*
	 * The enrolment step, reached from two directions — a registration into a requiring bucket, and a
	 * password sign-in by an account that holds no authenticator yet. One flow, because they are the
	 * same act: neither the registrant nor the existing account has a second factor, and both need one
	 * before their sign-in can complete.
	 */
	.get(
		'ui/:uid/totp/enroll',
		async ({ params: { uid }, interaction, request }) => {
			const clientId = clientIdOf(interaction);
			const bucketId = await resolveBucketForRequest(
				clientId,
				resourceOf(interaction),
				await addressedBucketOf(interaction)
			);
			const pending =
				interaction.payload.secondFactor ??
				(await stageSelfServiceEnrolment(interaction, bucketId));
			if (!pending) {
				return Response.redirect(
					refusalOf(interaction)
						? buildUIPath(uid, CODE_REQUIRED_PAGE)
						: buildUILoginPath(uid),
					303
				);
			}

			if (pending.selfService === true) {
				// Turned off, or password sign-in closed, while this person was mid-flow.
				if (!(await selfServiceStillOn(bucketId))) {
					return Response.redirect(buildUIPath(uid, CODE_REQUIRED_PAGE), 303);
				}
			} else {
				const { totpRequired } = await loginOptionsForClient(
					clientId,
					resourceOf(interaction),
					await addressedBucketOf(interaction)
				);
				// Lowered while this person was mid-flow: there is nothing left to enrol for,
				// unless adaptive MFA step-up (`fallback: 'totp_enroll'`) explicitly routed here.
				if (!totpRequired && !interaction.payload.adaptiveStepUp) {
					return Response.redirect(buildUILoginPath(uid), 303);
				}
			}

			const user = await getUserStore(bucketId).find(pending.accountId);
			if (!user) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			if (user.totp) {
				return Response.redirect(buildUIPath(uid, 'totp'), 303);
			}

			const bucket = await getBucketStore().find(bucketId);
			/*
			 * After an administrator removed this person's factor (specs/126 research R8), the new one is proved by a link
			 * mailed to them before any secret is shown: a removal someone talked support into must not hand the next
			 * factor to whoever knows the password. The link works only in this interaction, so only in this browser.
			 */
			/*
			 * The same for a person setting one up from an application that requires it (specs/127): as on their own page,
			 * the password they just typed is not enough on its own, so their mailbox is proved too.
			 */
			const continuing = pending.selfService === true;
			if (
				bucket &&
				(user.totpProofRequired === true || continuing) &&
				!(await waitingOffer(uid, user._id, bucketId))
			) {
				const origin = new URL(request.url).origin;
				await sendLink(bucket, user, continuing ? 'enrol' : 'reenrol', uid, {
					request,
					urlFor: (token) =>
						`${origin}${buildUIPath(uid, 'totp/enroll/link')}?token=${encodeURIComponent(token)}`
				});
				return totpServer(uid, {
					mode: 'mailed',
					continuing,
					handOffTo: redirectUriOf(interaction),
					language: languageOf(interaction),
					switcher: switcherOf(interaction, 'totp/enroll'),
					...(continuing
						? await lookNamingApp(interaction, bucketId)
						: await signInLook(interaction, bucketId))
				});
			}

			const { otpauthUri, secretText } = await offerEnrollment(
				uid,
				user._id,
				bucketId,
				{
					email: user.email,
					label: bucket ? shownNameOf(bucket) : 'the application'
				}
			);

			return totpServer(uid, {
				mode: 'enroll',
				continuing,
				otpauthUri,
				secretText,
				handOffTo: redirectUriOf(interaction),
				language: languageOf(interaction),
				switcher: switcherOf(interaction, 'totp/enroll'),
				...(continuing
					? await lookNamingApp(interaction, bucketId)
					: await signInLook(interaction, bucketId))
			});
		}
	)
	.post(
		'ui/:uid/totp/enroll',
		async ({ body, params: { uid }, interaction, cookie, route, request }) => {
			const pending = interaction.payload.secondFactor;
			if (!pending) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}

			const clientId = clientIdOf(interaction);
			const bucketId = await resolveBucketForRequest(
				clientId,
				resourceOf(interaction),
				await addressedBucketOf(interaction)
			);

			/*
			 * The per-interaction cap and no account window. The pending secret already expires on its
			 * own, and an account-wide lockout here would let a stranger who knows an email stop a real
			 * person from ever enrolling — the throttle would become the attack.
			 */
			if (pending.attempts >= MAX_ATTEMPTS_PER_INTERACTION) {
				return Response.redirect(buildUIPath(uid, 'totp/enroll'), 303);
			}
			const continuing = pending.selfService === true;
			if (continuing && !(await selfServiceStillOn(bucketId))) {
				return Response.redirect(buildUIPath(uid, CODE_REQUIRED_PAGE), 303);
			}

			const outcome = await confirmEnrollment(
				uid,
				pending.accountId,
				bucketId,
				body.code,
				async (proved) =>
					enrolAtSignIn(
						bucketId,
						pending.accountId,
						proved,
						/*
						 * A link led here only for a person whose factor an administrator removed, or who chose to set one up
						 * from an application that requires it; either way it proved the address.
						 */
						continuing ||
							(await getUserStore(bucketId).find(pending.accountId))
								?.totpProofRequired === true,
						continuing ? 'self' : 'sign-in'
					)
			);

			if (!outcome.ok) {
				/*
				 * The account went away between the offer and this submission. Not the enrolment page
				 * again — there is nothing to enrol — and not an error banner either, which would invite
				 * them to keep typing codes at a row that no longer exists.
				 */
				if (outcome.reason === 'gone') {
					return Response.redirect(buildUILoginPath(uid), 303);
				}
				if (outcome.reason === 'expired') {
					// A fresh secret rather than a dead form: the GET mints one.
					return Response.redirect(buildUIPath(uid, 'totp/enroll'), 303);
				}
				interaction.payload.secondFactor = {
					...pending,
					attempts: pending.attempts + 1
				};
				await interaction.persist();

				const user = await getUserStore(bucketId).find(pending.accountId);
				const bucket = await getBucketStore().find(bucketId);
				// Re-offering through the same function is what puts the SAME secret back on the page.
				const { otpauthUri, secretText } = await offerEnrollment(
					uid,
					pending.accountId,
					bucketId,
					{
						email: user?.email ?? '',
						label: bucket ? shownNameOf(bucket) : 'the application'
					}
				);
				return totpServer(uid, {
					mode: 'enroll',
					continuing,
					errorMessage: invalidCode(interaction),
					otpauthUri,
					secretText,
					handOffTo: redirectUriOf(interaction),
					language: languageOf(interaction),
					switcher: switcherOf(interaction, 'totp/enroll'),
					...(continuing
						? await lookNamingApp(interaction, bucketId)
						: await signInLook(interaction, bucketId))
				});
			}

			/*
			 * Never an offer after setting up an authenticator: this sign-in already showed a page of its own (specs/141
			 * FR-001). After a conditional passkey, its methods and the code.
			 */
			const method = pending.passkey
				? 'passkey_conditional_code'
				: 'password_code';
			interaction.payload.result = {
				login: {
					accountId: pending.accountId,
					transient: pending.transient,
					amr: [...AMR_FOR_METHOD[method]],
					acr: configuration.acrMap[DISTINCTION_FOR_METHOD[method]]
				}
			};
			if (interaction.payload.adaptiveStepUp) {
				noteSecurityAdaptiveOutcome(bucketId, 'passed');
				noteAdaptiveStepUp({
					bucketId,
					accountId: pending.accountId,
					clientId: clientIdOf(interaction),
					outcome: 'passed',
					signals: interaction.payload.adaptiveStepUp.signals,
					stepUpMethod: 'totp',
					request
				});
				delete interaction.payload.adaptiveStepUp;
			}
			delete interaction.payload.secondFactor;
			await settlePendingLink(interaction.payload, bucketId);
			return resume(interaction, cookie, { route, request });
		},
		{ body: t.Object({ code: t.String() }) }
	)
	/*
	 * The mailed link after an administrator's removal (specs/126 research R8): followed in the interaction that sent
	 * it, it offers the new secret; anywhere else, or late, or a second time, it does nothing and the page asks again.
	 */
	.get(
		'ui/:uid/totp/enroll/link',
		async ({ params: { uid }, interaction, query }) => {
			const pending = interaction.payload.secondFactor;
			if (!pending) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			const clientId = clientIdOf(interaction);
			const bucketId = await resolveBucketForRequest(
				clientId,
				resourceOf(interaction),
				await addressedBucketOf(interaction)
			);
			const link = await followLink(
				query.token ?? '',
				uid,
				pending.accountId,
				bucketId
			);
			const user = await getUserStore(bucketId).find(pending.accountId);
			const bucket = await getBucketStore().find(bucketId);
			const expected = pending.selfService === true ? 'enrol' : 'reenrol';
			if (link?.purpose === expected && user && !user.totp && bucket) {
				await offerEnrollment(uid, user._id, bucketId, {
					email: user.email,
					label: shownNameOf(bucket)
				});
			}
			return Response.redirect(buildUIPath(uid, 'totp/enroll'), 303);
		},
		{ query: t.Object({ token: t.Optional(t.String()) }) }
	)
	/*
	 * The application requires a code and this sign-in gave none (specs/127). The page waits in the open sign-in; its
	 * actions continue it (setting a code up, a password instead) or end it, which hands the application the standard
	 * error the way declining consent hands it `access_denied`.
	 */
	.get(
		`ui/:uid/${CODE_REQUIRED_PAGE}`,
		async ({ params: { uid }, interaction, request }) => {
			const bucketId = await resolveBucketForRequest(
				clientIdOf(interaction),
				resourceOf(interaction),
				await addressedBucketOf(interaction)
			);
			const refused = await refusedSignIn(interaction, bucketId);
			if (!refused) return Response.redirect(buildUILoginPath(uid), 303);
			if (requiresPasskey(interaction)) {
				const asking = appRequiresPasskey(interaction)
					? undefined
					: interaction.payload.prompt?.details.api;
				noteSignInRefused({
					bucketId,
					accountId: refused.user._id,
					reason: 'passkey_required',
					clientId: clientIdOf(interaction),
					providerId: refused.session.payload.upstream?.providerId,
					...(typeof asking === 'string' ? { resource: asking } : {}),
					request
				});
				return passkeyRequiredPage(interaction, refused, bucketId);
			}
			const variant = await refusalVariant(refused);
			if (variant === 'signIn') {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			/*
			 * The account signed in and the app, or the API it asked for, turned it away for want of a code: the person's
			 * activity keeps it, naming the API when only the API asks, as the page does.
			 */
			const asking = appRequiresCode(interaction)
				? undefined
				: interaction.payload.prompt?.details.api;
			noteSignInRefused({
				bucketId,
				accountId: refused.user._id,
				reason: 'code_required',
				clientId: clientIdOf(interaction),
				providerId: refused.session.payload.upstream?.providerId,
				...(typeof asking === 'string' ? { resource: asking } : {}),
				request
			});
			return codeRequiredServer(uid, {
				variant,
				email: refused.user.email,
				...(variant === 'provider' || variant === 'providerAsk'
					? { provider: providerNameOf(refused) }
					: {}),
				handOffTo: redirectUriOf(interaction),
				language: languageOf(interaction),
				switcher: switcherOf(interaction, CODE_REQUIRED_PAGE),
				...(await lookNamingApp(interaction, bucketId)),
				...(await apiRefusing(interaction)),
				...(await passkeyPlacement(refused))
			});
		}
	)
	.post(
		`ui/:uid/${CODE_REQUIRED_PAGE}`,
		async ({ params: { uid }, body, interaction, cookie, route, request }) => {
			if (!refusalOf(interaction)) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			/*
			 * Creating a passkey where an application requires one (specs/142 research R8): only where the page offers it, with
			 * the ceremony it prepared, by the offer's rules. The sign-in in progress is not raised: signing in with the new
			 * passkey is what meets the requirement.
			 */
			if (body.action === 'create') {
				const bucketId = await resolveBucketForRequest(
					clientIdOf(interaction),
					resourceOf(interaction),
					await addressedBucketOf(interaction)
				);
				const refused = await refusedSignIn(interaction, bucketId);
				const holder = interaction.payload.session?.uid;
				if (
					!refused?.bucket ||
					bucketId === ADMIN_BUCKET_ID ||
					!holder ||
					!requiresPasskey(interaction) ||
					(await passkeyRefusalVariant(interaction, refused)) !==
						'passkeyCreate'
				) {
					return Response.redirect(buildUIPath(uid, CODE_REQUIRED_PAGE), 303);
				}
				const made = await completeOffer(
					refused.bucket,
					refused.user,
					holderOfSession(holder),
					uid,
					body.credential ?? '',
					false,
					request
				);
				return passkeyRequiredPage(
					interaction,
					refused,
					bucketId,
					made.ok
						? { created: made.kind }
						: { refused: made.reason === 'exists' ? 'exists' : 'failed' }
				);
			}
			interaction.payload.result = {
				...(interaction.payload.result ?? {}),
				error: 'unmet_authentication_requirements',
				error_description: appRequiresPasskey(interaction)
					? REQUIRE_PASSKEY_DESCRIPTION
					: requiresPasskey(interaction)
						? API_PASSKEY_DESCRIPTION
						: appRequiresCode(interaction)
							? REQUIRE_CODE_DESCRIPTION
							: API_CODE_DESCRIPTION
			};
			return resume(interaction, cookie, { route, request });
		},
		{
			body: t.Object({
				action: t.Union([t.Literal('return'), t.Literal('create')]),
				credential: t.Optional(t.String({ maxLength: CREDENTIAL_FIELD_MAX }))
			})
		}
	)
	/*
	 * The passkey offer after a sign-in with a password (specs/141 contracts/sign-in-and-offer.md), reached only through
	 * the policy's last prompt: the person is signed in already, in the session this interaction carries. Opening it
	 * counts a showing, which starts the 30-day pause however the page is left (research R4); the ceremony is held by
	 * that browser session, so a conditional passkey made here can be confirmed only in it (research R7).
	 */
	.get(
		'ui/:uid/passkey-offer',
		async ({ params: { uid }, interaction, cookie, route, request }) => {
			const offer = await offerAt(interaction);
			if (!offer) return Response.redirect(buildUILoginPath(uid), 303);
			/* A condition changed since the prompt: on to the app, as if the offer had never been due. */
			const counted = interaction.payload.passkeyOfferCounted === true;
			if (offer.mode === 'campaign') {
				if (!(await campaignDue(offer.bucket, offer.user))) {
					interaction.payload.result = { passkeyOffer: 'skipped' };
					return resume(interaction, cookie, { route, request });
				}
				if (!counted) {
					await noteCampaignShown(offer.bucket._id, offer.user._id);
					interaction.payload.passkeyOfferCounted = true;
					await interaction.persist();
				}
				const fresh = await getUserStore(offer.bucket._id).find(offer.user._id);
				return offerPage(
					interaction,
					fresh ? { ...offer, user: fresh } : offer,
					{}
				);
			}
			if (
				!(await offerable(offer.bucket, offer.user, { thisShowing: counted }))
			) {
				interaction.payload.result = { passkeyOffer: 'skipped' };
				return resume(interaction, cookie, { route, request });
			}
			/* Counted once per sign-in: a reload, or a second request for the page, is the same showing. */
			const before = offer.user.passkeyOffer?.shown ?? 0;
			let shown = before;
			if (!counted) {
				await noteOfferShown(offer.bucket._id, offer.user._id);
				interaction.payload.passkeyOfferCounted = true;
				await interaction.persist();
				shown = before + 1;
			}
			return offerPage(interaction, offer, { askNever: shown >= 2 });
		}
	)
	.post(
		'ui/:uid/passkey-offer',
		async ({ params: { uid }, body, interaction, cookie, route, request }) => {
			const finish = async (outcome: 'declined' | 'created') => {
				interaction.payload.result = { passkeyOffer: outcome };
				return resume(interaction, cookie, { route, request });
			};
			const offer = await offerAt(interaction);
			if (!offer) return Response.redirect(buildUILoginPath(uid), 303);
			switch (body.action) {
				case 'continue':
					return finish('created');
				case 'not_now':
					if (offer.mode === 'campaign') {
						return offerPage(interaction, offer, {});
					}
					return finish('declined');
				case 'never':
					if (offer.mode === 'campaign') {
						return offerPage(interaction, offer, {});
					}
					await declineOffers(offer.bucket._id, offer.user._id);
					return finish('declined');
				case 'skip': {
					if (offer.mode !== 'campaign') {
						return finish('declined');
					}
					const skips = campaignSkipState(offer.user);
					if (!skips.canSkip) {
						return offerPage(interaction, offer, {});
					}
					await noteCampaignSkip(offer.bucket._id, offer.user._id);
					return finish('declined');
				}
				case 'unsupported':
					if (offer.mode !== 'campaign') {
						return finish('declined');
					}
					// Unsupported devices continue without burning a skip (specs/145 FR-019).
					return finish('declined');
				case 'create': {
					const made = await completeOffer(
						offer.bucket,
						offer.user,
						offer.holder,
						uid,
						body.credential ?? '',
						body.silent === '1',
						request
					);
					if (made.ok) {
						return offerPage(interaction, offer, {
							created: { conditional: made.kind === 'conditional' }
						});
					}
					/* A new ceremony on the same showing: a refused create is not a second showing. */
					return offerPage(interaction, offer, {
						askNever:
							offer.mode === 'offer' &&
							(offer.user.passkeyOffer?.shown ?? 0) >= 2,
						refused: made.reason === 'exists' ? 'exists' : 'failed'
					});
				}
			}
		},
		{
			body: t.Object({
				action: t.Union([
					t.Literal('create'),
					t.Literal('not_now'),
					t.Literal('never'),
					t.Literal('skip'),
					t.Literal('unsupported'),
					t.Literal('continue')
				]),
				credential: t.Optional(t.String({ maxLength: CREDENTIAL_FIELD_MAX })),
				silent: t.Optional(t.String({ maxLength: 8 }))
			})
		}
	)
	/*
	 * Leg one of a federated sign-in. Declares its own `params` schema, and that is load-bearing rather than
	 * tidy: the guard above declares only `uid`, and a two-parameter route under it answers **422 without
	 * ever reaching the handler** — measured, not assumed (specs/022-oidc-federation-login/research.md D2).
	 * The same family as Elysia's query handling on the audit route: a declared schema on a request parameter
	 * describes what the framework will do with the value, and an undeclared one is not merely ignored.
	 */
	.get(
		'ui/:uid/federation/:providerId/start',
		async ({ params: { uid, providerId }, interaction }) => {
			const clientId = clientIdOf(interaction);
			// The bucket comes from the client that began the interaction, never from the request: a bucket
			// taken from a parameter would let anyone aim this at any tenant's provider.
			const bucketId = await resolveBucketForRequest(
				clientId,
				resourceOf(interaction),
				await addressedBucketOf(interaction)
			);
			const bucket = await getBucketStore().find(bucketId);
			/*
			 * `providerId` is optional in the merged params type because the shared guard declares it that way
			 * (it has to — see the guard). This path always supplies it, so the check is narrowing rather than
			 * logic; asserting instead would be claiming a guarantee the type does not carry, and answering as
			 * unserved is the correct response either way.
			 */
			const provider = providerId
				? findEnabledProvider(bucket, providerId)
				: undefined;

			// Unknown, disabled, or another bucket's — answered as unserved, so a probe learns nothing about
			// which providers a bucket holds.
			if (!provider) {
				throw new UnservedPath();
			}

			let metadata;
			try {
				// Discovered, or supplied by the catalogue for the one provider that publishes no metadata.
				metadata = await upstreamMetadata(provider);
			} catch (err) {
				if (err instanceof DiscoveryError) {
					eventBus.emit('federation.upstream.error', {
						providerId: provider.id,
						reason: err.reason
					});
					return federationUpstreamPage(languageOf(interaction));
				}
				throw err;
			}

			/*
			 * A provider linked to a connected service also asks for the service's scopes (specs/120 R4), and only
			 * while a keyring is in use: without one nothing could be kept, so nothing more is asked.
			 */
			const keeping = activeKeyring()
				? serviceKeepingFor(bucket, provider.id)
				: undefined;
			const secrets = await openPending({
				interactionUid: uid,
				bucketId,
				providerId: provider.id,
				withPkce: supportsPkce(metadata, provider),
				...(keeping ? { keepFor: keeping.id } : {})
			});

			/*
			 * A sign-in demanded fresh — `prompt=login`, or a `max_age` the session is older than — is asked of the
			 * provider fresh too (specs/124 FR-021): otherwise its own session answers at once, and a person who has not
			 * signed in for hours would count as having just done so.
			 */
			const fresh = freshSignInParams(interaction);
			const kept = keeping ? keepRequest(keeping) : undefined;
			const extra =
				Object.keys(fresh).length > 0
					? {
							scopes: kept?.scopes ?? [],
							params: { ...(kept?.params ?? {}), ...fresh }
						}
					: kept;
			return Response.redirect(
				/* The callback the upstream returns to belongs to this bucket, and is the address its
				 * provider record was registered with. */
				authorizationUrl(
					provider,
					metadata,
					secrets,
					await issuingBucket(bucketId),
					extra
				),
				303
			);
		},
		{ params: t.Object({ uid: t.String(), providerId: t.String() }) }
	)
	/*
	 * Leg three: back inside the interaction, where the strict cookie applies again because leg two
	 * redirected same-site. From here on the flow is identical to a password sign-in by construction — the
	 * same `result.login` and the same `resume()`.
	 */
	.get(
		'ui/:uid/federation/complete',
		async ({ params: { uid }, query, interaction, cookie, route, request }) => {
			const handoff = await consumeHandoff(query.ref, uid);
			if (!handoff?.accountId) {
				return federationExpiredPage(languageOf(interaction));
			}

			const clientId = clientIdOf(interaction);
			const bucketId = await resolveBucketForRequest(
				clientId,
				resourceOf(interaction),
				await addressedBucketOf(interaction)
			);
			const user = await getUserStore(bucketId).find(handoff.accountId);
			// Re-read rather than trusted from the record: an account frozen between hops must not sign in.
			if (!user || !canSignIn(user)) {
				if (user) {
					noteSignInRefused({
						bucketId,
						accountId: user._id,
						reason: 'provider_closed',
						clientId,
						providerId: handoff.link?.providerId,
						request
					});
				}
				return federationInactivePage(languageOf(interaction));
			}

			/*
			 * The address matched an account holding only a password. Nobody is signed in: the identity is
			 * kept on the interaction, whose cookie this hop is bound to, until the sign-in completes as that
			 * account at one of the password doors.
			 */
			if (handoff.link) {
				interaction.payload.pendingLink = {
					accountId: user._id,
					bucketId,
					...handoff.link
				};
				await interaction.persist();
				const linkBucket = await getBucketStore().find(bucketId);
				return Response.redirect(
					buildUILoginPath(
						uid,
						linkBucket?.passwordLogin === false
							? NOTICE_FEDERATION_LINK_PASSKEY
							: NOTICE_FEDERATION_LINK
					),
					303
				);
			}

			const bucket = await getBucketStore().find(bucketId);
			if (bucket?.emailVerificationRequired && !user.verified) {
				/*
				 * The same refusal a password sign-in meets, reusing the same challenge and the same notice
				 * spec 021 made real. A second verification flow would be two answers to a settled question.
				 */
				try {
					const { id, method } = await issueAndSend(user, bucket, {
						language: languageOf(interaction)
					});
					if (method === 'code') {
						return Response.redirect(
							`/verify-email/code?ref=${encodeURIComponent(id)}`,
							303
						);
					}
				} catch {
					return federationUpstreamPage(languageOf(interaction));
				}
				return Response.redirect(buildUILoginPath(uid, NOTICE_VERIFY), 303);
			}

			interaction.payload.result = {
				// No `transient`: there is no "remember me" on a federated sign-in. No `amr` either: this
				// server observed no method of its own (lib/consts/amr.ts).
				login: {
					accountId: user._id,
					acr: configuration.acrMap.federated,
					...(handoff.upstream ? { upstream: handoff.upstream } : {})
				}
			};
			/*
			 * Only on this path, where the sign-in completes for this account (specs/120 R7): the password and
			 * verification doors above return first, so a paused sign-in keeps nothing.
			 */
			if (handoff.kept) {
				await keepFromSignIn({
					bucketId,
					accountId: user._id,
					providerId: handoff.upstream?.providerId,
					kept: handoff.kept
				});
			}
			await settlePendingLink(interaction.payload, bucketId);
			return resume(interaction, cookie, { route, request });
		},
		{
			params: t.Object({ uid: t.String() }),
			query: t.Object({ ref: t.String() })
		}
	)
	/*
	 * "Send the link again", for a sign-in that already proved the password of an unverified account.
	 * It takes nothing from the request: the account is the one this interaction recorded, so the button
	 * can mail only the person who just typed that account's password, and only within the resend
	 * cooldown and daily cap. Always a fresh link — asking says the last one did not arrive.
	 */
	.post(
		'ui/:uid/verification/resend',
		async ({ params: { uid }, interaction, request }) => {
			const admission = await admitMailRequest(request);
			if (!admission.admitted) {
				return Response.redirect(
					buildUILoginPath(uid, NOTICE_MAIL_LIMITED),
					303
				);
			}
			const pending = interaction.payload.pendingVerification;
			const bucket = pending
				? await getBucketStore().find(pending.bucketId)
				: null;
			const user =
				pending && bucket
					? await getUserStore(pending.bucketId).find(pending.accountId)
					: null;
			if (!bucket || !user || user.verified || !canSignIn(user)) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			const sent = await sendOnDemand(user, bucket, {
				language: languageOf(interaction),
				reuseOutstanding: false
			});
			const notice =
				sent.outcome === 'sent' || sent.outcome === 'outstanding'
					? NOTICE_VERIFY_RESENT
					: sent.outcome === 'rate_limited'
						? NOTICE_VERIFY_RECENT
						: NOTICE_VERIFY_UNSENT;
			return Response.redirect(buildUILoginPath(uid, notice), 303);
		}
	)
	.get('ui/:uid/forgot-password', async ({ params: { uid }, interaction }) => {
		const closed = await passwordDoorClosed(interaction, uid);
		// There is no password to reset, so offering the form would be a dead end dressed as help.
		return (
			closed ??
			resetRequestPage(
				uid,
				undefined,
				languageOf(interaction),
				switcherOf(interaction, 'forgot-password')
			)
		);
	})
	.post(
		'ui/:uid/forgot-password',
		async ({ body, params: { uid }, interaction, request }) => {
			// First, before any lookup: the refusal must not depend on what a lookup would have found.
			const admission = await admitMailRequest(request);
			if (!admission.admitted) {
				const language = languageOf(interaction);
				return mailLimitedResponse(
					resetRequestPage(
						uid,
						PLAIN_TEXTS[language].verify.messages.callerLimit,
						language,
						switcherOf(interaction, 'forgot-password')
					),
					admission.retryAfter
				);
			}
			const clientId = clientIdOf(interaction);
			const closed = await passwordDoorClosed(interaction, uid);
			if (closed) return closed;

			/*
			 * The bucket comes from the client that started this interaction, never from the request. A
			 * `client_id` taken from the form would let anyone aim the lookup at any bucket, which turns a
			 * reset form into a cross-bucket address prober.
			 */
			const bucketId = await resolveBucketForRequest(
				clientId,
				resourceOf(interaction),
				await addressedBucketOf(interaction)
			);
			/*
			 * One page for every outcome — sent, not sent, or held back by the per-address cooldown or daily
			 * cap. The throttle exists only for an address that has an account (nothing is stored for one that
			 * does not), so a "please wait" page was itself the answer to "does this address have an account
			 * here?": asking twice within a minute told anybody. The limits still apply, silently, and the
			 * page says what they are.
			 */
			await requestPasswordReset(body.email, bucketId, languageOf(interaction));
			return resetRequestAcceptedPage(languageOf(interaction));
		},
		{
			body: t.Object({
				email: t.String()
			})
		}
	)
	/*
	 * The bucket is resolved on the GET as well as the POST: a form that can only be refused on
	 * submission is a dead end dressed as an invitation, and the two extra reads are point lookups.
	 */
	.get(
		'ui/:uid/registration',
		async ({ params: { uid }, interaction, signsInto }) => {
			const clientId = clientIdOf(interaction);
			const bucket = await getBucketStore().find(
				await resolveBucketForRequest(
					clientId,
					resourceOf(interaction),
					await addressedBucketOf(interaction)
				)
			);
			/* Closed by the project, or paused by its plan's active-user cap (specs/102): one page, naming neither. */
			const signUpsClosed =
				bucket !== null &&
				(!bucket.registrationOpen || (await signUpsPaused(bucket)));
			const passkeySignUp = bucket !== null && passkeysAccepted(bucket);
			/*
			 * An application that asked for `prompt=create` was sent here without knowing whether this project
			 * takes sign-ups, and the specification leaves a refusal undefined. Its user is offered the sign-in
			 * page instead — the same request, completed another way — rather than a page with no way forward.
			 */
			if (
				createRequested(interaction) &&
				(signUpsClosed || (bucket?.passwordLogin === false && !passkeySignUp))
			) {
				return Response.redirect(`/ui/${uid}/login`, 303);
			}
			if (signUpsClosed) {
				return registrationClosedPage(languageOf(interaction));
			}
			if (bucket?.passwordLogin === false) {
				if (passkeySignUp) {
					return Response.redirect(
						buildUIPath(uid, 'registration/passkey'),
						303
					);
				}
				return passwordLoginClosedPage(uid, languageOf(interaction));
			}
			return registrationServer(uid, {
				handOffTo: redirectUriOf(interaction),
				language: languageOf(interaction),
				switcher: switcherOf(interaction, 'registration'),
				passkeyRegistration: passkeySignUp && (await mailDeliveryConfigured()),
				...(await signInLook(interaction, signsInto))
			});
		}
	)
	/*
	 * Pre-account passkey registration (specs/145 Q2=A, S4): proves mailbox ownership via the project's
	 * `verificationMethod` (`link` or `code`) before creating any account, then runs WebAuthn creation and signs in.
	 */
	.get(
		'ui/:uid/registration/passkey',
		async ({ params: { uid }, interaction, signsInto }) => {
			const language = languageOf(interaction);
			const bucket = await getBucketStore().find(signsInto);
			if (
				!bucket ||
				!bucket.registrationOpen ||
				(await signUpsPaused(bucket))
			) {
				return registrationClosedPage(language);
			}
			if (!passkeysAccepted(bucket)) {
				return Response.redirect(
					bucket.passwordLogin
						? buildUIPath(uid, 'registration')
						: buildUILoginPath(uid),
					303
				);
			}
			const service = shownNameOf(bucket);
			const unavailable = !(await mailDeliveryConfigured());
			return passkeyRegisterEmailPage({
				language,
				service,
				action: buildUIPath(uid, 'registration/passkey'),
				loginHref: buildUILoginPath(uid),
				...(bucket.passwordLogin
					? { passwordHref: buildUIPath(uid, 'registration') }
					: {}),
				unavailable
			});
		}
	)
	.post(
		'ui/:uid/registration/passkey',
		async ({ body, params: { uid }, interaction, signsInto, request }) => {
			const language = languageOf(interaction);
			const bucket = await getBucketStore().find(signsInto);
			if (!bucket) return registrationClosedPage(language);
			const service = shownNameOf(bucket);
			const origin = new URL(request.url).origin;
			const started = await startPasskeyRegistration({
				bucket,
				email: body.email,
				holder: uid,
				language,
				request,
				linkUrlFor: (token) =>
					`${origin}${buildUIPath(uid, 'registration/passkey/verify')}?token=${encodeURIComponent(token)}`
			});
			const common = {
				language,
				service,
				action: buildUIPath(uid, 'registration/passkey'),
				loginHref: buildUILoginPath(uid),
				...(bucket.passwordLogin
					? { passwordHref: buildUIPath(uid, 'registration') }
					: {})
			};
			if (!started.ok) {
				if (started.reason === 'mail_limited') {
					return mailLimitedResponse(
						passkeyRegisterEmailPage({
							...common,
							email: body.email,
							error: SIGN_IN_TEXTS[language].errors.mailLimited
						}),
						started.retryAfter
					);
				}
				if (started.reason === 'closed') {
					return registrationClosedPage(language);
				}
				if (started.reason === 'unavailable') {
					return passkeyRegisterEmailPage({
						...common,
						unavailable: true,
						status: 400
					});
				}
				return passkeyRegisterEmailPage({
					...common,
					email: body.email,
					error: SIGN_IN_TEXTS[language].passkeyRegister.invalidLink,
					status: 400
				});
			}
			if (started.method === 'code') {
				interaction.payload.passkeyRegistration = {
					id: started.id,
					email: started.email,
					method: 'code',
					verified: false,
					exp: started.exp
				};
				await interaction.persist();
				return passkeyRegisterCodePage({
					language,
					email: started.email,
					action: buildUIPath(uid, 'registration/passkey/code'),
					loginHref: buildUILoginPath(uid)
				});
			}
			return passkeyRegisterSentPage({
				language,
				email: started.email,
				loginHref: buildUILoginPath(uid)
			});
		},
		{ body: t.Object({ email: t.String() }) }
	)
	.get(
		'ui/:uid/registration/passkey/verify',
		async ({ params: { uid }, query, interaction, signsInto }) => {
			const language = languageOf(interaction);
			const bucket = await getBucketStore().find(signsInto);
			if (
				!bucket ||
				!bucket.registrationOpen ||
				(await signUpsPaused(bucket))
			) {
				return registrationClosedPage(language);
			}
			const loaded = await loadRegistrationLink(
				query.token ?? '',
				signsInto,
				uid
			);
			if (!loaded) {
				return passkeyRegisterErrorPage({
					language,
					message: SIGN_IN_TEXTS[language].passkeyRegister.invalidLink,
					loginHref: buildUILoginPath(uid)
				});
			}
			const ceremony = await prepareRegistrationCeremony(
				bucket,
				loaded.challenge.email
			);
			interaction.payload.passkeyRegistration = {
				id: loaded.id,
				email: loaded.challenge.email,
				method: 'link',
				verified: true,
				userId: ceremony.userId,
				challenge: ceremony.challenge,
				rpId: ceremony.rpId,
				origin: ceremony.origin,
				exp: loaded.challenge.exp
			};
			await interaction.persist();
			return passkeyRegisterCreatePage({
				language,
				email: loaded.challenge.email,
				action: buildUIPath(uid, 'registration/passkey/create'),
				options: JSON.stringify(ceremony.options),
				script: versionedAsset('passkeyButton.js'),
				loginHref: buildUILoginPath(uid),
				...(bucket.passwordLogin
					? { passwordHref: buildUIPath(uid, 'registration') }
					: {})
			});
		},
		{ query: t.Object({ token: t.Optional(t.String()) }) }
	)
	.post(
		'ui/:uid/registration/passkey/code',
		async ({ body, params: { uid }, interaction, signsInto }) => {
			const language = languageOf(interaction);
			const T = SIGN_IN_TEXTS[language].passkeyRegister;
			const pending = interaction.payload.passkeyRegistration;
			if (!pending) {
				return passkeyRegisterErrorPage({
					language,
					message: T.invalidLink,
					loginHref: buildUILoginPath(uid)
				});
			}
			const verified = await verifyRegistrationCode(
				pending.id,
				body.code,
				signsInto,
				uid
			);
			if (!verified.ok) {
				if (verified.reason === 'wrong') {
					return passkeyRegisterCodePage({
						language,
						email: pending.email,
						action: buildUIPath(uid, 'registration/passkey/code'),
						loginHref: buildUILoginPath(uid),
						error: T.codeInvalid
					});
				}
				delete interaction.payload.passkeyRegistration;
				await interaction.persist();
				return passkeyRegisterErrorPage({
					language,
					message:
						verified.reason === 'too_many' ? T.codeTooMany : T.invalidLink,
					loginHref: buildUILoginPath(uid)
				});
			}
			const bucket = await getBucketStore().find(signsInto);
			if (
				!bucket ||
				!bucket.registrationOpen ||
				(await signUpsPaused(bucket))
			) {
				return registrationClosedPage(language);
			}
			const ceremony = await prepareRegistrationCeremony(
				bucket,
				verified.challenge.email
			);
			interaction.payload.passkeyRegistration = {
				id: pending.id,
				email: verified.challenge.email,
				method: 'code',
				verified: true,
				userId: ceremony.userId,
				challenge: ceremony.challenge,
				rpId: ceremony.rpId,
				origin: ceremony.origin,
				exp: pending.exp
			};
			await interaction.persist();
			return Response.redirect(
				buildUIPath(uid, 'registration/passkey/create'),
				303
			);
		},
		{ body: t.Object({ code: t.String() }) }
	)
	.get(
		'ui/:uid/registration/passkey/create',
		async ({ params: { uid }, interaction, signsInto }) => {
			const language = languageOf(interaction);
			const pending = interaction.payload.passkeyRegistration;
			if (!pending?.verified) {
				return Response.redirect(buildUIPath(uid, 'registration/passkey'), 303);
			}
			const bucket = await getBucketStore().find(signsInto);
			if (
				!bucket ||
				!bucket.registrationOpen ||
				(await signUpsPaused(bucket)) ||
				!passkeysAccepted(bucket)
			) {
				return registrationClosedPage(language);
			}
			const ceremony = await prepareRegistrationCeremony(bucket, pending.email);
			interaction.payload.passkeyRegistration = {
				...pending,
				userId: ceremony.userId,
				challenge: ceremony.challenge,
				rpId: ceremony.rpId,
				origin: ceremony.origin
			};
			await interaction.persist();
			return passkeyRegisterCreatePage({
				language,
				email: pending.email,
				action: buildUIPath(uid, 'registration/passkey/create'),
				options: JSON.stringify(ceremony.options),
				script: versionedAsset('passkeyButton.js'),
				loginHref: buildUILoginPath(uid),
				...(bucket.passwordLogin
					? { passwordHref: buildUIPath(uid, 'registration') }
					: {})
			});
		}
	)
	.post(
		'ui/:uid/registration/passkey/create',
		async ({
			body,
			params: { uid },
			interaction,
			signsInto,
			cookie,
			route,
			request
		}) => {
			const language = languageOf(interaction);
			const T = SIGN_IN_TEXTS[language].passkeyRegister;
			const pending = interaction.payload.passkeyRegistration;
			if (
				!pending?.verified ||
				!pending.userId ||
				!pending.challenge ||
				!pending.rpId ||
				!pending.origin
			) {
				return passkeyRegisterErrorPage({
					language,
					message: T.invalidLink,
					loginHref: buildUILoginPath(uid)
				});
			}
			const bucket = await getBucketStore().find(signsInto);
			if (!bucket) return registrationClosedPage(language);
			const done = await completePasskeyRegistration({
				bucket,
				challengeId: pending.id,
				holder: uid,
				ceremony: {
					userId: pending.userId,
					challenge: pending.challenge,
					rpId: pending.rpId,
					origin: pending.origin
				},
				credential: body.credential,
				request
			});
			if (!done.ok) {
				if (
					done.reason === 'expired' ||
					done.reason === 'closed' ||
					done.reason === 'duplicate'
				) {
					delete interaction.payload.passkeyRegistration;
					await interaction.persist();
					if (done.reason === 'closed') {
						return registrationClosedPage(language);
					}
					return passkeyRegisterErrorPage({
						language,
						message: T.invalidLink,
						loginHref: buildUILoginPath(uid)
					});
				}
				const ceremony = await prepareRegistrationCeremony(
					bucket,
					pending.email
				);
				interaction.payload.passkeyRegistration = {
					...pending,
					userId: ceremony.userId,
					challenge: ceremony.challenge,
					rpId: ceremony.rpId,
					origin: ceremony.origin
				};
				await interaction.persist();
				return passkeyRegisterCreatePage({
					language,
					email: pending.email,
					action: buildUIPath(uid, 'registration/passkey/create'),
					options: JSON.stringify(ceremony.options),
					script: versionedAsset('passkeyButton.js'),
					loginHref: buildUILoginPath(uid),
					...(bucket.passwordLogin
						? { passwordHref: buildUIPath(uid, 'registration') }
						: {}),
					error: SIGN_IN_TEXTS[language].passkeyOffer.failed
				});
			}
			delete interaction.payload.passkeyRegistration;
			if (signsInto === ADMIN_BUCKET_ID) {
				await registeredAdministrator(done.user);
			}
			interaction.payload.result = {
				login: {
					accountId: done.user._id,
					transient: false,
					amr: [...AMR_FOR_METHOD.passkey],
					acr: configuration.acrMap[DISTINCTION_FOR_METHOD.passkey]
				}
			};
			await settlePendingLink(interaction.payload, signsInto);
			return resume(interaction, cookie, { route, request });
		},
		{
			body: t.Object({
				credential: t.String({ maxLength: CREDENTIAL_FIELD_MAX })
			})
		}
	)
	/*
	 * Self-service passkey recovery (specs/145 Q1=A, S3): opt-in on non-admin projects, browser-bound 10-minute email
	 * link, mandatory TOTP gate whenever enrolled, no auto-sign-in, and 72-hour `multi_factor` ACR cap.
	 */
	.get(
		'ui/:uid/passkey-recovery',
		async ({ params: { uid }, interaction, signsInto }) => {
			const bucket = await getBucketStore().find(signsInto);
			if (!selfServicePasskeyRecoveryAllowed(bucket)) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			return passkeyRecoveryRequestPage({
				language: languageOf(interaction),
				action: buildUIPath(uid, 'passkey-recovery'),
				loginHref: buildUILoginPath(uid)
			});
		}
	)
	.post(
		'ui/:uid/passkey-recovery',
		async ({ body, params: { uid }, interaction, signsInto, request }) => {
			const language = languageOf(interaction);
			const bucket = await getBucketStore().find(signsInto);
			const origin = new URL(request.url).origin;
			const sent = await requestPasskeyRecovery({
				bucket,
				email: body.email,
				holder: uid,
				language,
				request,
				urlFor: (token) =>
					`${origin}${buildUIPath(uid, 'passkey-recovery/verify')}?token=${encodeURIComponent(token)}`
			});
			if (!sent.ok) {
				return mailLimitedResponse(
					passkeyRecoveryRequestPage({
						language,
						action: buildUIPath(uid, 'passkey-recovery'),
						loginHref: buildUILoginPath(uid),
						email: body.email,
						error: SIGN_IN_TEXTS[language].errors.mailLimited
					}),
					sent.retryAfter
				);
			}
			return passkeyRecoverySentPage({
				language,
				email: body.email.trim(),
				loginHref: buildUILoginPath(uid)
			});
		},
		{ body: t.Object({ email: t.String() }) }
	)
	.get(
		'ui/:uid/passkey-recovery/verify',
		async ({ params: { uid }, query, interaction, signsInto }) => {
			const language = languageOf(interaction);
			const bucket = await getBucketStore().find(signsInto);
			const loaded = await loadRecoveryLink(query.token ?? '', bucket, uid);
			if (!loaded || !bucket) {
				return passkeyRecoveryInvalidPage({
					language,
					loginHref: buildUILoginPath(uid)
				});
			}
			if (loaded.user.totp !== undefined) {
				interaction.payload.passkeyRecovery = {
					id: loaded.id,
					accountId: loaded.user._id,
					email: loaded.user.email,
					totpVerified: false,
					totpAttempts: 0,
					exp: loaded.record.exp
				};
				await interaction.persist();
				return passkeyRecoveryTotpPage({
					language,
					action: buildUIPath(uid, 'passkey-recovery/totp'),
					loginHref: buildUILoginPath(uid)
				});
			}
			const ceremony = await prepareRecoveryCeremony(bucket, loaded.user);
			interaction.payload.passkeyRecovery = {
				id: loaded.id,
				accountId: loaded.user._id,
				email: loaded.user.email,
				totpVerified: true,
				totpAttempts: 0,
				userId: ceremony.userId,
				challenge: ceremony.challenge,
				rpId: ceremony.rpId,
				origin: ceremony.origin,
				exp: loaded.record.exp
			};
			await interaction.persist();
			return passkeyRecoveryCreatePage({
				language,
				email: loaded.user.email,
				action: buildUIPath(uid, 'passkey-recovery/create'),
				options: JSON.stringify(ceremony.options),
				script: versionedAsset('passkeyButton.js'),
				loginHref: buildUILoginPath(uid)
			});
		},
		{ query: t.Object({ token: t.Optional(t.String()) }) }
	)
	.post(
		'ui/:uid/passkey-recovery/totp',
		async ({ body, params: { uid }, interaction, signsInto }) => {
			const language = languageOf(interaction);
			const pending = interaction.payload.passkeyRecovery;
			if (!pending || pending.totpVerified) {
				return passkeyRecoveryInvalidPage({
					language,
					loginHref: buildUILoginPath(uid)
				});
			}
			const attempts = pending.totpAttempts ?? 0;
			if (attempts >= MAX_ATTEMPTS_PER_INTERACTION) {
				delete interaction.payload.passkeyRecovery;
				await interaction.persist();
				return passkeyRecoveryInvalidPage({
					language,
					loginHref: buildUILoginPath(uid)
				});
			}
			const outcome = await verifyForAccount(
				signsInto,
				pending.accountId,
				body.code
			);
			if (!outcome.ok) {
				interaction.payload.passkeyRecovery = {
					...pending,
					totpAttempts: attempts + 1
				};
				await interaction.persist();
				return passkeyRecoveryTotpPage({
					language,
					action: buildUIPath(uid, 'passkey-recovery/totp'),
					loginHref: buildUILoginPath(uid),
					error: invalidCode(interaction)
				});
			}
			const bucket = await getBucketStore().find(signsInto);
			const user = bucket
				? await getUserStore(signsInto).find(pending.accountId)
				: null;
			if (!bucket || !user || !selfServicePasskeyRecoveryAllowed(bucket)) {
				return passkeyRecoveryInvalidPage({
					language,
					loginHref: buildUILoginPath(uid)
				});
			}
			const ceremony = await prepareRecoveryCeremony(bucket, user);
			interaction.payload.passkeyRecovery = {
				...pending,
				totpVerified: true,
				userId: ceremony.userId,
				challenge: ceremony.challenge,
				rpId: ceremony.rpId,
				origin: ceremony.origin
			};
			await interaction.persist();
			return Response.redirect(
				buildUIPath(uid, 'passkey-recovery/create'),
				303
			);
		},
		{ body: t.Object({ code: t.String() }) }
	)
	.get(
		'ui/:uid/passkey-recovery/create',
		async ({ params: { uid }, interaction, signsInto }) => {
			const language = languageOf(interaction);
			const pending = interaction.payload.passkeyRecovery;
			if (!pending?.totpVerified) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			const bucket = await getBucketStore().find(signsInto);
			const user = bucket
				? await getUserStore(signsInto).find(pending.accountId)
				: null;
			if (!bucket || !user || !selfServicePasskeyRecoveryAllowed(bucket)) {
				return passkeyRecoveryInvalidPage({
					language,
					loginHref: buildUILoginPath(uid)
				});
			}
			const ceremony = await prepareRecoveryCeremony(bucket, user);
			interaction.payload.passkeyRecovery = {
				...pending,
				userId: ceremony.userId,
				challenge: ceremony.challenge,
				rpId: ceremony.rpId,
				origin: ceremony.origin
			};
			await interaction.persist();
			return passkeyRecoveryCreatePage({
				language,
				email: user.email,
				action: buildUIPath(uid, 'passkey-recovery/create'),
				options: JSON.stringify(ceremony.options),
				script: versionedAsset('passkeyButton.js'),
				loginHref: buildUILoginPath(uid)
			});
		}
	)
	.post(
		'ui/:uid/passkey-recovery/create',
		async ({ body, params: { uid }, interaction, signsInto, request }) => {
			const language = languageOf(interaction);
			const pending = interaction.payload.passkeyRecovery;
			if (
				!pending?.totpVerified ||
				!pending.userId ||
				!pending.challenge ||
				!pending.rpId ||
				!pending.origin
			) {
				return passkeyRecoveryInvalidPage({
					language,
					loginHref: buildUILoginPath(uid)
				});
			}
			const bucket = await getBucketStore().find(signsInto);
			const done = await completePasskeyRecovery({
				bucket,
				challengeId: pending.id,
				holder: uid,
				totpVerified: pending.totpVerified,
				ceremony: {
					userId: pending.userId,
					challenge: pending.challenge,
					rpId: pending.rpId,
					origin: pending.origin
				},
				credential: body.credential,
				request
			});
			if (!done.ok) {
				if (
					done.reason === 'expired' ||
					done.reason === 'full' ||
					done.reason === 'totp_required'
				) {
					delete interaction.payload.passkeyRecovery;
					await interaction.persist();
					return passkeyRecoveryInvalidPage({
						language,
						loginHref: buildUILoginPath(uid)
					});
				}
				const user = bucket
					? await getUserStore(signsInto).find(pending.accountId)
					: null;
				if (!bucket || !user) {
					return passkeyRecoveryInvalidPage({
						language,
						loginHref: buildUILoginPath(uid)
					});
				}
				const ceremony = await prepareRecoveryCeremony(bucket, user);
				interaction.payload.passkeyRecovery = {
					...pending,
					userId: ceremony.userId,
					challenge: ceremony.challenge,
					rpId: ceremony.rpId,
					origin: ceremony.origin
				};
				await interaction.persist();
				return passkeyRecoveryCreatePage({
					language,
					email: user.email,
					action: buildUIPath(uid, 'passkey-recovery/create'),
					options: JSON.stringify(ceremony.options),
					script: versionedAsset('passkeyButton.js'),
					loginHref: buildUILoginPath(uid),
					error:
						done.reason === 'exists'
							? SIGN_IN_TEXTS[language].passkeyOffer.exists
							: SIGN_IN_TEXTS[language].passkeyOffer.failed
				});
			}
			delete interaction.payload.passkeyRecovery;
			await interaction.persist();
			// Recovery never auto-signs-in (specs/145 FR-012): the person signs in explicitly with their new passkey.
			return passkeyRecoveryDonePage({
				language,
				loginHref: buildUILoginPath(uid)
			});
		},
		{
			body: t.Object({
				credential: t.String({ maxLength: CREDENTIAL_FIELD_MAX })
			})
		}
	)
	.post(
		'ui/:uid/registration',
		async ({ body, params: { uid }, interaction, request }) => {
			// First, before the account exists: a refused sign-up leaves nothing behind.
			const admission = await admitMailRequest(request);
			if (!admission.admitted) {
				const language = languageOf(interaction);
				return mailLimitedResponse(
					registrationServer(uid, {
						errorMessage: SIGN_IN_TEXTS[language].errors.mailLimited,
						email: body.email,
						handOffTo: redirectUriOf(interaction),
						language,
						switcher: switcherOf(interaction, 'registration')
					}),
					admission.retryAfter
				);
			}
			const clientId = clientIdOf(interaction);
			// Ahead of the non-committal existing-address handling below, deliberately.
			const closed = await passwordDoorClosed(interaction, uid);
			if (closed) return closed;

			const bucketId = await resolveBucketForRequest(
				clientId,
				resourceOf(interaction),
				await addressedBucketOf(interaction)
			);
			const bucket = await getBucketStore().find(bucketId);

			// A closed bucket accepts no self-service sign-ups: no account, no email. Nor does one whose plan's
			// active-user cap is reached (specs/102).
			if (
				bucket &&
				(!bucket.registrationOpen || (await signUpsPaused(bucket)))
			) {
				return registrationClosedPage(languageOf(interaction));
			}

			// The user's own form comes back with their address still in it. Neither password is echoed,
			// into the markup or the props.
			if (body.password !== body.confirmPassword) {
				return registrationServer(uid, {
					errorMessage:
						SIGN_IN_TEXTS[languageOf(interaction)].errors.passwordsDiffer,
					email: body.email,
					handOffTo: redirectUriOf(interaction),
					language: languageOf(interaction),
					switcher: switcherOf(interaction, 'registration'),
					...(await signInLook(interaction, bucketId))
				});
			}
			// Before the existing-address branch, so a password outside the length bounds is refused the
			// same way whether or not the address is taken — answering it differently would say which one it is.
			const minLength =
				bucketId === ADMIN_BUCKET_ID
					? ADMIN_PASSWORD_MIN_LENGTH
					: END_USER_PASSWORD_MIN_LENGTH;
			if (body.password.length < minLength) {
				return registrationServer(uid, {
					errorMessage: passwordTooShort(languageOf(interaction), minLength),
					email: body.email,
					handOffTo: redirectUriOf(interaction),
					language: languageOf(interaction),
					switcher: switcherOf(interaction, 'registration'),
					...(await signInLook(interaction, bucketId))
				});
			}
			if (body.password.length > PASSWORD_MAX_LENGTH) {
				return registrationServer(uid, {
					errorMessage: passwordTooLong(
						languageOf(interaction),
						PASSWORD_MAX_LENGTH
					),
					email: body.email,
					handOffTo: redirectUriOf(interaction),
					language: languageOf(interaction),
					switcher: switcherOf(interaction, 'registration'),
					...(await signInLook(interaction, bucketId))
				});
			}

			const store = getUserStore(bucketId);
			const verificationRequired = bucket?.emailVerificationRequired ?? false;

			// Non-committal on an existing address: behave like the accepted path without
			// creating a duplicate or sending mail, so registration cannot be used to probe
			// which emails are registered.
			if (await store.findByEmail(body.email)) {
				return Response.redirect(`/ui/${uid}/login`, 303);
			}

			let user;
			try {
				user = await store.create(
					body.email,
					await Bun.password.hash(body.password),
					/*
					 * Not verified, whatever the project requires (specs/104): nobody has proven the address, and
					 * this is what every application is told as `email_verified`. Recording it verified because the
					 * project did not ask told them a stranger's sign-up was the address's owner. Only the
					 * requirement gates sign-in, so a project that does not require proof still lets them in.
					 */
					false,
					undefined,
					{ passwordSet: true }
				);
			} catch (err) {
				/*
				 * Two registrations for one address can both pass the check above; the store's uniqueness
				 * refuses the second. It gets the same answer the check gives, so a race says no more about
				 * which addresses exist than a lone request does.
				 */
				if (err instanceof DuplicateEndUserError) {
					return Response.redirect(`/ui/${uid}/login`, 303);
				}
				throw err;
			}
			if (bucketId === ADMIN_BUCKET_ID) {
				await registeredAdministrator(user);
			}

			if (verificationRequired && bucket) {
				try {
					const { id, method } = await issueAndSend(user, bucket, {
						language: languageOf(interaction)
					});
					if (method === 'code') {
						return Response.redirect(
							`/verify-email/code?ref=${encodeURIComponent(id)}`,
							303
						);
					}
					return Response.redirect(buildUILoginPath(uid, NOTICE_VERIFY), 303);
				} catch {
					// Delivery failed: the account exists but is unverified; invite a retry.
					return registrationSendFailedPage(languageOf(interaction));
				}
			}

			/*
			 * After the verification handling above, so the two requirements compose rather than one
			 * replacing the other: a bucket that wants both sends the registrant to prove their address
			 * now, and meets the authenticator at their first sign-in.
			 */
			if (bucket?.totpRequired) {
				interaction.payload.secondFactor = {
					accountId: user._id,
					transient: false,
					attempts: 0
				};
				await interaction.persist();
				return Response.redirect(buildUIPath(uid, 'totp/enroll'), 303);
			}

			return Response.redirect(`/ui/${uid}/login`, 303);
		},
		{
			body: t.Object({
				email: t.String(),
				password: t.String(),
				confirmPassword: t.String()
			})
		}
	)
	.get(
		'ui/:uid/consent',
		async ({ params: { uid }, interaction, signsInto }) => {
			const { view, accent } = await consentViewFor(
				uid,
				interaction,
				signsInto
			);
			return consentServer(view, {
				handOffTo: redirectUriOf(interaction),
				language: languageOf(interaction),
				switcher: switcherOf(interaction, 'consent'),
				...(accent ? { accent } : {})
			});
		}
	)
	.post(
		'ui/:uid/consent',
		async ({ body, interaction, signsInto, cookie, route, request }) => {
			/*
			 * The decision belongs to the account it was shown for. The page carries that account back, and a
			 * submission naming any other — the browser's session changed in another tab, or the field was
			 * dropped — is refused before anything is written: granting would hand the app the wrong
			 * person's data, and declining would end a flow the person on screen never saw. Checked ahead of
			 * both branches because `createGrant` saves at once.
			 */
			const shownFor = interaction.payload.session?.accountId ?? '';
			if (!shownFor || !constantEquals(body.accountId ?? '', shownFor)) {
				throw new SessionNotFound('session principal changed');
			}

			if (body.action === 'allow') {
				const choices = await choicesFor(interaction);
				const ticked = asList(body.allow);
				/*
				 * The offer is worked out again here rather than read from the submission: a value the page did
				 * not draw is not from this page, and the only safe answer to it is to change nothing.
				 */
				const offered = new Set(choices.selectable.map((item) => item.key));
				if (
					ticked.length &&
					(!choices.active || ticked.some((key) => !offered.has(key)))
				) {
					throw new InvalidRequest('consent selection not offered');
				}
				const connected = asList(body.connected);
				const connectedOffered = new Set(
					connectedOffersOf(interaction).map((offer) => offer.key)
				);
				if (connected.some((key) => !connectedOffered.has(key))) {
					throw new InvalidRequest('consent selection not offered');
				}
				if (
					choices.active &&
					(await allowsNothing(interaction, choices, ticked))
				) {
					return decline(interaction, cookie, { route, request });
				}
				await createGrant(
					interaction,
					signsInto,
					choices.active
						? choices.selectable.filter((item) => !ticked.includes(item.key))
						: [],
					new Set(connected)
				);
				return resume(interaction, cookie, { route, request });
			}

			return decline(interaction, cookie, { route, request });
		},
		{
			body: t.Object({
				action: t.Union([t.Literal('allow'), t.Literal('cancel')]),
				// The ticked rows: one value per checkbox, so a single tick arrives as a string (specs/093).
				allow: t.Optional(
					t.Union([
						t.String({ maxLength: 2048 }),
						t.Array(t.String({ maxLength: 2048 }), { maxItems: 64 })
					])
				),
				// The person's accounts at other services ticked (specs/118), one value per checkbox.
				connected: t.Optional(
					t.Union([
						t.String({ maxLength: 512 }),
						t.Array(t.String({ maxLength: 512 }), { maxItems: 128 })
					])
				),
				/*
				 * Optional in the schema so a submission without it reaches the refusal above — the same
				 * answer as a mismatch — rather than a validation error that says which field was missing.
				 */
				accountId: t.Optional(t.String())
			})
		}
	)
	/*
	 * The language switch (specs/097). Inside the `ui` app, so the guard above already holds: the interaction
	 * cookie, the expiry and the host-bucket origin — the same protection every other form here relies on.
	 * Both fields are checked against closed lists: the language must be English or this visitor's own, and
	 * the page one of the interaction's pages, so the redirect is built from the uid and nothing the request
	 * says, and nothing submitted is ever written back.
	 */
	.post(
		'ui/:uid/language',
		async ({ body, params: { uid }, interaction, cookie }) => {
			const { alternative } = interaction.payload;
			const page = SWITCH_PAGES.find((p) => p === body.page);
			const language =
				body.lang === 'en' || (alternative && body.lang === alternative)
					? body.lang
					: undefined;
			if (page && language && alternative) {
				cookie[LANGUAGE_COOKIE].set(languageCookie(language));
				interaction.payload.language = language;
				interaction.payload.languageChosen = true;
				await interaction.persist();
			}
			const back = page ?? interaction.payload.prompt?.name ?? 'login';
			return Response.redirect(buildUIPath(uid, back), 303);
		},
		{
			body: t.Object({
				lang: t.Optional(t.String()),
				page: t.Optional(t.String())
			})
		}
	)
	.get('ui/:uid/email-otp', async ({ params: { uid }, interaction }) => {
		const stepUp = interaction.payload.adaptiveStepUp;
		if (!stepUp?.emailOtpId) {
			return Response.redirect(buildUILoginPath(uid), 303);
		}
		const bucketId = stepUp.bucketId;
		const user = await getUserStore(bucketId).find(stepUp.accountId);
		const record = await findActiveEmailOtp({
			id: stepUp.emailOtpId,
			interactionUid: uid,
			accountId: stepUp.accountId,
			bucketId
		});
		if (!user || !record) {
			return emailOtpServer(
				uid,
				{
					face: (await signInLook(interaction, bucketId)).face,
					maskedEmail: user ? maskEmail(user.email) : '***',
					signals: stepUp.signals,
					canResend: false,
					errorMessage: SIGN_IN_TEXTS[languageOf(interaction)].adaptive.expired
				},
				{
					handOffTo: redirectUriOf(interaction),
					language: languageOf(interaction),
					accent: (await signInLook(interaction, bucketId)).accent,
					status: 400
				}
			);
		}
		const look = await signInLook(interaction, bucketId);
		const cooldown = Math.max(0, Math.ceil(record.resendAfter - epochTime()));
		return emailOtpServer(
			uid,
			{
				face: look.face,
				maskedEmail: maskEmail(user.email),
				signals: record.signals,
				resendCooldownSeconds: cooldown,
				canResend: record.resendCount < 3,
				switcher: switcherOf(interaction, 'email-otp')
			},
			{
				handOffTo: redirectUriOf(interaction),
				language: languageOf(interaction),
				accent: look.accent
			}
		);
	})
	.post(
		'ui/:uid/email-otp',
		async ({ body, params: { uid }, interaction, cookie, route, request }) => {
			const stepUp = interaction.payload.adaptiveStepUp;
			if (!stepUp?.emailOtpId) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			const bucketId = stepUp.bucketId;
			const user = await getUserStore(bucketId).find(stepUp.accountId);
			const look = await signInLook(interaction, bucketId);
			const lang = languageOf(interaction);
			const T = SIGN_IN_TEXTS[lang].adaptive;

			const outcome = await verifyEmailOtpChallenge({
				id: stepUp.emailOtpId,
				interactionUid: uid,
				accountId: stepUp.accountId,
				bucketId,
				code: body.code
			});

			if (!outcome.ok) {
				if (
					outcome.reason === 'too_many' ||
					outcome.reason === 'account_blocked'
				) {
					noteSecurityAdaptiveOutcome(bucketId, 'failed');
					noteAdaptiveStepUp({
						bucketId,
						accountId: stepUp.accountId,
						clientId: clientIdOf(interaction),
						outcome: 'failed',
						signals: stepUp.signals,
						stepUpMethod: 'email_otp',
						request
					});
					delete interaction.payload.adaptiveStepUp;
					await interaction.persist();
				}
				const message =
					outcome.reason === 'wrong'
						? text(T.invalidCode, {
								remaining: String(outcome.remainingAttempts ?? 0)
							})
						: outcome.reason === 'too_many'
							? T.tooMany
							: T.expired;
				return emailOtpServer(
					uid,
					{
						face: look.face,
						maskedEmail: user ? maskEmail(user.email) : '***',
						signals: stepUp.signals,
						canResend: outcome.reason === 'wrong',
						errorMessage: message,
						switcher: switcherOf(interaction, 'email-otp')
					},
					{
						handOffTo: redirectUriOf(interaction),
						language: lang,
						accent: look.accent,
						status: 400
					}
				);
			}

			const method =
				stepUp.baseMethod === 'passkey_conditional'
					? 'passkey_conditional_email_otp'
					: 'password_email_otp';
			interaction.payload.result = {
				login: {
					accountId: stepUp.accountId,
					transient: false,
					amr: [...AMR_FOR_METHOD[method]],
					acr: configuration.acrMap[DISTINCTION_FOR_METHOD[method]]
				}
			};
			noteSecurityAdaptiveOutcome(bucketId, 'passed');
			noteAdaptiveStepUp({
				bucketId,
				accountId: stepUp.accountId,
				clientId: clientIdOf(interaction),
				outcome: 'passed',
				signals: outcome.signals,
				stepUpMethod: 'email_otp',
				request
			});
			delete interaction.payload.adaptiveStepUp;
			await settlePendingLink(interaction.payload, bucketId);
			return resume(interaction, cookie, { route, request });
		},
		{ body: t.Object({ code: t.String() }) }
	)
	.post(
		'ui/:uid/email-otp/resend',
		async ({ params: { uid }, interaction, request }) => {
			const stepUp = interaction.payload.adaptiveStepUp;
			if (!stepUp?.emailOtpId) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			const bucketId = stepUp.bucketId;
			const bucket = await getBucketStore().find(bucketId);
			const user = await getUserStore(bucketId).find(stepUp.accountId);
			const look = await signInLook(interaction, bucketId);
			const lang = languageOf(interaction);
			const T = SIGN_IN_TEXTS[lang].adaptive;
			if (!bucket || !user || !canSignIn(user) || !user.verified) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			if (!(await admitMailRequest(request, bucketId)).admitted) {
				return emailOtpServer(
					uid,
					{
						face: look.face,
						maskedEmail: maskEmail(user.email),
						signals: stepUp.signals,
						errorMessage: SIGN_IN_TEXTS[lang].errors.mailLimited,
						switcher: switcherOf(interaction, 'email-otp')
					},
					{
						handOffTo: redirectUriOf(interaction),
						language: lang,
						accent: look.accent,
						status: 429
					}
				);
			}
			const res = await resendEmailOtpChallenge({
				id: stepUp.emailOtpId,
				interactionUid: uid,
				accountId: stepUp.accountId,
				bucketId
			});
			if (!res.ok) {
				return emailOtpServer(
					uid,
					{
						face: look.face,
						maskedEmail: maskEmail(user.email),
						signals: stepUp.signals,
						resendCooldownSeconds: res.retryAfter ?? 0,
						canResend: res.reason !== 'limit',
						errorMessage:
							res.reason === 'cooldown'
								? text(T.resendCooldown, {
										seconds: String(res.retryAfter ?? 1)
									})
								: res.reason === 'limit'
									? T.resendLimit
									: T.expired,
						switcher: switcherOf(interaction, 'email-otp')
					},
					{
						handOffTo: redirectUriOf(interaction),
						language: lang,
						accent: look.accent,
						status: res.reason === 'cooldown' ? 429 : 400
					}
				);
			}
			await sendAdaptiveEmailOtpEmail({
				email: user.email,
				appName: shownNameOf(bucket),
				code: res.code,
				language: emailLanguage(user, lang)
			});
			noteSecurityAdaptiveEmailOtp(bucketId);
			return emailOtpServer(
				uid,
				{
					face: look.face,
					maskedEmail: maskEmail(user.email),
					signals: res.record.signals,
					resendCooldownSeconds: Math.max(
						0,
						Math.ceil(res.record.resendAfter - epochTime())
					),
					canResend: res.record.resendCount < 3,
					notice: text(T.resendSent, { email: maskEmail(user.email) }),
					switcher: switcherOf(interaction, 'email-otp')
				},
				{
					handOffTo: redirectUriOf(interaction),
					language: lang,
					accent: look.accent
				}
			);
		}
	)
	.get('ui/:uid/step-up-passkey', async ({ params: { uid }, interaction }) => {
		const stepUp = interaction.payload.adaptiveStepUp;
		if (!stepUp) {
			return Response.redirect(buildUILoginPath(uid), 303);
		}
		const bucketId = stepUp.bucketId;
		const bucket = await getBucketStore().find(bucketId);
		const user = await getUserStore(bucketId).find(stepUp.accountId);
		if (!bucket || !user || !canSignIn(user)) {
			return Response.redirect(buildUILoginPath(uid), 303);
		}
		const { rpId, origin } = relyingPartyOf(bucket);
		const held = (await getPasskeyStore().listOf(bucketId, user._id)).filter(
			(p) =>
				p.rpId === rpId && p.copiedAt === undefined && p.conditional !== true
		);
		if (held.length === 0) {
			if (user.totp) return Response.redirect(buildUIPath(uid, 'totp'), 303);
			return Response.redirect(buildUILoginPath(uid), 303);
		}
		const challenge = crypto.randomBytes(32).toString('base64url');
		const id = `step_up:${uid}`;
		await prepareCeremony(id, {
			accountId: user._id,
			bucketId,
			holder: uid,
			purpose: 'step_up',
			proof: 'password',
			challenge,
			rpId,
			origin
		});
		const options = await generateAuthenticationOptions({
			rpID: rpId,
			challenge: isoBase64URL.toBuffer(challenge),
			userVerification: 'required',
			allowCredentials: held.map((p) => ({
				id: p.credentialId,
				transports: [...p.transports]
			}))
		});
		const look = await signInLook(interaction, bucketId);
		return stepUpPasskeyServer(
			uid,
			{
				face: look.face,
				signals: stepUp.signals,
				ceremonyId: id,
				optionsJson: JSON.stringify(options),
				hasTotp: user.totp !== undefined,
				switcher: switcherOf(interaction, 'step-up-passkey')
			},
			{
				handOffTo: redirectUriOf(interaction),
				language: languageOf(interaction),
				accent: look.accent
			}
		);
	})
	.post(
		'ui/:uid/step-up-passkey',
		async ({ body, params: { uid }, interaction, cookie, route, request }) => {
			const stepUp = interaction.payload.adaptiveStepUp;
			if (!stepUp) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			const bucketId = stepUp.bucketId;
			const bucket = await getBucketStore().find(bucketId);
			const user = await getUserStore(bucketId).find(stepUp.accountId);
			if (!bucket || !user || !canSignIn(user)) {
				return Response.redirect(buildUILoginPath(uid), 303);
			}
			const ceremony = await takeCeremony(body.ceremonyId, uid);
			if (
				!ceremony ||
				ceremony.purpose !== 'step_up' ||
				ceremony.accountId !== stepUp.accountId ||
				ceremony.bucketId !== bucketId ||
				!ceremony.challenge ||
				!ceremony.rpId ||
				!ceremony.origin
			) {
				noteSecurityAdaptiveOutcome(bucketId, 'failed');
				return Response.redirect(buildUIPath(uid, 'step-up-passkey'), 303);
			}
			const response = readAssertion(body.credential);
			if (!response) {
				noteSecurityAdaptiveOutcome(bucketId, 'failed');
				return Response.redirect(buildUIPath(uid, 'step-up-passkey'), 303);
			}
			const stored = await getPasskeyStore().findByCredential(
				bucketId,
				response.id
			);
			if (
				!stored ||
				stored.accountId !== stepUp.accountId ||
				stored.rpId !== ceremony.rpId ||
				stored.copiedAt !== undefined ||
				stored.conditional === true
			) {
				noteSecurityAdaptiveOutcome(bucketId, 'failed');
				noteAdaptiveStepUp({
					bucketId,
					accountId: stepUp.accountId,
					clientId: clientIdOf(interaction),
					outcome: 'failed',
					signals: stepUp.signals,
					stepUpMethod: 'passkey',
					request
				});
				return Response.redirect(buildUIPath(uid, 'step-up-passkey'), 303);
			}
			const verified = await verifySignIn(
				response,
				{
					challenge: ceremony.challenge,
					rpId: ceremony.rpId,
					origin: ceremony.origin
				},
				{
					credentialId: stored.credentialId,
					publicKey: stored.publicKey,
					counter: stored.counter,
					userHandle: user.webauthnUserId ?? ''
				}
			);
			if (!verified.ok) {
				noteSecurityAdaptiveOutcome(bucketId, 'failed');
				noteAdaptiveStepUp({
					bucketId,
					accountId: stepUp.accountId,
					clientId: clientIdOf(interaction),
					outcome: 'failed',
					signals: stepUp.signals,
					stepUpMethod: 'passkey',
					request
				});
				return Response.redirect(buildUIPath(uid, 'step-up-passkey'), 303);
			}
			await getPasskeyStore().recordUse(bucketId, stored._id, {
				counter: verified.counter,
				backedUp: verified.backedUp,
				at: new Date()
			});
			interaction.payload.result = {
				login: {
					accountId: stepUp.accountId,
					transient: false,
					amr: [...AMR_FOR_METHOD.passkey],
					acr: configuration.acrMap[DISTINCTION_FOR_METHOD.passkey]
				}
			};
			noteSecurityAdaptiveOutcome(bucketId, 'passed');
			noteAdaptiveStepUp({
				bucketId,
				accountId: stepUp.accountId,
				clientId: clientIdOf(interaction),
				outcome: 'passed',
				signals: stepUp.signals,
				stepUpMethod: 'passkey',
				request
			});
			delete interaction.payload.adaptiveStepUp;
			delete interaction.payload.secondFactor;
			await settlePendingLink(interaction.payload, bucketId);
			return resume(interaction, cookie, { route, request });
		},
		{
			body: t.Object({
				ceremonyId: t.String(),
				credential: t.String({ maxLength: CREDENTIAL_FIELD_MAX })
			})
		}
	)
	.get('ui/:uid/resume', async ({ interaction, cookie, route, request }) =>
		resume(interaction, cookie, { route, request })
	)
	.get(
		'ui/:uid/device_resume',
		async ({ interaction, cookie, route, request }) =>
			completeDeviceInteraction(interaction, cookie, { route, request })
	);
