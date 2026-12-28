/*
 * The runtime payload schema for every model area, for the ownership drift guard to read.
 *
 * Test-only on purpose. lib/adapters/modelTypes.ts already maps every area to its payload *type*, but
 * with `import type` — so it erases, and turning those into value imports would drag the whole model
 * graph into every adapter consumer. A test-only map carries no production weight, and the key-set
 * assertion in inventory_drift.spec.ts is what stops it drifting: an area added without a schema here
 * fails the suite.
 *
 * The `test_helper` import must stay first. Entering the model graph at `lib/models/access_token.ts`
 * cold throws `ReferenceError: Cannot access 'BaseTokenPayload' before initialization` — base_token
 * reaches grant.ts through its own import chain, and grant.ts composes BaseTokenPayload while
 * base_token is still evaluating. test_helper enters the graph in an order that resolves.
 */
import '../test_helper.js';

import { AccessTokenPayload } from 'lib/models/access_token.js';
import { AssertionUsagePayload } from 'lib/assertions/usage.js';
import { AuthorizationCodePayload } from 'lib/models/authorization_code.js';
import { BackchannelAuthenticationRequestPayload } from 'lib/models/backchannel_authentication_request.js';
import {
	BehindProxySessionPayload,
	BehindProxySignInPayload
} from 'lib/behind_proxy/payloads.js';
import { ClientCredentialsPayload } from 'lib/models/client_credentials.js';
import { ClientLogoPayload } from 'lib/models/client/logo.js';
import { ClientUsagePayload } from 'lib/models/client/usage.js';
import {
	ConnectLinkPayload,
	ConnectStatePayload
} from 'lib/connected_services/types.js';
import { DeviceCodePayload } from 'lib/models/device_code.js';
import { EmailOtpChallengePayload } from 'lib/adaptive_mfa/types.js';
import { DeprovisionSlotPayload } from 'lib/provisioning/tally_types.js';
import { FederationStatePayload } from 'lib/federation/types.js';
import { GrantPayload } from 'lib/models/grant.js';
import { InitialAccessTokenPayload } from 'lib/models/initial_access_token.js';
import { InteractionPayload } from 'lib/models/interaction.js';
import { LoginThrottlePayload } from 'lib/login_throttle/types.js';
import { MailRequestTallyPayload } from 'lib/mail_limit/types.js';
import {
	PasskeyAdminLinkPayload,
	PasskeyAttemptTallyPayload,
	PasskeyCeremonyPayload,
	PasskeyLinkThrottlePayload,
	PasskeyRecoveryChallengePayload,
	PasskeyRegistrationChallengePayload
} from 'lib/passkeys/types.js';
import { PasswordGuessingTallyPayload } from 'lib/attacker_list/types.js';
import { SecurityTallyPayload } from 'lib/security_tally/types.js';
import {
	PasswordResetChallengePayload,
	PasswordResetThrottlePayload
} from 'lib/password_reset/types.js';
import { PushedAuthorizationRequestPayload } from 'lib/models/pushed_authorization_request.js';
import { TeamInvitationThrottlePayload } from 'lib/admin/groups/invite_bounds.js';
import { RefreshTokenSchema } from 'lib/models/refresh_token.js';
import { RegistrationAccessTokenPayload } from 'lib/models/registration_access_token.js';
import { ReplayDetectionPayload } from 'lib/models/replay_detection.js';
import { SessionPayload } from 'lib/models/session.js';
import {
	VerificationChallengePayload,
	VerificationResendPayload
} from 'lib/verification/types.js';
import {
	NotMeLinkPayload,
	TotpAttemptPayload,
	TotpEnrollmentPayload,
	TotpLinkPayload,
	TotpLinkThrottlePayload,
	TotpSpentStepPayload
} from 'lib/totp/types.js';
import { UpstreamSessionPayload } from 'lib/upstream_signals/types.js';
import { SignInAlertClaimPayload } from 'lib/sign_in_alerts/types.js';

export interface ReadableSchema {
	readonly properties: Record<string, unknown>;
}

export const PAYLOAD_SCHEMAS: Readonly<
	Partial<Record<string, ReadableSchema>>
> = {
	AccessToken: AccessTokenPayload,
	AssertionUsage: AssertionUsagePayload,
	AuthorizationCode: AuthorizationCodePayload,
	BackchannelAuthenticationRequest: BackchannelAuthenticationRequestPayload,
	BehindProxySession: BehindProxySessionPayload,
	BehindProxySignIn: BehindProxySignInPayload,
	ClientCredentials: ClientCredentialsPayload,
	ClientLogo: ClientLogoPayload,
	ClientUsage: ClientUsagePayload,
	ConnectLink: ConnectLinkPayload,
	ConnectState: ConnectStatePayload,
	DeprovisionSlot: DeprovisionSlotPayload,
	DeviceCode: DeviceCodePayload,
	EmailOtpChallenge: EmailOtpChallengePayload,
	FederationState: FederationStatePayload,
	Grant: GrantPayload,
	InitialAccessToken: InitialAccessTokenPayload,
	Interaction: InteractionPayload,
	LoginThrottle: LoginThrottlePayload,
	MailRequestTally: MailRequestTallyPayload,
	NotMeLink: NotMeLinkPayload,
	PasskeyAdminLink: PasskeyAdminLinkPayload,
	PasskeyAttemptTally: PasskeyAttemptTallyPayload,
	PasskeyCeremony: PasskeyCeremonyPayload,
	PasskeyLinkThrottle: PasskeyLinkThrottlePayload,
	PasskeyRecoveryChallenge: PasskeyRecoveryChallengePayload,
	PasskeyRegistrationChallenge: PasskeyRegistrationChallengePayload,
	PasswordGuessingTally: PasswordGuessingTallyPayload,
	PasswordResetChallenge: PasswordResetChallengePayload,
	PasswordResetThrottle: PasswordResetThrottlePayload,
	PushedAuthorizationRequest: PushedAuthorizationRequestPayload,
	RefreshToken: RefreshTokenSchema,
	RegistrationAccessToken: RegistrationAccessTokenPayload,
	ReplayDetection: ReplayDetectionPayload,
	SecurityTally: SecurityTallyPayload,
	Session: SessionPayload,
	SignInAlertClaim: SignInAlertClaimPayload,
	TeamInvitationThrottle: TeamInvitationThrottlePayload,
	TotpAttempt: TotpAttemptPayload,
	TotpEnrollment: TotpEnrollmentPayload,
	TotpLink: TotpLinkPayload,
	TotpLinkThrottle: TotpLinkThrottlePayload,
	TotpSpentStep: TotpSpentStepPayload,
	UpstreamSession: UpstreamSessionPayload,
	VerificationChallenge: VerificationChallengePayload,
	VerificationResend: VerificationResendPayload
};

/*
 * `Client` is the one area with no payload schema in the model sense — ModelPayloadByName types it as
 * `Record<string, unknown>` and the façade in lib/models/client.ts carries no `model` field. It is also
 * the one area the reverse check must not run against: lib/configs/clientSchema.ts declares a
 * `clientId`, but that is the client's own identity, not a pointer to an owning principal, so an
 * unexempted check would flag it forever.
 */
export const SCHEMA_EXEMPT_AREAS: ReadonlySet<string> = new Set(['Client']);

/* The two fields the guard treats as ownership pointers wherever they appear. */
export const OWNER_FIELDS = ['accountId', 'clientId'] as const;

/*
 * Areas whose records name an account on purpose without the account owning them, each with where they are removed
 * instead. Named one by one, so any other area that gains an `accountId` still fails the guard.
 */
export const KEPT_THROUGH_REVOCATION: ReadonlyMap<string, string> = new Map([
	[
		'NotMeLink',
		'a "This wasn’t me" link must outlive a sign-out everywhere; removeEndUser and destroyBucket remove it'
	]
]);
