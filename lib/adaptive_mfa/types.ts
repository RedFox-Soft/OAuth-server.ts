import { Type as t, type Static } from '@sinclair/typebox';

/*
 * Shared Adaptive MFA constants and the EmailOtpChallenge payload schema (specs/155).
 * Kept leaf-level so modelTypes.ts, storage contract tests, and runtime services can import it
 * without entering the adapter or interaction graphs.
 */
export const ADAPTIVE_SIGNALS = [
	'attacker_list',
	'tor',
	'vpn',
	'hosting',
	'country',
	'new_country',
	'new_device'
] as const;

export type AdaptiveSignal = (typeof ADAPTIVE_SIGNALS)[number];

export const AdaptiveSignalSchema = t.Union(
	ADAPTIVE_SIGNALS.map((signal) => t.Literal(signal))
);

export const ADAPTIVE_STEP_UP_METHODS = [
	'passkey',
	'totp',
	'email_otp'
] as const;

export type AdaptiveStepUpMethod = (typeof ADAPTIVE_STEP_UP_METHODS)[number];

export const EMAIL_OTP_TTL_SECONDS = 600;
export const EMAIL_OTP_MAX_ATTEMPTS = 5;
export const EMAIL_OTP_RESEND_COOLDOWN_SECONDS = 60;
export const EMAIL_OTP_MAX_RESENDS = 3;

export const EmailOtpChallengePayload = t.Object(
	{
		kind: t.Literal('EmailOtpChallenge'),
		jti: t.String(),
		accountId: t.String(),
		bucketId: t.String(),
		interactionUid: t.String(),
		/* Lowercase hex SHA-256 digest of the 6-digit numeric code; plaintext is never stored. */
		codeHash: t.String({ pattern: '^[0-9a-f]{64}$' }),
		signals: t.Array(AdaptiveSignalSchema, {
			minItems: 1,
			maxItems: 7
		}),
		attempts: t.Integer({ minimum: 0, maximum: EMAIL_OTP_MAX_ATTEMPTS }),
		resendCount: t.Integer({ minimum: 0, maximum: EMAIL_OTP_MAX_RESENDS }),
		/* Epoch seconds before which a resend request is refused. */
		resendAfter: t.Number(),
		/* Epoch seconds when the challenge expires (matches adapter TTL). */
		exp: t.Number()
	},
	{ additionalProperties: false }
);
export type EmailOtpChallengePayload = Static<typeof EmailOtpChallengePayload>;
