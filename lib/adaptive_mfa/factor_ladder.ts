import { getPasskeyStore } from '../adapters/index.js';
import type { User, UserBucket } from '../adapters/types.js';
import { mailDeliveryConfigured } from '../mail/mailer.js';
import { rpIdFor } from '../passkeys/relying_party.js';
import { policyOf } from './evaluate.js';

/*
 * Selects exactly ONE additional verification factor for Adaptive MFA step-up (specs/155):
 * 1. Working full passkey (when passkeys are enabled on the project; exposes `hasTotp` for switch link).
 * 2. Enrolled authenticator app (TOTP).
 * 3. Password-only fallback (`email_otp` when verified & mail configured, else `verify_email` / `totp_enroll` / `fail_open`).
 */
export type ChosenStepUpFactor =
	| { kind: 'passkey'; hasTotp: boolean }
	| { kind: 'totp' }
	| { kind: 'email_otp' }
	| { kind: 'verify_email' }
	| { kind: 'totp_enroll' }
	| { kind: 'fail_open'; reason: 'mail_unconfigured' };

export async function chooseStepUpFactor(
	bucket: Pick<
		UserBucket,
		'_id' | 'slug' | 'host' | 'subdomain' | 'passkeyLogin' | 'adaptiveMfa'
	>,
	user: Pick<User, '_id' | 'verified' | 'totp'>
): Promise<ChosenStepUpFactor> {
	const hasTotp = user.totp !== undefined;

	if (bucket.passkeyLogin === true) {
		const rpId = rpIdFor(bucket);
		const held = await getPasskeyStore().listOf(bucket._id, user._id);
		const hasWorkingPasskey = held.some(
			(passkey) =>
				passkey.rpId === rpId &&
				passkey.copiedAt === undefined &&
				passkey.conditional !== true
		);
		if (hasWorkingPasskey) {
			return { kind: 'passkey', hasTotp };
		}
	}

	if (hasTotp) {
		return { kind: 'totp' };
	}

	const fallback = policyOf(bucket).fallback;
	if (fallback === 'totp_enroll') {
		return { kind: 'totp_enroll' };
	}

	if (!user.verified) {
		return { kind: 'verify_email' };
	}

	if (!(await mailDeliveryConfigured())) {
		return { kind: 'fail_open', reason: 'mail_unconfigured' };
	}

	return { kind: 'email_otp' };
}
