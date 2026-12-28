import crypto from 'crypto';
import { checkedAdapter, getUserStore } from '../adapters/index.js';
import { canSignIn } from '../end_users/can_sign_in.js';
import epochTime from '../helpers/epoch_time.js';
import {
	EMAIL_OTP_MAX_ATTEMPTS,
	EMAIL_OTP_MAX_RESENDS,
	EMAIL_OTP_RESEND_COOLDOWN_SECONDS,
	EMAIL_OTP_TTL_SECONDS,
	EmailOtpChallengePayload,
	type AdaptiveSignal
} from './types.js';

/*
 * Single-use, 10-minute, browser/interaction-bound Email OTP challenges (specs/155).
 * Stores only a lowercase hex SHA-256 digest (`codeHash`), never the plaintext 6-digit code.
 * Owned by `accountId` (`byAccount` in storage_inventory.ts), so lock, deactivation, deletion,
 * sign-out everywhere, and project deletion sweep pending challenges automatically.
 */

export function emailOtpChallenges() {
	return checkedAdapter('EmailOtpChallenge', EmailOtpChallengePayload);
}

export function generateEmailOtpCode(): string {
	return crypto.randomInt(0, 1_000_000).toString().padStart(6, '0');
}

export function hashEmailOtpCode(code: string): string {
	return crypto.createHash('sha256').update(code).digest('hex');
}

function digestMatches(expectedHex: string, candidate: string): boolean {
	const actualHex = hashEmailOtpCode(candidate.trim());
	const a = Buffer.from(expectedHex, 'hex');
	const b = Buffer.from(actualHex, 'hex');
	if (a.length !== b.length) return false;
	return crypto.timingSafeEqual(a, b);
}

export function maskEmail(email: string): string {
	const at = email.indexOf('@');
	if (at <= 0) return '***';
	const local = email.slice(0, at);
	const domain = email.slice(at + 1);
	const visible = local.length <= 1 ? local : local.slice(0, 1);
	return `${visible}***@${domain}`;
}

export interface IssuedEmailOtp {
	id: string;
	code: string;
	record: EmailOtpChallengePayload;
}

export async function issueEmailOtpChallenge(input: {
	accountId: string;
	bucketId: string;
	interactionUid: string;
	signals: readonly AdaptiveSignal[];
}): Promise<IssuedEmailOtp> {
	const id = crypto.randomBytes(24).toString('base64url');
	const code = generateEmailOtpCode();
	const nowSec = epochTime();
	const record: EmailOtpChallengePayload = {
		kind: 'EmailOtpChallenge',
		jti: id,
		accountId: input.accountId,
		bucketId: input.bucketId,
		interactionUid: input.interactionUid,
		codeHash: hashEmailOtpCode(code),
		signals: [...input.signals].slice(0, 7),
		attempts: 0,
		resendCount: 0,
		resendAfter: nowSec + EMAIL_OTP_RESEND_COOLDOWN_SECONDS,
		exp: nowSec + EMAIL_OTP_TTL_SECONDS
	};
	await emailOtpChallenges().upsert(id, record, EMAIL_OTP_TTL_SECONDS);
	return { id, code, record };
}

export async function findActiveEmailOtp(input: {
	id: string;
	interactionUid: string;
	accountId: string;
	bucketId: string;
}): Promise<EmailOtpChallengePayload | null> {
	const record = await emailOtpChallenges().find(input.id);
	if (!record) return null;
	if (record.exp <= epochTime()) return null;
	if (
		record.interactionUid !== input.interactionUid ||
		record.accountId !== input.accountId ||
		record.bucketId !== input.bucketId
	) {
		return null;
	}
	return record;
}

export type VerifyEmailOtpResult =
	| { ok: true; signals: AdaptiveSignal[] }
	| {
			ok: false;
			reason: 'invalid_challenge' | 'account_blocked' | 'wrong' | 'too_many';
			remainingAttempts?: number;
	  };

export async function verifyEmailOtpChallenge(input: {
	id: string;
	interactionUid: string;
	accountId: string;
	bucketId: string;
	code: string;
}): Promise<VerifyEmailOtpResult> {
	const record = await findActiveEmailOtp(input);
	if (!record) return { ok: false, reason: 'invalid_challenge' };

	const user = await getUserStore(input.bucketId).find(input.accountId);
	if (!user || !canSignIn(user) || !user.verified) {
		await emailOtpChallenges().destroy(input.id);
		return { ok: false, reason: 'account_blocked' };
	}

	if (record.attempts >= EMAIL_OTP_MAX_ATTEMPTS) {
		await emailOtpChallenges().destroy(input.id);
		return { ok: false, reason: 'too_many' };
	}

	const attempt = await emailOtpChallenges().increment(input.id, 'attempts');
	if (attempt === undefined) {
		return { ok: false, reason: 'invalid_challenge' };
	}
	if (attempt > EMAIL_OTP_MAX_ATTEMPTS) {
		await emailOtpChallenges().destroy(input.id);
		return { ok: false, reason: 'too_many' };
	}

	if (digestMatches(record.codeHash, input.code)) {
		const consumed = await emailOtpChallenges().consume(input.id);
		await emailOtpChallenges().destroy(input.id);
		if (!consumed) return { ok: false, reason: 'invalid_challenge' };
		return { ok: true, signals: [...record.signals] };
	}

	if (attempt >= EMAIL_OTP_MAX_ATTEMPTS) {
		await emailOtpChallenges().destroy(input.id);
		return { ok: false, reason: 'too_many' };
	}

	return {
		ok: false,
		reason: 'wrong',
		remainingAttempts: Math.max(0, EMAIL_OTP_MAX_ATTEMPTS - attempt)
	};
}

export type ResendEmailOtpResult =
	| { ok: true; code: string; record: EmailOtpChallengePayload }
	| {
			ok: false;
			reason: 'invalid_challenge' | 'cooldown' | 'limit';
			retryAfter?: number;
	  };

export async function resendEmailOtpChallenge(input: {
	id: string;
	interactionUid: string;
	accountId: string;
	bucketId: string;
}): Promise<ResendEmailOtpResult> {
	const record = await findActiveEmailOtp(input);
	if (!record) return { ok: false, reason: 'invalid_challenge' };
	const nowSec = epochTime();
	if (nowSec < record.resendAfter) {
		return {
			ok: false,
			reason: 'cooldown',
			retryAfter: Math.max(1, Math.ceil(record.resendAfter - nowSec))
		};
	}
	if (record.resendCount >= EMAIL_OTP_MAX_RESENDS) {
		return { ok: false, reason: 'limit' };
	}
	const code = generateEmailOtpCode();
	const updated: EmailOtpChallengePayload = {
		...record,
		codeHash: hashEmailOtpCode(code),
		attempts: 0,
		resendCount: record.resendCount + 1,
		resendAfter: nowSec + EMAIL_OTP_RESEND_COOLDOWN_SECONDS,
		exp: nowSec + EMAIL_OTP_TTL_SECONDS
	};
	await emailOtpChallenges().upsert(input.id, updated, EMAIL_OTP_TTL_SECONDS);
	return { ok: true, code, record: updated };
}
