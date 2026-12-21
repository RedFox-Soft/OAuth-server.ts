import crypto from 'crypto';
import {
	checkedAdapter,
	getUserStore,
	getBucketStore
} from '../adapters/index.js';
import {
	VerificationChallengePayload,
	VerificationResendPayload
} from './types.js';
import type {
	User,
	UserBucket,
	VerificationMethod
} from '../adapters/types.js';
import { shownNameOf } from '../configs/issuer.js';
import { ISSUER } from '../configs/env.js';
import { isScheduledForDeletion } from '../consts/bucket_deletion.js';
import { emailScopedId } from '../helpers/email_scoped_id.js';
import epochTime from '../helpers/epoch_time.js';
import {
	rateRefusal,
	nextRateFields,
	type RateBounds
} from '../helpers/rate_window.js';
import { sendVerificationEmail } from '../mail/send.js';
import { MailNotConfiguredError } from '../mail/mailer.js';
import { ReplayDetection } from '../models/replay_detection.js';
import {
	LINK_TTL_SECONDS,
	CODE_TTL_SECONDS,
	CODE_MAX_ATTEMPTS,
	RESEND_COOLDOWN_SECONDS,
	RESEND_DAILY_CAP,
	RESEND_WINDOW_SECONDS
} from './consts.js';
import type { Language } from '../i18n/languages.js';
import { emailLanguage, type LocaleHolder } from '../i18n/resolve.js';

function challenges() {
	return checkedAdapter('VerificationChallenge', VerificationChallengePayload);
}

function resends() {
	return checkedAdapter('VerificationResend', VerificationResendPayload);
}

export function resendKey(bucketId: string, email: string): string {
	return emailScopedId(bucketId, email);
}

function ttlFor(method: VerificationMethod): number {
	return method === 'code' ? CODE_TTL_SECONDS : LINK_TTL_SECONDS;
}

function newToken(): string {
	return crypto.randomBytes(32).toString('base64url');
}

function newCode(): string {
	// 6-digit numeric OTP, zero-padded (000000–999999).
	return crypto.randomInt(0, 1_000_000).toString().padStart(6, '0');
}

function hashCode(code: string): string {
	return crypto.createHash('sha256').update(code).digest('hex');
}

export function verifyUrlFor(token: string): string {
	return `${ISSUER}/verify-email?token=${encodeURIComponent(token)}`;
}

// This flow's bounds for the shared window arithmetic (lib/helpers/rate_window.ts). The arithmetic is
// shared with the password-reset request because it is a security rule; the numbers stay here because the
// two flows limit different things.
const RESEND_BOUNDS: RateBounds = {
	cooldownSeconds: RESEND_COOLDOWN_SECONDS,
	cap: RESEND_DAILY_CAP,
	windowSeconds: RESEND_WINDOW_SECONDS
};

// Issue a fresh challenge for the account, superseding any outstanding one, and deliver
// the verification email. Throws if delivery fails. Returns the challenge id (the link
// token, or the `ref` for the code-entry page).
export async function issueAndSend(
	user: Pick<User, '_id' | 'email'> & LocaleHolder,
	bucket: Pick<UserBucket, '_id' | 'name' | 'verificationMethod'>,
	opts: { bumpRate?: boolean; language?: Language } = {}
): Promise<{ id: string; method: VerificationMethod }> {
	const method = bucket.verificationMethod;
	const language = emailLanguage(user, opts.language);
	const key = resendKey(bucket._id, user.email);

	const prior = await resends().find(key);
	if (prior?.challengeId) {
		await challenges().destroy(prior.challengeId);
	}

	const id = newToken();
	const code = method === 'code' ? newCode() : undefined;
	const ttl = ttlFor(method);
	const exp = epochTime() + ttl;

	await challenges().upsert(
		id,
		{
			accountId: user._id,
			bucketId: bucket._id,
			email: user.email,
			method,
			...(code ? { codeHash: hashCode(code) } : {}),
			attempts: 0,
			exp,
			language
		},
		ttl
	);

	const rate = nextRateFields(
		prior,
		epochTime(),
		RESEND_BOUNDS,
		opts.bumpRate ?? false
	);
	await resends().upsert(
		key,
		{ ...rate, challengeId: id, exp: epochTime() + RESEND_WINDOW_SECONDS },
		RESEND_WINDOW_SECONDS
	);

	const appName = shownNameOf(bucket);
	await sendVerificationEmail({
		email: user.email,
		appName,
		method,
		verifyUrl: method === 'link' ? verifyUrlFor(id) : undefined,
		code,
		language
	});

	return { id, method };
}

/* `bucketId` says whose address it was, so the page can say where to go next. */
export type VerifyOutcome =
	{ ok: true; bucketId: string } | { ok: false; reason: 'invalid' };

/*
 * Whether the account still holds the address the challenge was sent to. A message proves control of the
 * mailbox it reached, and nothing else: once the account's address changes — by an administrator, a
 * provisioning connection or the console — a link or code mailed to the old one must not verify the new one,
 * which nobody has proven. Compared on the stored, lower-cased form both sides were written in.
 */
async function addressStillHeld(challenge: {
	bucketId: string;
	accountId: string;
	email: string;
}): Promise<boolean> {
	/* A bucket scheduled for deletion verifies nobody (specs/090): its link is as dead as its address. */
	const bucket = await getBucketStore().find(challenge.bucketId);
	if (bucket && isScheduledForDeletion(bucket)) return false;
	const account = await getUserStore(challenge.bucketId).find(
		challenge.accountId
	);
	return (
		account !== null &&
		account.email.toLowerCase() === challenge.email.toLowerCase()
	);
}

export type LoadLinkOutcome =
	| { ok: true; challenge: VerificationChallengePayload }
	| { ok: false; reason: 'invalid' };

// Resolve a link token without consuming it, so retrieving the confirmation page cannot
// verify the account or burn the token when mail scanners or link-preview bots prefetch it.
export async function loadLink(token: string): Promise<LoadLinkOutcome> {
	const challenge = await challenges().find(token);
	if (
		!challenge ||
		challenge.method !== 'link' ||
		challenge.exp <= epochTime() ||
		!(await addressStillHeld(challenge))
	) {
		return { ok: false, reason: 'invalid' };
	}
	return { ok: true, challenge };
}

// Consume a link token: mark the bound account verified and delete the challenge so it
// cannot be reused. Unknown/expired/already-used tokens fail as 'invalid', and so does a
// token for an address the account no longer holds — the same answer, so the refusal says
// nothing about whether the address changed.
export async function verifyLink(token: string): Promise<VerifyOutcome> {
	const loaded = await loadLink(token);
	if (!loaded.ok) {
		return loaded;
	}
	const { challenge } = loaded;
	if (!(await ReplayDetection.unique('email-verify', token, challenge.exp))) {
		return { ok: false, reason: 'invalid' };
	}
	await challenges().destroy(token);
	await resends().destroy(resendKey(challenge.bucketId, challenge.email));
	await getUserStore(challenge.bucketId).update(challenge.accountId, {
		verified: true
	});
	return { ok: true, bucketId: challenge.bucketId };
}

export type CodeOutcome =
	| { ok: true; bucketId: string }
	| { ok: false; reason: 'invalid' | 'wrong' | 'too_many' };

// Verify a submitted 6-digit code against the challenge identified by `ref`. Counts wrong
// attempts and, once the cap is reached, refuses even a correct code until a new one is
// requested.
export async function verifyCode(
	ref: string,
	code: string
): Promise<CodeOutcome> {
	const challenge = await challenges().find(ref);
	/*
	 * Expiry compared here as well as reaped by the store: MongoDB's TTL monitor deletes lazily, and a
	 * code that outlived its window by a minute is a minute of guessing nobody granted.
	 */
	if (
		!challenge ||
		challenge.method !== 'code' ||
		challenge.exp <= epochTime() ||
		!(await addressStillHeld(challenge))
	) {
		return { ok: false, reason: 'invalid' };
	}
	if (challenge.attempts >= CODE_MAX_ATTEMPTS) {
		return { ok: false, reason: 'too_many' };
	}
	/*
	 * The attempt is counted before the code is compared, in one atomic write that answers this
	 * attempt's own number. Counting a wrong guess after comparing it was a read-modify-write: a burst
	 * of parallel guesses all read the same count and together advanced it by one, so the cap never
	 * bound. A right code is counted too, harmlessly — the challenge is destroyed with it.
	 */
	const attempt = await challenges().increment(ref, 'attempts');
	if (attempt === undefined) {
		return { ok: false, reason: 'invalid' };
	}
	if (attempt > CODE_MAX_ATTEMPTS) {
		return { ok: false, reason: 'too_many' };
	}
	if (challenge.codeHash === hashCode(code)) {
		await getUserStore(challenge.bucketId).update(challenge.accountId, {
			verified: true
		});
		await challenges().destroy(ref);
		await resends().destroy(resendKey(challenge.bucketId, challenge.email));
		return { ok: true, bucketId: challenge.bucketId };
	}

	return {
		ok: false,
		reason: attempt >= CODE_MAX_ATTEMPTS ? 'too_many' : 'wrong'
	};
}

export type ResendOutcome =
	| { ok: true; sent: boolean; method?: VerificationMethod; newRef?: string }
	| { ok: false; reason: 'cooldown' | 'daily' };

// Re-issue and re-send a challenge for the account behind `ref` (the current or a just-
// expired challenge). Enforces the per-account cooldown + daily cap; over-limit requests
// are refused and send no email.
export async function resend(ref: string): Promise<ResendOutcome> {
	const challenge = await challenges().find(ref);
	// Nothing to resend (already verified/consumed or unknown): non-committal success.
	if (!challenge) return { ok: true, sent: false };

	const { bucketId, accountId, email } = challenge;
	const prior = await resends().find(resendKey(bucketId, email));
	const refusal = rateRefusal(prior, epochTime(), RESEND_BOUNDS);
	if (refusal) {
		return { ok: false, reason: refusal };
	}

	const bucket = await getBucketStore().find(bucketId);
	const user = await getUserStore(bucketId).find(accountId);
	if (!bucket || isScheduledForDeletion(bucket) || !user || user.verified) {
		return { ok: true, sent: false };
	}

	// A resend speaks the language the first message did, unless the account has its own since.
	const { id, method } = await issueAndSend(user, bucket, {
		bumpRate: true,
		language: challenge.language
	});
	return { ok: true, sent: true, method, newRef: id };
}

/*
 * Whether a send for this account would be refused by the cooldown or the daily cap right now. For a caller
 * that must decide before it records anything — an administrator's resend is audited first, and an entry for a
 * message the limit was always going to refuse would record a send that never had a chance to happen. The send
 * itself still checks, so a race between the two answers the same refusal.
 */
export async function sendRateRefused(
	user: Pick<User, 'email'>,
	bucket: Pick<UserBucket, '_id'>
): Promise<boolean> {
	const prior = await resends().find(resendKey(bucket._id, user.email));
	return rateRefusal(prior, epochTime(), RESEND_BOUNDS) !== null;
}

export type OnDemandOutcome =
	| { outcome: 'sent' | 'outstanding'; method: VerificationMethod; id: string }
	| { outcome: 'rate_limited' | 'delivery_failed' | 'mail_not_configured' };

/*
 * A verification message for an account that asked for one without a challenge reference in hand: a
 * password sign-in refused for an unverified address, or an administrator pressing "verify my address".
 *
 * Without this the sign-in only said "check your inbox", which was true for a fresh registrant and false
 * for every account that existed before its bucket required verification — nothing had ever been sent to
 * them, and the administrators' bucket could not require verification at all while that stayed true.
 *
 * `reuseOutstanding` is the sign-in's choice. A registrant who signs in before following their link must
 * not have it replaced under them, since issuing supersedes the outstanding challenge; so a live one is
 * answered as outstanding and nothing is sent. The console's button asks for a fresh message, because the
 * person pressing it is saying the last one did not reach them.
 *
 * Within the existing cooldown and daily cap either way, so neither door is a way to flood a mailbox.
 */
export async function sendOnDemand(
	user: Pick<User, '_id' | 'email'> & LocaleHolder,
	bucket: Pick<UserBucket, '_id' | 'name' | 'verificationMethod'>,
	opts: { reuseOutstanding: boolean; language?: Language }
): Promise<OnDemandOutcome> {
	const key = resendKey(bucket._id, user.email);
	const prior = await resends().find(key);

	if (opts.reuseOutstanding && prior?.challengeId) {
		const live = await challenges().find(prior.challengeId);
		if (
			live &&
			live.exp > epochTime() &&
			live.method === bucket.verificationMethod
		) {
			return {
				outcome: 'outstanding',
				method: live.method,
				id: prior.challengeId
			};
		}
	}

	if (rateRefusal(prior, epochTime(), RESEND_BOUNDS)) {
		return { outcome: 'rate_limited' };
	}

	try {
		const { id, method } = await issueAndSend(user, bucket, {
			bumpRate: true,
			language: opts.language
		});
		return { outcome: 'sent', method, id };
	} catch (err) {
		/*
		 * The challenge was stored before delivery failed. Left in place, the next sign-in would find it
		 * live and answer "check your inbox" for a message that never left.
		 */
		const issued = await resends().find(key);
		if (issued?.challengeId) await challenges().destroy(issued.challengeId);
		return {
			outcome:
				err instanceof MailNotConfiguredError
					? 'mail_not_configured'
					: 'delivery_failed'
		};
	}
}

/*
 * Ends whatever verification is outstanding for the account: its challenge, so a link or code already in the
 * mailbox no longer verifies anything, and the resend record that points at it. For an administrator who has
 * just marked the address verified by hand (specs/089) — a message still in flight would otherwise stay a live
 * secret for an act that is already done.
 */
export async function discardPending(
	bucketId: string,
	user: Pick<User, '_id' | 'email'>
): Promise<void> {
	await challenges().destroyByOwner('accountId', user._id);
	await resends().destroy(resendKey(bucketId, user.email));
}

export { hashCode, newCode };

/*
 * The language the message behind a link or a code was written in (specs/097), read before the challenge is
 * spent so the page that answers it speaks the same language. Nothing for an unknown or spent reference.
 */
export async function challengeLanguage(
	id: string
): Promise<Language | undefined> {
	return (await challenges().find(id))?.language;
}
