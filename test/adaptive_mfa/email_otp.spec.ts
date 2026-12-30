import { beforeAll, beforeEach, describe, expect, it } from 'bun:test';
import bootstrap from '../test_helper.js';
import { getBucketStore, getUserStore } from 'lib/adapters/index.js';
import {
	emailOtpChallenges,
	issueEmailOtpChallenge,
	maskEmail,
	resendEmailOtpChallenge,
	verifyEmailOtpChallenge
} from 'lib/adaptive_mfa/email_otp.js';
import {
	EMAIL_OTP_MAX_ATTEMPTS,
	EMAIL_OTP_MAX_RESENDS
} from 'lib/adaptive_mfa/types.js';
import { codeRequiredAndMissing } from 'lib/client_policy/require_code.js';
import { AMR_FOR_METHOD, DISTINCTION_FOR_METHOD } from 'lib/consts/amr.js';
import { configuration } from 'lib/configs/application.js';
import { meets } from 'lib/helpers/acr_satisfaction.js';
import { hashPassword } from 'lib/helpers/password.js';
import epochTime from 'lib/helpers/epoch_time.js';
import { revokeAccountAccess } from 'lib/end_users/revoke_access.js';

describe('Email OTP step-up factor and security invariants', () => {
	let bucketId: string;
	let userId: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url);
		const bucket = await getBucketStore().create({
			name: 'Email OTP Test',
			slug: 'email-otp-test',
			ownerGroupId: 'grp-otp-1',
			passwordLogin: true
		});
		bucketId = bucket._id;
		const user = await getUserStore(bucketId).create(
			'bob@example.com',
			await hashPassword('StrongPass1234!'),
			true
		);
		userId = user._id;
	});

	beforeEach(async () => {
		await emailOtpChallenges().destroyByOwner('accountId', userId);
	});

	it('stores only a SHA-256 digest and consumes the code strictly once', async () => {
		const issued = await issueEmailOtpChallenge({
			accountId: userId,
			bucketId,
			interactionUid: 'uid-once',
			signals: ['tor']
		});
		expect(issued.code).toMatch(/^\d{6}$/);
		expect(issued.record.codeHash).toMatch(/^[0-9a-f]{64}$/);
		expect(issued.record.codeHash).not.toContain(issued.code);

		const ok = await verifyEmailOtpChallenge({
			id: issued.id,
			interactionUid: 'uid-once',
			accountId: userId,
			bucketId,
			code: issued.code
		});
		expect(ok).toEqual({ ok: true, signals: ['tor'] });

		const replay = await verifyEmailOtpChallenge({
			id: issued.id,
			interactionUid: 'uid-once',
			accountId: userId,
			bucketId,
			code: issued.code
		});
		expect(replay).toEqual({ ok: false, reason: 'invalid_challenge' });
	});

	it('rejects cross-browser interactionUid mismatches', async () => {
		const issued = await issueEmailOtpChallenge({
			accountId: userId,
			bucketId,
			interactionUid: 'browser-a',
			signals: ['vpn']
		});
		const wrongBrowser = await verifyEmailOtpChallenge({
			id: issued.id,
			interactionUid: 'browser-b',
			accountId: userId,
			bucketId,
			code: issued.code
		});
		expect(wrongBrowser).toEqual({ ok: false, reason: 'invalid_challenge' });
	});

	it('destroys challenge after 5 wrong attempts even if right code arrives later', async () => {
		const issued = await issueEmailOtpChallenge({
			accountId: userId,
			bucketId,
			interactionUid: 'uid-cap',
			signals: ['new_country']
		});
		const wrongCode = issued.code === '000000' ? '999999' : '000000';
		for (let i = 1; i < EMAIL_OTP_MAX_ATTEMPTS; i += 1) {
			const res = await verifyEmailOtpChallenge({
				id: issued.id,
				interactionUid: 'uid-cap',
				accountId: userId,
				bucketId,
				code: wrongCode
			});
			expect(res.ok).toBe(false);
			if (!res.ok) expect(res.reason).toBe('wrong');
		}
		const fifth = await verifyEmailOtpChallenge({
			id: issued.id,
			interactionUid: 'uid-cap',
			accountId: userId,
			bucketId,
			code: wrongCode
		});
		expect(fifth).toEqual({ ok: false, reason: 'too_many' });

		const afterDestroyed = await verifyEmailOtpChallenge({
			id: issued.id,
			interactionUid: 'uid-cap',
			accountId: userId,
			bucketId,
			code: issued.code
		});
		expect(afterDestroyed).toEqual({ ok: false, reason: 'invalid_challenge' });
	});

	it('enforces resend cooldown and max 3 resends, resetting attempts on each new code', async () => {
		const issued = await issueEmailOtpChallenge({
			accountId: userId,
			bucketId,
			interactionUid: 'uid-resend',
			signals: ['tor']
		});
		const early = await resendEmailOtpChallenge({
			id: issued.id,
			interactionUid: 'uid-resend',
			accountId: userId,
			bucketId
		});
		expect(early.ok).toBe(false);
		if (!early.ok) expect(early.reason).toBe('cooldown');

		for (let r = 1; r <= EMAIL_OTP_MAX_RESENDS; r += 1) {
			const existing = await emailOtpChallenges().find(issued.id);
			if (!existing) throw new Error('missing challenge');
			await emailOtpChallenges().upsert(
				issued.id,
				{ ...existing, resendAfter: epochTime() - 1 },
				600
			);
			const res = await resendEmailOtpChallenge({
				id: issued.id,
				interactionUid: 'uid-resend',
				accountId: userId,
				bucketId
			});
			expect(res.ok).toBe(true);
			if (res.ok) {
				expect(res.record.attempts).toBe(0);
				expect(res.record.resendCount).toBe(r);
			}
		}

		const finalRec = await emailOtpChallenges().find(issued.id);
		if (!finalRec) throw new Error('missing challenge');
		await emailOtpChallenges().upsert(
			issued.id,
			{ ...finalRec, resendAfter: epochTime() - 1 },
			600
		);
		const overLimit = await resendEmailOtpChallenge({
			id: issued.id,
			interactionUid: 'uid-resend',
			accountId: userId,
			bucketId
		});
		expect(overLimit).toEqual({ ok: false, reason: 'limit' });
	});

	it('sweeps pending Email OTP challenges when account access is revoked', async () => {
		const issued = await issueEmailOtpChallenge({
			accountId: userId,
			bucketId,
			interactionUid: 'uid-revoke',
			signals: ['hosting']
		});
		await revokeAccountAccess(userId);
		const found = await emailOtpChallenges().find(issued.id);
		expect(found).toBeUndefined();
	});

	it('reports honest multi-factor AMR distinct from passkey and explicit app-code requirements', () => {
		const amr = AMR_FOR_METHOD.password_email_otp;
		const acr = configuration.acrMap[DISTINCTION_FOR_METHOD.password_email_otp];
		expect(amr).toEqual(['pwd', 'otp', 'mca', 'mfa']);
		expect(meets(acr, 'multi_factor')).toBe(true);
		expect(meets(acr, 'phishing_resistant')).toBe(false);
		expect(
			codeRequiredAndMissing({ 'signIn.requireCode': true }, acr, amr)
		).toBe(true);
		expect(
			codeRequiredAndMissing(
				{ 'signIn.requireCode': true },
				configuration.acrMap[
					DISTINCTION_FOR_METHOD.passkey_conditional_email_otp
				],
				AMR_FOR_METHOD.passkey_conditional_email_otp
			)
		).toBe(true);
		expect(
			codeRequiredAndMissing(
				{ 'signIn.requireCode': true },
				acr,
				AMR_FOR_METHOD.password_code
			)
		).toBe(false);
		expect(maskEmail('alice@example.com')).toBe('a***@example.com');
	});

	it('blocks verification when account is unverified/locked or attempts are already exhausted', async () => {
		const blocked = await issueEmailOtpChallenge({
			accountId: userId,
			bucketId,
			interactionUid: 'uid-blocked',
			signals: ['tor']
		});
		await getUserStore(bucketId).update(userId, { verified: false });
		try {
			const res = await verifyEmailOtpChallenge({
				id: blocked.id,
				interactionUid: 'uid-blocked',
				accountId: userId,
				bucketId,
				code: blocked.code
			});
			expect(res).toEqual({ ok: false, reason: 'account_blocked' });
			expect(await emailOtpChallenges().find(blocked.id)).toBeUndefined();
		} finally {
			await getUserStore(bucketId).update(userId, { verified: true });
		}

		const exhausted = await issueEmailOtpChallenge({
			accountId: userId,
			bucketId,
			interactionUid: 'uid-exhausted',
			signals: ['vpn']
		});
		await emailOtpChallenges().upsert(
			exhausted.id,
			{ ...exhausted.record, attempts: EMAIL_OTP_MAX_ATTEMPTS },
			600
		);
		const exhaustedRes = await verifyEmailOtpChallenge({
			id: exhausted.id,
			interactionUid: 'uid-exhausted',
			accountId: userId,
			bucketId,
			code: exhausted.code
		});
		expect(exhaustedRes).toEqual({ ok: false, reason: 'too_many' });
		expect(await emailOtpChallenges().find(exhausted.id)).toBeUndefined();
	});
});
