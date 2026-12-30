import { afterEach, beforeAll, describe, expect, it } from 'bun:test';
import bootstrap from '../test_helper.js';
import { elysia } from 'lib/index.ts';
import { ISSUER } from 'lib/configs/env.js';
import { getBucketStore, getUserStore } from 'lib/adapters/index.ts';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { ADMIN_BUCKET_ID, ADMIN_SESSION_COOKIE } from 'lib/admin/consts.ts';
import {
	isAdaptiveTightening,
	signInPreview
} from 'lib/admin/buckets/sign_in_preview.js';
import { rpIdFor } from 'lib/passkeys/relying_party.js';
import { sessionFor } from '../admin_session.ts';
import { createAdministrator } from '../administrators.ts';
import { seedPasskey } from '../passkeys/helpers.ts';
import { mailOn } from '../two_step_page/helpers.ts';

async function patchProject(
	bucketId: string,
	cookie: string,
	body: Record<string, unknown>
): Promise<{ status: number; body: Record<string, unknown> }> {
	const res = await elysia.handle(
		new Request(`${ISSUER}/admin/api/projects/${bucketId}`, {
			method: 'PATCH',
			headers: {
				cookie,
				'content-type': 'application/json'
			},
			body: JSON.stringify(body)
		})
	);
	const text = await res.text();
	return {
		status: res.status,
		body: text ? (JSON.parse(text) as Record<string, unknown>) : {}
	};
}

describe('adaptive MFA rollout preview and tightening rules', () => {
	let bucketId: string;
	let adminCookie: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url);
		await ensureAdminSeed();
		const bucket = await getBucketStore().create({
			name: 'Admin Policy Test',
			slug: 'adaptive-policy',
			ownerGroupId: 'grp-policy-1',
			passwordLogin: true
		});
		bucketId = bucket._id;
		const admin = await createAdministrator('super', 'adaptive-admin@x.io');
		adminCookie = `${ADMIN_SESSION_COOKIE}=${(await sessionFor(admin))._id}`;
		await mailOn(true);
	});

	afterEach(async () => {
		await mailOn(true);
		await getBucketStore().update(ADMIN_BUCKET_ID, {
			adaptiveMfa: undefined,
			passwordGuessing: undefined
		});
	});

	it('detects every tightening transition in isAdaptiveTightening', () => {
		const off = {
			mode: 'off' as const,
			fallback: 'email_otp' as const,
			signals: {}
		};
		const count = {
			mode: 'count' as const,
			fallback: 'email_otp' as const,
			signals: { tor: true }
		};
		const stepTor = {
			mode: 'step_up' as const,
			fallback: 'email_otp' as const,
			signals: { tor: true }
		};
		expect(isAdaptiveTightening(off, count)).toBe(false);
		expect(isAdaptiveTightening(count, stepTor)).toBe(true);
		expect(
			isAdaptiveTightening(stepTor, {
				...stepTor,
				signals: { tor: true, vpn: true }
			})
		).toBe(true);
		expect(
			isAdaptiveTightening(stepTor, {
				...stepTor,
				fallback: 'totp_enroll'
			})
		).toBe(true);
		expect(
			isAdaptiveTightening(stepTor, {
				...stepTor,
				signals: { tor: true, countries: { rule: 'not', codes: ['RU'] } }
			})
		).toBe(true);
		expect(
			isAdaptiveTightening(
				{
					...stepTor,
					signals: {
						tor: true,
						countries: { rule: 'only', codes: ['US', 'DE'] }
					}
				},
				{
					...stepTor,
					signals: { tor: true, countries: { rule: 'only', codes: ['US'] } }
				}
			)
		).toBe(true);
		expect(isAdaptiveTightening(stepTor, off)).toBe(false);
	});

	it('returns counted preview for entering adaptive step_up and attacker-list step_up', async () => {
		const bucket = await getBucketStore().find(bucketId);
		if (!bucket) throw new Error('missing bucket');
		const preview = await signInPreview(bucket, {
			passwordGuessing: { mode: 'step_up' },
			adaptiveMfa: {
				mode: 'step_up',
				fallback: 'totp_enroll',
				signals: { tor: true }
			}
		});
		if (!preview) throw new Error('expected preview');
		expect(preview.changes).toContain('guessingStepUpOn');
		expect(preview.changes).toContain('adaptiveStepUpOn');
		expect(typeof preview.expect.adaptiveCounted).toBe('number');
		expect(typeof preview.expect.passwordWithoutFactor).toBe('number');
		expect(typeof preview.expect.listedAttempts).toBe('number');
		expect(typeof preview.expect.listedRightPassword).toBe('number');
	});

	it('covers country-rule tightening variants and passkey-holder preview counting', async () => {
		const only = {
			mode: 'step_up' as const,
			fallback: 'email_otp' as const,
			signals: { countries: { rule: 'only' as const, codes: ['US', 'DE'] } }
		};
		expect(
			isAdaptiveTightening(only, {
				...only,
				signals: { countries: { rule: 'not', codes: ['RU'] } }
			})
		).toBe(true);
		const notRu = {
			...only,
			signals: { countries: { rule: 'not' as const, codes: ['RU'] } }
		};
		expect(
			isAdaptiveTightening(notRu, {
				...only,
				signals: { countries: { rule: 'not', codes: ['RU', 'CN'] } }
			})
		).toBe(true);
		expect(
			isAdaptiveTightening(
				{
					...only,
					signals: { countries: { rule: 'not', codes: ['RU', 'CN'] } }
				},
				notRu
			)
		).toBe(false);

		const pkCreated = await getBucketStore().create({
			name: 'Preview Passkey Test',
			slug: 'adaptive-preview-pk',
			ownerGroupId: 'grp-policy-pk',
			passwordLogin: true
		});
		const pkBucket = await getBucketStore().update(pkCreated._id, {
			passkeyLogin: true
		});
		if (!pkBucket) throw new Error('missing pk bucket');
		const holder = await getUserStore(pkBucket._id).create(
			'holder@example.com',
			await Bun.password.hash('Pass1234!'),
			true
		);
		await getUserStore(pkBucket._id).create(
			'noholder@example.com',
			await Bun.password.hash('Pass1234!'),
			true
		);
		await seedPasskey(pkBucket._id, holder._id, { rpId: rpIdFor(pkBucket) });

		const preview = await signInPreview(pkBucket, {
			adaptiveMfa: {
				mode: 'step_up',
				fallback: 'email_otp',
				signals: { tor: true }
			}
		});
		if (!preview) throw new Error('expected preview');
		expect(preview.expect.passwordWithoutFactor).toBe(1);
		expect(preview.consequences.join(' ')).toContain('Email OTP');
	});

	it('validates country codes, mail delivery requirement, and admin lockout guard via PATCH', async () => {
		const badCode = await patchProject(bucketId, adminCookie, {
			adaptiveMfa: {
				mode: 'count',
				fallback: 'email_otp',
				signals: { countries: { rule: 'only', codes: ['us'] } }
			}
		});
		expect(badCode.status).toBe(422);

		const emptyCodes = await patchProject(bucketId, adminCookie, {
			adaptiveMfa: {
				mode: 'count',
				fallback: 'email_otp',
				signals: { countries: { rule: 'only', codes: [] } }
			}
		});
		expect(emptyCodes.status).toBe(422);

		const normalized = await patchProject(bucketId, adminCookie, {
			adaptiveMfa: {
				mode: 'count',
				fallback: 'email_otp',
				signals: { countries: { rule: 'only', codes: ['US', 'US', 'DE'] } }
			}
		});
		expect(normalized.status).toBe(200);
		const stored = await getBucketStore().find(bucketId);
		expect(stored?.adaptiveMfa?.signals.countries?.codes).toEqual(['US', 'DE']);

		await mailOn(false);
		const noMailAdaptive = await patchProject(bucketId, adminCookie, {
			adaptiveMfa: {
				mode: 'step_up',
				fallback: 'email_otp',
				signals: { tor: true }
			}
		});
		expect(noMailAdaptive.status).toBe(409);
		expect(JSON.stringify(noMailAdaptive.body)).toContain('mail delivery');

		const noMailGuessing = await patchProject(bucketId, adminCookie, {
			passwordGuessing: { mode: 'step_up', exempt: [] }
		});
		expect(noMailGuessing.status).toBe(409);

		await mailOn(true);
		const unverifiedAdmin = await createAdministrator(
			'super',
			'adaptive-unverified-admin@x.io'
		);
		await getUserStore(ADMIN_BUCKET_ID).update(unverifiedAdmin._id, {
			verified: false
		});
		const unverifiedCookie = `${ADMIN_SESSION_COOKIE}=${(await sessionFor(unverifiedAdmin))._id}`;
		const lockedOut = await patchProject(ADMIN_BUCKET_ID, unverifiedCookie, {
			adaptiveMfa: {
				mode: 'step_up',
				fallback: 'email_otp',
				signals: { tor: true }
			}
		});
		expect(lockedOut.status).toBe(409);
		expect(JSON.stringify(lockedOut.body)).toContain(
			'Set up a passkey or authenticator app'
		);

		await getUserStore(ADMIN_BUCKET_ID).update(unverifiedAdmin._id, {
			verified: true
		});
		const allowedPreview = await patchProject(
			ADMIN_BUCKET_ID,
			unverifiedCookie,
			{
				adaptiveMfa: {
					mode: 'step_up',
					fallback: 'email_otp',
					signals: { tor: true }
				}
			}
		);
		expect(allowedPreview.status).toBe(409);
		expect(allowedPreview.body.confirmationRequired).toBe(true);
	});
});
