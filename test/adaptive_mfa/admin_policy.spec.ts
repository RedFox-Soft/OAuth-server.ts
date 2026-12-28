import { beforeAll, describe, expect, it } from 'bun:test';
import bootstrap from '../test_helper.js';
import { getBucketStore } from 'lib/adapters/index.js';
import {
	isAdaptiveTightening,
	signInPreview
} from 'lib/admin/buckets/sign_in_preview.js';

describe('adaptive MFA rollout preview and tightening rules', () => {
	let bucketId: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url);
		const bucket = await getBucketStore().create({
			name: 'Admin Policy Test',
			slug: 'adaptive-policy',
			ownerGroupId: 'grp-policy-1',
			passwordLogin: true
		});
		bucketId = bucket._id;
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
});
