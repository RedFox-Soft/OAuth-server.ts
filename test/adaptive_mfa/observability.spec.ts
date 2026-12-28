import { beforeAll, beforeEach, describe, expect, it } from 'bun:test';
import bootstrap from '../test_helper.js';
import { getBucketStore } from 'lib/adapters/index.js';
import {
	noteSecurityAdaptiveChallenged,
	noteSecurityAdaptiveCounted,
	noteSecurityAdaptiveEmailOtp,
	noteSecurityAdaptiveOutcome,
	resetSecurityTalliesForTests
} from 'lib/security_tally/counters.js';
import { readProjectSecurity } from 'lib/security_tally/read.js';
import { wordsOf } from 'lib/person_activity/words.js';
import { now } from 'lib/telemetry/clock.js';

describe('adaptive MFA security tallies and activity timeline wording', () => {
	let bucketId: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url);
		const bucket = await getBucketStore().create({
			name: 'Observability Test',
			slug: 'adaptive-obs',
			ownerGroupId: 'grp-obs-1',
			passwordLogin: true
		});
		bucketId = bucket._id;
		await getBucketStore().update(bucketId, {
			adaptiveMfa: {
				mode: 'count',
				fallback: 'email_otp',
				signals: { tor: true, newCountry: true }
			},
			passwordGuessing: { mode: 'step_up', exempt: [] }
		});
	});

	beforeEach(() => {
		resetSecurityTalliesForTests();
	});

	it('aggregates all adaptive non-PII counters and emits adaptive observation nudge', async () => {
		noteSecurityAdaptiveCounted(bucketId, ['tor', 'new_country']);
		noteSecurityAdaptiveChallenged(bucketId, ['attacker_list', 'tor']);
		noteSecurityAdaptiveEmailOtp(bucketId);
		noteSecurityAdaptiveOutcome(bucketId, 'passed');
		noteSecurityAdaptiveOutcome(bucketId, 'failed');

		const bucket = await getBucketStore().find(bucketId);
		if (!bucket) throw new Error('missing bucket');
		const report = await readProjectSecurity(bucket, 7);

		expect(report.passwordGuessingMode).toBe('step_up');
		expect(report.adaptiveMfaMode).toBe('count');
		expect(report.totals.adaptiveCounted).toBe(1);
		expect(report.totals.adaptiveChallenged).toBe(1);
		expect(report.totals.listedStepUp).toBe(1);
		expect(report.totals.adaptiveEmailOtpSent).toBe(1);
		expect(report.totals.adaptivePassed).toBe(1);
		expect(report.totals.adaptiveFailed).toBe(1);
		expect(report.totals.adaptiveSignalTor).toBe(2);
		expect(report.totals.adaptiveSignalNewCountry).toBe(1);
		expect(report.totals.adaptiveSignalAttackerList).toBe(1);
		expect(
			report.nudges.some((n) => n.kind === 'adaptive_observation_with_hits')
		).toBe(true);
	});

	it('renders closed-union trigger reasons and step-up method on person activity rows', () => {
		const at = now();
		const words = wordsOf(
			{
				_id: 'row-1',
				bucketId,
				accountId: 'acc-1',
				day: at.toISOString().slice(0, 10),
				kind: 'signIn',
				outcome: 'let_in',
				reason: 'adaptive_step_up_passed',
				place: {},
				riskSignals: ['tor', 'new_country'],
				stepUpMethod: 'email_otp',
				count: 1,
				firstAt: at,
				lastAt: at,
				expiresAt: at
			},
			{ place: 'Acme App', client: null, provider: null }
		);
		expect(words.reason).toContain('adaptive');
		expect(words.riskSignals).toEqual(['Tor network', 'New country']);
		expect(words.stepUpMethod).toBe('Email code');
	});
});
