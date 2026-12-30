import { beforeAll, beforeEach, describe, expect, it } from 'bun:test';
import bootstrap from '../test_helper.js';
import { getBucketStore, getPersonActivityStore } from 'lib/adapters/index.js';
import {
	noteSecurityAdaptiveChallenged,
	noteSecurityAdaptiveCounted,
	noteSecurityAdaptiveEmailOtp,
	noteSecurityAdaptiveOutcome,
	resetSecurityTalliesForTests
} from 'lib/security_tally/counters.js';
import { readProjectSecurity } from 'lib/security_tally/read.js';
import { ApplicationConfig, configuration } from 'lib/configs/application.js';
import { AMR_FOR_METHOD, DISTINCTION_FOR_METHOD } from 'lib/consts/amr.js';
import { takeAll } from 'lib/person_activity/buffer.js';
import { noteSignedIn } from 'lib/person_activity/record.js';
import { wordsOf } from 'lib/person_activity/words.js';
import { signInWords } from 'lib/sign_in_alerts/alerts.js';
import { ACCOUNT_TEXTS } from 'lib/i18n/texts/account/index.js';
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

	it('records password_email_otp method for Email OTP sign-ins and renders accurate wording', () => {
		const prevEnabled = ApplicationConfig['personActivity.enabled'];
		ApplicationConfig['personActivity.enabled'] = true;
		takeAll();
		try {
			noteSignedIn({
				bucketId,
				accountId: 'acc-email-otp',
				clientId: 'demo-client',
				redirectUri: 'http://127.0.0.1:3091/callback',
				login: {
					accountId: 'acc-email-otp',
					acr: configuration.acrMap[DISTINCTION_FOR_METHOD.password_email_otp],
					amr: [...AMR_FOR_METHOD.password_email_otp]
				},
				request: new Request('http://127.0.0.1:3090/ui/x/email-otp')
			});
			const rows = takeAll();
			expect(rows).toHaveLength(1);
			const row = rows.at(0);
			if (!row) throw new Error('missing recorded row');
			expect(row.method).toBe('password_email_otp');

			const words = wordsOf(row, {
				place: 'Acme App',
				client: 'demo-client',
				provider: null
			});
			expect(words.method).toBe('Password and an email code');
			expect(words.method).not.toContain('authenticator app');
		} finally {
			ApplicationConfig['personActivity.enabled'] = prevEnabled;
		}
	});

	it('renders failed/counted adaptive reasons, merges stored adaptive fields, and labels alert emails', async () => {
		const at = now();
		const failedWords = wordsOf(
			{
				_id: 'row-fail',
				bucketId,
				accountId: 'acc-merge',
				day: at.toISOString().slice(0, 10),
				kind: 'signIn',
				outcome: 'refused',
				reason: 'adaptive_step_up_failed',
				place: {},
				riskSignals: ['vpn'],
				stepUpMethod: 'passkey',
				count: 1,
				firstAt: at,
				lastAt: at,
				expiresAt: at
			},
			{ place: 'Acme App', client: null, provider: null }
		);
		expect(failedWords.reason).toContain('Failed');
		expect(failedWords.stepUpMethod).toBe('Passkey');

		const countedWords = wordsOf(
			{
				_id: 'row-count',
				bucketId,
				accountId: 'acc-merge',
				day: at.toISOString().slice(0, 10),
				kind: 'signIn',
				outcome: 'let_in',
				reason: 'adaptive_step_up_counted',
				place: {},
				stepUpMethod: 'totp',
				count: 1,
				firstAt: at,
				lastAt: at,
				expiresAt: at
			},
			{ place: 'Acme App', client: null, provider: null }
		);
		expect(countedWords.reason).toContain('observation');
		expect(countedWords.stepUpMethod).toBe('Authenticator app');

		const store = getPersonActivityStore();
		const rowBase = {
			_id: 'row-adaptive-merge',
			bucketId,
			accountId: 'acc-merge',
			day: at.toISOString().slice(0, 10),
			kind: 'signIn' as const,
			outcome: 'let_in' as const,
			reason: 'adaptive_step_up_passed' as const,
			place: {},
			count: 1,
			firstAt: at,
			lastAt: at,
			expiresAt: new Date(at.getTime() + 86_400_000)
		};
		await store.write([rowBase]);
		await store.write([
			{
				...rowBase,
				riskSignals: ['tor'],
				stepUpMethod: 'email_otp'
			}
		]);
		const listed = await store.listForPerson(bucketId, 'acc-merge', {
			kind: 'signIn',
			now: at,
			limit: 10
		});
		expect(listed.rows[0]?.riskSignals).toEqual(['tor']);
		expect(listed.rows[0]?.stepUpMethod).toBe('email_otp');

		const bucket = await getBucketStore().find(bucketId);
		if (!bucket) throw new Error('missing bucket');
		const alertWords = await signInWords(
			{
				...rowBase,
				reason: 'signed_in',
				method: 'password_email_otp'
			},
			bucket,
			'en'
		);
		expect(alertWords.method).toBe(ACCOUNT_TEXTS.en.methodPasswordEmailOtp);
	});
});
