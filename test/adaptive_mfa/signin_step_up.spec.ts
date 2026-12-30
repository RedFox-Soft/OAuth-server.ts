import {
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it
} from 'bun:test';
import bootstrap from '../test_helper.js';
import {
	getBucketStore,
	getPasskeyStore,
	getPersonActivityStore,
	getUserStore
} from 'lib/adapters/index.js';
import { evaluateAdaptiveMfa } from 'lib/adaptive_mfa/evaluate.js';
import { chooseStepUpFactor } from 'lib/adaptive_mfa/factor_ladder.js';
import {
	acceptList,
	resetAttackerListForTests
} from 'lib/attacker_list/state.js';
import {
	acceptPair,
	resetNetworkFactsForTests
} from 'lib/network_facts/state.js';
import { hashPassword } from 'lib/helpers/password.js';
import { rpIdFor } from 'lib/passkeys/relying_party.js';
import { resetSecurityTalliesForTests } from 'lib/security_tally/counters.js';
import { now } from 'lib/telemetry/clock.js';
import { resetPersonActivityForTests } from 'lib/person_activity/buffer.js';
import { makePair } from 'lib/network_facts/facts.js';
import { parseAddress } from 'lib/behind_proxy/net.js';
import { buildMatcher } from 'lib/attacker_list/matcher.js';
import { seedPasskey } from '../passkeys/helpers.ts';
import { mailOn } from '../two_step_page/helpers.ts';

describe('adaptive MFA factual risk evaluation', () => {
	let bucketId: string;
	let userId: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url);
		const bucket = await getBucketStore().create({
			name: 'Adaptive Sign-in Test',
			slug: 'adaptive-signin',
			ownerGroupId: 'grp-adaptive-1',
			passwordLogin: true
		});
		bucketId = bucket._id;
		const user = await getUserStore(bucketId).create(
			'alice@example.com',
			await hashPassword('CorrectHorseBattery1!'),
			true
		);
		userId = user._id;
	});

	beforeEach(() => {
		resetAttackerListForTests();
		resetNetworkFactsForTests();
		resetSecurityTalliesForTests();
		resetPersonActivityForTests();
	});

	it('returns none on clean sign-in when policy is off', async () => {
		const bucket = await getBucketStore().find(bucketId);
		if (!bucket) throw new Error('missing bucket');
		const decision = await evaluateAdaptiveMfa({
			bucket: { ...bucket, adaptiveMfa: undefined },
			accountId: userId,
			callerAddress: '203.0.113.10'
		});
		expect(decision.action).toBe('none');
	});

	it('never challenges federated sign-ins even when signals are active', async () => {
		const decision = await evaluateAdaptiveMfa({
			bucket: {
				_id: bucketId,
				adaptiveMfa: {
					mode: 'step_up',
					fallback: 'email_otp',
					signals: { tor: true, vpn: true, newCountry: true }
				},
				passwordGuessing: { mode: 'step_up', exempt: [] }
			},
			accountId: userId,
			callerAddress: '198.51.100.5',
			federated: true
		});
		expect(decision.action).toBe('none');
	});

	it('never challenges full phishing-resistant passkey sign-ins', async () => {
		const decision = await evaluateAdaptiveMfa({
			bucket: {
				_id: bucketId,
				adaptiveMfa: {
					mode: 'step_up',
					fallback: 'email_otp',
					signals: { tor: true, vpn: true }
				},
				passwordGuessing: { mode: 'step_up', exempt: [] }
			},
			accountId: userId,
			callerAddress: '198.51.100.5',
			phishingResistant: true
		});
		expect(decision.action).toBe('none');
	});

	it('emits attacker_list step_up signal without hard refusal when mode is step_up', async () => {
		const addr = parseAddress('198.51.100.42');
		if (!addr) throw new Error('bad address');
		const nowMs = now().getTime();
		const nowSec = Math.floor(nowMs / 1000);
		acceptList(
			{
				version: 'v1',
				builtAt: now().toISOString(),
				validUntilMs: nowMs + 60 * 60 * 1000,
				entries: 1,
				dispute: 'https://foxtrust.example/review',
				etag: null,
				matcher: buildMatcher([
					{ version: 4, key: addr.value, lastSeen: nowSec, corroborated: true }
				])
			},
			nowMs
		);

		const decision = await evaluateAdaptiveMfa({
			bucket: {
				_id: bucketId,
				adaptiveMfa: { mode: 'off', fallback: 'email_otp', signals: {} },
				passwordGuessing: { mode: 'step_up', exempt: [] }
			},
			accountId: userId,
			callerAddress: '198.51.100.42'
		});
		expect(decision).toEqual({
			action: 'step_up',
			signals: ['attacker_list'],
			attackerListHit: true
		});
	});

	it('skips all triggers when caller IP matches an active exempt network', async () => {
		const addr = parseAddress('198.51.100.42');
		if (!addr) throw new Error('bad address');
		const nowMs = now().getTime();
		const nowSec = Math.floor(nowMs / 1000);
		acceptList(
			{
				version: 'v1',
				builtAt: now().toISOString(),
				validUntilMs: nowMs + 60 * 60 * 1000,
				entries: 1,
				dispute: null,
				etag: null,
				matcher: buildMatcher([
					{ version: 4, key: addr.value, lastSeen: nowSec, corroborated: true }
				])
			},
			nowMs
		);

		const decision = await evaluateAdaptiveMfa({
			bucket: {
				_id: bucketId,
				adaptiveMfa: {
					mode: 'step_up',
					fallback: 'email_otp',
					signals: { tor: true }
				},
				passwordGuessing: {
					mode: 'step_up',
					exempt: [{ network: '198.51.100.0/24' }]
				}
			},
			accountId: userId,
			callerAddress: '198.51.100.42'
		});
		expect(decision.action).toBe('none');
	});

	it('fails open when network facts snapshot is missing or unavailable', async () => {
		resetNetworkFactsForTests();
		const decision = await evaluateAdaptiveMfa({
			bucket: {
				_id: bucketId,
				adaptiveMfa: {
					mode: 'step_up',
					fallback: 'email_otp',
					signals: {
						tor: true,
						vpn: true,
						hosting: true,
						countries: { rule: 'only', codes: ['US'] }
					}
				}
			},
			accountId: userId,
			callerAddress: '203.0.113.55'
		});
		expect(decision.action).toBe('none');
	});

	it('triggers new_device only when comparable 90-day history exists', async () => {
		const bucket = {
			_id: bucketId,
			adaptiveMfa: {
				mode: 'step_up' as const,
				fallback: 'email_otp' as const,
				signals: { newDevice: true }
			}
		};
		const noHistory = await evaluateAdaptiveMfa({
			bucket,
			accountId: userId,
			callerAddress: '203.0.113.20',
			userAgent:
				'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0'
		});
		expect(noHistory.action).toBe('none');

		const past = new Date(now().getTime() - 2 * 24 * 60 * 60 * 1000);
		await getPersonActivityStore().write([
			{
				_id: 'hist-row-1',
				bucketId,
				accountId: userId,
				day: past.toISOString().slice(0, 10),
				kind: 'signIn',
				outcome: 'let_in',
				reason: 'signed_in',
				place: {},
				device: { browser: 'chrome', system: 'windows' },
				count: 1,
				firstAt: past,
				lastAt: past,
				expiresAt: new Date(now().getTime() + 80 * 24 * 60 * 60 * 1000)
			}
		]);

		const sameDevice = await evaluateAdaptiveMfa({
			bucket,
			accountId: userId,
			callerAddress: '203.0.113.20',
			userAgent:
				'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0'
		});
		expect(sameDevice.action).toBe('none');

		const differentDevice = await evaluateAdaptiveMfa({
			bucket,
			accountId: userId,
			callerAddress: '203.0.113.20',
			userAgent:
				'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0; rv:130.0) Gecko/20100101 Firefox/130.0'
		});
		expect(differentDevice).toEqual({
			action: 'step_up',
			signals: ['new_device'],
			attackerListHit: false
		});
	});

	it('triggers Tor and country rules from local network facts and returns count in observation mode', async () => {
		const fakeReader = {
			leaves: 1,
			lookup: () => 0,
			decodeAt: () => ({
				categories: ['tor'],
				country: { iso_code: 'RU' }
			})
		};
		const pair = makePair({
			full: fakeReader as unknown as Parameters<typeof makePair>[0]['full'],
			delta: null,
			fullVersion: 'v1',
			deltaVersion: null,
			builtAt: now().toISOString(),
			onUnreadable: () => {}
		});
		acceptPair(pair, now().getTime());

		const decision = await evaluateAdaptiveMfa({
			bucket: {
				_id: bucketId,
				adaptiveMfa: {
					mode: 'count',
					fallback: 'email_otp',
					signals: {
						tor: true,
						countries: { rule: 'only', codes: ['US', 'DE'] }
					}
				}
			},
			accountId: userId,
			callerAddress: '203.0.113.99'
		});
		expect(decision).toEqual({
			action: 'count',
			signals: ['tor', 'country']
		});
	});

	afterEach(async () => {
		await mailOn(true);
	});

	it('selects verify_email for unverified accounts when Email OTP fallback is chosen', async () => {
		const bucket = await getBucketStore().find(bucketId);
		if (!bucket) throw new Error('missing bucket');
		const chosen = await chooseStepUpFactor(
			{
				...bucket,
				adaptiveMfa: {
					mode: 'step_up',
					fallback: 'email_otp',
					signals: { tor: true }
				}
			},
			{ _id: userId, verified: false, totp: undefined }
		);
		expect(chosen.kind).toBe('verify_email');
	});

	it('covers every chooseStepUpFactor ladder branch', async () => {
		const bucket = await getBucketStore().find(bucketId);
		if (!bucket) throw new Error('missing bucket');
		const totp = {
			secret: 'JBSWY3DPEHPK3PXP',
			enrolledAt: new Date(),
			lastStep: 0,
			via: 'self' as const
		};
		const pk = await seedPasskey(bucketId, userId, { rpId: rpIdFor(bucket) });
		try {
			const passkeyNoTotp = await chooseStepUpFactor(
				{
					...bucket,
					passkeyLogin: true,
					adaptiveMfa: {
						mode: 'step_up',
						fallback: 'email_otp',
						signals: { tor: true }
					}
				},
				{ _id: userId, verified: true, totp: undefined }
			);
			expect(passkeyNoTotp).toEqual({ kind: 'passkey', hasTotp: false });

			const passkeyWithTotp = await chooseStepUpFactor(
				{
					...bucket,
					passkeyLogin: true,
					adaptiveMfa: {
						mode: 'step_up',
						fallback: 'email_otp',
						signals: { tor: true }
					}
				},
				{ _id: userId, verified: true, totp }
			);
			expect(passkeyWithTotp).toEqual({ kind: 'passkey', hasTotp: true });
		} finally {
			await getPasskeyStore().remove(bucketId, userId, pk._id);
		}

		const totpOnly = await chooseStepUpFactor(
			{
				...bucket,
				passkeyLogin: true,
				adaptiveMfa: {
					mode: 'step_up',
					fallback: 'email_otp',
					signals: { tor: true }
				}
			},
			{ _id: userId, verified: true, totp }
		);
		expect(totpOnly).toEqual({ kind: 'totp' });

		const enroll = await chooseStepUpFactor(
			{
				...bucket,
				passkeyLogin: false,
				adaptiveMfa: {
					mode: 'step_up',
					fallback: 'totp_enroll',
					signals: { tor: true }
				}
			},
			{ _id: userId, verified: true, totp: undefined }
		);
		expect(enroll).toEqual({ kind: 'totp_enroll' });

		await mailOn(false);
		const failOpen = await chooseStepUpFactor(
			{
				...bucket,
				passkeyLogin: false,
				adaptiveMfa: {
					mode: 'step_up',
					fallback: 'email_otp',
					signals: { tor: true }
				}
			},
			{ _id: userId, verified: true, totp: undefined }
		);
		expect(failOpen).toEqual({
			kind: 'fail_open',
			reason: 'mail_unconfigured'
		});

		await mailOn(true);
		const emailOtp = await chooseStepUpFactor(
			{
				...bucket,
				passkeyLogin: false,
				adaptiveMfa: {
					mode: 'step_up',
					fallback: 'email_otp',
					signals: { tor: true }
				}
			},
			{ _id: userId, verified: true, totp: undefined }
		);
		expect(emailOtp).toEqual({ kind: 'email_otp' });
	});

	it('covers vpn, hosting, not-country, new_country, and non-public address filtering', async () => {
		const fakeReader = {
			leaves: 1,
			lookup: () => 0,
			decodeAt: () => ({
				categories: ['vpn', 'hosting'],
				country: { iso_code: 'DE' }
			})
		};
		acceptPair(
			makePair({
				full: fakeReader as unknown as Parameters<typeof makePair>[0]['full'],
				delta: null,
				fullVersion: 'v1',
				deltaVersion: null,
				builtAt: now().toISOString(),
				onUnreadable: () => {}
			}),
			now().getTime()
		);

		const past = new Date(now().getTime() - 2 * 24 * 60 * 60 * 1000);
		await getPersonActivityStore().write([
			{
				_id: 'hist-country-1',
				bucketId,
				accountId: userId,
				day: past.toISOString().slice(0, 10),
				kind: 'signIn',
				outcome: 'let_in',
				reason: 'signed_in',
				place: {},
				facts: { country: 'US', categories: [] },
				count: 1,
				firstAt: past,
				lastAt: past,
				expiresAt: new Date(now().getTime() + 80 * 24 * 60 * 60 * 1000)
			}
		]);

		const policyBucket = {
			_id: bucketId,
			adaptiveMfa: {
				mode: 'step_up' as const,
				fallback: 'email_otp' as const,
				signals: {
					vpn: true,
					hosting: true,
					newCountry: true,
					countries: { rule: 'not' as const, codes: ['DE'] }
				}
			}
		};

		const hit = await evaluateAdaptiveMfa({
			bucket: policyBucket,
			accountId: userId,
			callerAddress: '203.0.113.88'
		});
		expect(hit).toEqual({
			action: 'step_up',
			signals: ['vpn', 'hosting', 'country', 'new_country'],
			attackerListHit: false
		});

		const privateIp = await evaluateAdaptiveMfa({
			bucket: policyBucket,
			accountId: userId,
			callerAddress: '127.0.0.1'
		});
		expect(privateIp.action).toBe('none');

		const cloudflareIp = await evaluateAdaptiveMfa({
			bucket: policyBucket,
			accountId: userId,
			callerAddress: '104.16.0.1'
		});
		expect(cloudflareIp.action).toBe('none');
	});
});
