import { beforeAll, beforeEach, describe, expect, it } from 'bun:test';
import bootstrap from '../test_helper.js';
import { getBucketStore, getUserStore } from 'lib/adapters/index.js';
import { configuration } from 'lib/configs/application.js';
import { makePair } from 'lib/network_facts/facts.js';
import {
	acceptPair,
	resetNetworkFactsForTests
} from 'lib/network_facts/state.js';
import { hashPassword } from 'lib/helpers/password.js';
import { now } from 'lib/telemetry/clock.js';
import { OIDCContext } from 'lib/helpers/oidc_context.js';
import loginPrompt from 'lib/helpers/interaction_policy/prompts/login.js';
import { Session } from 'lib/models/session.js';
import { resetSecurityTalliesForTests } from 'lib/security_tally/counters.js';

describe('adaptive MFA on weak existing SSO sessions', () => {
	let bucketId: string;
	let userId: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url);
		const bucket = await getBucketStore().create({
			name: 'SSO Adaptive Test',
			slug: 'sso-adaptive',
			ownerGroupId: 'grp-sso-1',
			passwordLogin: true
		});
		bucketId = bucket._id;
		await getBucketStore().update(bucketId, {
			adaptiveMfa: {
				mode: 'step_up',
				fallback: 'email_otp',
				signals: { tor: true }
			}
		});
		const user = await getUserStore(bucketId).create(
			'carol@example.com',
			await hashPassword('StrongPass1234!'),
			true
		);
		userId = user._id;
	});

	beforeEach(() => {
		resetSecurityTalliesForTests();
		resetNetworkFactsForTests();
		const fakeReader = {
			leaves: 1,
			lookup: () => 0,
			decodeAt: () => ({ categories: ['tor'], country: { iso_code: 'NL' } })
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
	});

	function buildCtx(acr: string, upstream?: { providerId: string }) {
		const oidc = new OIDCContext({
			params: {},
			bucket: { _id: bucketId, slug: 'sso-adaptive' },
			callerAddress: '203.0.113.77',
			userAgent: 'Mozilla/5.0 Chrome/130.0.0.0'
		});
		const session = new Session({
			jti: 'sess-1',
			accountId: userId,
			bucketId,
			acr,
			...(upstream ? { upstream } : {})
		});
		oidc.entity('Session', session);
		oidc.entity('Account', {
			accountId: userId,
			bucketId,
			provisioned: false,
			claims: async () => ({ sub: userId })
		});
		return oidc;
	}

	function adaptiveCheck() {
		const prompt = loginPrompt();
		const check = prompt.checks.find((c) => c.reason === 'adaptive_step_up');
		if (!check) throw new Error('missing adaptive_step_up check');
		return check;
	}

	it('requests adaptive_step_up with interaction_required for weak password-only SSO sessions on Tor', async () => {
		const check = adaptiveCheck();
		expect(check.error).toBe('interaction_required');

		const oidc = buildCtx(configuration.acrMap.password);
		expect(await check.check(oidc)).toBe(true);
	});

	it('does not loop once oidc.result.login is already present', async () => {
		const check = adaptiveCheck();
		const oidc = buildCtx(configuration.acrMap.password);
		oidc.result = { login: { accountId: userId } };
		expect(await check.check(oidc)).toBe(false);
	});

	it('skips federated and full phishing-resistant passkey SSO sessions on Tor', async () => {
		const check = adaptiveCheck();

		const fed = buildCtx(configuration.acrMap.federated, {
			providerId: 'corp-oidc'
		});
		expect(await check.check(fed)).toBe(false);

		const passkey = buildCtx(configuration.acrMap.phishing_resistant);
		expect(await check.check(passkey)).toBe(false);

		const mfa = buildCtx(configuration.acrMap.multi_factor);
		expect(await check.check(mfa)).toBe(false);
	});
});
