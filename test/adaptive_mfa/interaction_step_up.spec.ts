import {
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it
} from 'bun:test';
import { Type } from '@sinclair/typebox';
import { isoBase64URL } from '@simplewebauthn/server/helpers';
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/server';
import bootstrap, { bindClientToBucket } from '../test_helper.js';
import { AuthorizationRequest } from '../AuthorizationRequest.js';
import {
	PEER_HEADER,
	statePeerThroughHeader
} from '../caller_address/helper.js';
import { codeFor, mailOn, mailsTo } from '../two_step_page/helpers.js';
import { SoftAuthenticator } from '../passkeys/authenticator.js';
import { present, shaped } from '../shape.js';
import { elysia } from 'lib/index.js';
import {
	getBucketStore,
	getPasskeyStore,
	getUserStore
} from 'lib/adapters/index.js';
import type { AdaptiveMfaPolicy } from 'lib/adapters/types.js';
import { Interaction } from 'lib/models/interaction.js';
import { emailOtpChallenges } from 'lib/adaptive_mfa/email_otp.js';
import { EMAIL_OTP_MAX_RESENDS } from 'lib/adaptive_mfa/types.js';
import epochTime from 'lib/helpers/epoch_time.js';
import { hashPassword } from 'lib/helpers/password.js';
import { resetSentEmails } from 'lib/mail/mailer.js';
import { makePair } from 'lib/network_facts/facts.js';
import {
	acceptPair,
	resetNetworkFactsForTests
} from 'lib/network_facts/state.js';
import { verifyAdd } from 'lib/passkeys/ceremony.js';
import { rpIdFor } from 'lib/passkeys/relying_party.js';
import {
	resetPersonActivityForTests,
	takeAll
} from 'lib/person_activity/buffer.js';
import { resetSecurityTalliesForTests } from 'lib/security_tally/counters.js';
import { readProjectSecurity } from 'lib/security_tally/read.js';
import { now } from 'lib/telemetry/clock.js';
import { MAX_ATTEMPTS_PER_INTERACTION } from 'lib/totp/consts.js';

const CLIENT = 'adaptive-app';
const PASSWORD = 'StrongPassword1234!';
const SECRET = 'JBSWY3DPEHPK3PXP';
const TOR_IP = '203.0.113.99';
const ORIGIN = 'http://e.ly';

const StepUpPasskeyProps = Type.Object({
	ceremonyId: Type.String(),
	optionsJson: Type.String(),
	hasTotp: Type.Optional(Type.Boolean()),
	signals: Type.Array(Type.String())
});

const TotpEnrollProps = Type.Object({
	secretText: Type.String()
});

function mergeCookies(jar: string, response: Response): string {
	const map = new Map<string, string>();
	for (const part of jar.split(';')) {
		const trimmed = part.trim();
		const eq = trimmed.indexOf('=');
		if (eq > 0) map.set(trimmed.slice(0, eq), trimmed.slice(eq + 1));
	}
	for (const header of response.headers.getSetCookie()) {
		const first = header.split(';')[0]?.trim() ?? '';
		const eq = first.indexOf('=');
		if (eq <= 0) continue;
		const name = first.slice(0, eq);
		const value = first.slice(eq + 1);
		if (value === '') map.delete(name);
		else map.set(name, value);
	}
	return [...map.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

function propsFrom(html: string): unknown {
	const match = /<script>window\.PROPS=(.+?)<\/script>/.exec(html);
	if (!match?.[1]) {
		throw new Error('expected window.PROPS script in HTML');
	}
	return JSON.parse(match[1]) as unknown;
}

function codeInEmail(email: string): string {
	const mail = present(mailsTo(email).at(-1), `email to ${email}`);
	const found = /\b(\d{6})\b/.exec(mail.text);
	if (!found?.[1]) {
		throw new Error(`expected 6-digit code in mail: ${mail.text}`);
	}
	return found[1];
}

function enableTorFacts(): void {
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
}

async function startAuth(
	existingCookies = '',
	fromIp?: string
): Promise<{ uid: string; cookie: string; location: string }> {
	const auth = new AuthorizationRequest({
		client_id: CLIENT,
		scope: 'openid'
	});
	const query = new URLSearchParams(
		Object.entries(auth.params).filter(
			(entry): entry is [string, string] => typeof entry[1] === 'string'
		)
	).toString();
	const response = await elysia.handle(
		new Request(`${ORIGIN}/auth?${query}`, {
			headers: {
				...(existingCookies ? { cookie: existingCookies } : {}),
				...(fromIp ? { [PEER_HEADER]: fromIp } : {})
			},
			redirect: 'manual'
		})
	);
	const location = present(
		response.headers.get('location'),
		'redirect from /auth'
	);
	const pathname = new URL(location, ORIGIN).pathname;
	const match = /^\/ui\/([^/]+)\/login$/.exec(pathname);
	if (!match?.[1]) {
		throw new Error(`unexpected /auth location: ${location}`);
	}
	return {
		uid: match[1],
		cookie: mergeCookies(existingCookies, response),
		location
	};
}

async function uiGet(
	path: string,
	cookie: string,
	fromIp?: string
): Promise<{ response: Response; cookie: string }> {
	const response = await elysia.handle(
		new Request(`${ORIGIN}${path}`, {
			headers: {
				cookie,
				...(fromIp ? { [PEER_HEADER]: fromIp } : {})
			},
			redirect: 'manual'
		})
	);
	return { response, cookie: mergeCookies(cookie, response) };
}

async function uiPost(
	path: string,
	cookie: string,
	fields: Record<string, string>,
	fromIp?: string
): Promise<{ response: Response; cookie: string }> {
	const response = await elysia.handle(
		new Request(`${ORIGIN}${path}`, {
			method: 'POST',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				cookie,
				...(fromIp ? { [PEER_HEADER]: fromIp } : {})
			},
			body: new URLSearchParams(fields).toString(),
			redirect: 'manual'
		})
	);
	return { response, cookie: mergeCookies(cookie, response) };
}

let userSeq = 0;

describe('adaptive MFA interaction step-up routes', () => {
	let bucketId: string;
	let rpId: string;

	async function createPerson(
		options: {
			verified?: boolean;
			totp?: boolean;
			active?: boolean;
		} = {}
	): Promise<{ id: string; email: string }> {
		userSeq += 1;
		const email = `adaptive-${String(userSeq)}@example.com`;
		const user = await getUserStore(bucketId).create(
			email,
			await hashPassword(PASSWORD),
			options.verified ?? true
		);
		if (options.totp) {
			await getUserStore(bucketId).update(user._id, {
				totp: {
					secret: SECRET,
					enrolledAt: new Date(),
					lastStep: 0,
					via: 'self'
				}
			});
		}
		if (options.active === false) {
			await getUserStore(bucketId).update(user._id, { active: false });
		}
		return { id: user._id, email };
	}

	async function setPolicy(
		adaptiveMfa: AdaptiveMfaPolicy,
		passkeyLogin = false
	): Promise<void> {
		await getBucketStore().update(bucketId, { adaptiveMfa, passkeyLogin });
	}

	async function attachFullPasskey(userId: string): Promise<{
		passkeyId: string;
		device: SoftAuthenticator;
	}> {
		const device = new SoftAuthenticator();
		const userHandle = isoBase64URL.fromBuffer(
			crypto.getRandomValues(new Uint8Array(16))
		);
		const challenge = isoBase64URL.fromBuffer(
			crypto.getRandomValues(new Uint8Array(32))
		);
		const attestation = await device.create(
			{
				challenge,
				rp: { id: rpId },
				user: { id: userHandle }
			},
			{ origin: ORIGIN }
		);
		const verified = await verifyAdd(attestation, {
			rpId,
			origin: ORIGIN,
			challenge
		});
		if (!verified.ok) throw new Error('expected valid test attestation');
		await getUserStore(bucketId).update(userId, { webauthnUserId: userHandle });
		const passkeyId = `pk-${userId}-${crypto.randomUUID()}`;
		await getPasskeyStore().create({
			_id: passkeyId,
			bucketId,
			accountId: userId,
			credentialId: verified.passkey.credentialId,
			publicKey: verified.passkey.publicKey,
			rpId,
			counter: verified.passkey.counter,
			backupEligible: verified.passkey.backupEligible,
			backedUp: verified.passkey.backedUp,
			transports: verified.passkey.transports,
			aaguid: verified.passkey.aaguid,
			createdAt: new Date(),
			createdVia: 'password_code',
			createdOn: { browser: 'chrome', system: 'windows' }
		});
		return { passkeyId, device };
	}

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'adaptive_mfa' });
		statePeerThroughHeader();
		const bucket = await getBucketStore().create({
			name: 'Adaptive Route Test',
			ownerGroupId: 'grp-adaptive-routes',
			passwordLogin: true
		});
		bucketId = bucket._id;
		rpId = rpIdFor(bucket);
		await bindClientToBucket(CLIENT, bucketId);
	});

	beforeEach(async () => {
		resetNetworkFactsForTests();
		resetSecurityTalliesForTests();
		resetPersonActivityForTests();
		resetSentEmails();
		await mailOn(true);
	});

	afterEach(async () => {
		await mailOn(true);
	});

	it('records observation count without prompting in count mode', async () => {
		enableTorFacts();
		await setPolicy({
			mode: 'count',
			fallback: 'email_otp',
			signals: { tor: true }
		});
		const user = await createPerson();
		const { uid, cookie } = await startAuth('', TOR_IP);
		const login = await uiPost(
			`/ui/${uid}/login`,
			cookie,
			{ username: user.email, password: PASSWORD },
			TOR_IP
		);
		expect(login.response.status).toBe(303);
		expect(login.response.headers.get('location')).toMatch(
			/\/(auth\/|ui\/[^/]+\/consent$)/
		);

		const bucket = present(await getBucketStore().find(bucketId), 'bucket');
		const security = await readProjectSecurity(bucket, 7);
		expect(security.totals.adaptiveCounted).toBe(1);
		const rows = takeAll();
		expect(
			rows.some(
				(r) =>
					r.accountId === user.id && r.reason === 'adaptive_step_up_counted'
			)
		).toBe(true);
	});

	it('completes Email OTP step-up including resend cooldown, resend limit, wrong code, and success', async () => {
		enableTorFacts();
		await setPolicy({
			mode: 'step_up',
			fallback: 'email_otp',
			signals: { tor: true }
		});
		const user = await createPerson();
		const { uid, cookie } = await startAuth('', TOR_IP);

		const login = await uiPost(
			`/ui/${uid}/login`,
			cookie,
			{ username: user.email, password: PASSWORD },
			TOR_IP
		);
		expect(login.response.status).toBe(303);
		expect(login.response.headers.get('location')).toBe(`/ui/${uid}/email-otp`);

		const sentFirst = present(mailsTo(user.email).at(-1), 'first OTP email');
		expect(sentFirst.text).not.toContain(TOR_IP);
		expect(sentFirst.text).not.toContain('Tor');

		const page = await uiGet(`/ui/${uid}/email-otp`, login.cookie, TOR_IP);
		expect(page.response.status).toBe(200);
		const pageHtml = await page.response.text();
		expect(pageHtml).toContain('a***@example.com');
		expect(pageHtml).toContain('a privacy network (Tor)');

		const earlyResend = await uiPost(
			`/ui/${uid}/email-otp/resend`,
			page.cookie,
			{},
			TOR_IP
		);
		expect(earlyResend.response.status).toBe(429);

		const currentInteraction = present(
			await Interaction.tryFind(uid),
			'active interaction'
		);
		const challengeId = present(
			currentInteraction.payload.adaptiveStepUp?.emailOtpId,
			'active OTP challenge id'
		);
		for (let r = 1; r <= EMAIL_OTP_MAX_RESENDS; r += 1) {
			const existing = present(
				await emailOtpChallenges().find(challengeId),
				'active OTP challenge'
			);
			await emailOtpChallenges().upsert(
				challengeId,
				{ ...existing, resendAfter: epochTime() - 1 },
				600
			);
			const resent = await uiPost(
				`/ui/${uid}/email-otp/resend`,
				page.cookie,
				{},
				TOR_IP
			);
			expect(resent.response.status).toBe(200);
			const resentHtml = await resent.response.text();
			expect(resentHtml).toContain('a***@example.com');
		}

		const finalRec = present(
			await emailOtpChallenges().find(challengeId),
			'OTP challenge after max resends'
		);
		await emailOtpChallenges().upsert(
			challengeId,
			{ ...finalRec, resendAfter: epochTime() - 1 },
			600
		);
		const overLimit = await uiPost(
			`/ui/${uid}/email-otp/resend`,
			page.cookie,
			{},
			TOR_IP
		);
		expect(overLimit.response.status).toBe(400);

		const latestCode = codeInEmail(user.email);
		const wrongCode = latestCode === '000000' ? '999999' : '000000';
		const wrong = await uiPost(
			`/ui/${uid}/email-otp`,
			page.cookie,
			{ code: wrongCode },
			TOR_IP
		);
		expect(wrong.response.status).toBe(400);
		expect(await wrong.response.text()).toContain('4');

		const right = await uiPost(
			`/ui/${uid}/email-otp`,
			wrong.cookie,
			{ code: latestCode },
			TOR_IP
		);
		expect(right.response.status).toBe(303);
		expect(right.response.headers.get('location')).toMatch(
			/\/(auth\/|ui\/[^/]+\/consent$)/
		);

		const bucket = present(await getBucketStore().find(bucketId), 'bucket');
		const security = await readProjectSecurity(bucket, 7);
		expect(security.totals.adaptiveChallenged).toBe(1);
		expect(security.totals.adaptiveEmailOtpSent).toBe(
			1 + EMAIL_OTP_MAX_RESENDS
		);
		expect(security.totals.adaptivePassed).toBe(1);
		const rows = takeAll();
		expect(
			rows.some(
				(r) =>
					r.accountId === user.id &&
					r.reason === 'adaptive_step_up_passed' &&
					r.stepUpMethod === 'email_otp'
			)
		).toBe(true);
	});

	it('handles Email OTP failures, expired challenges, missing stepUp state, and deactivated resend', async () => {
		enableTorFacts();
		await setPolicy({
			mode: 'step_up',
			fallback: 'email_otp',
			signals: { tor: true }
		});
		const user = await createPerson();

		const clean = await startAuth('', TOR_IP);
		expect(
			(
				await uiGet(`/ui/${clean.uid}/email-otp`, clean.cookie)
			).response.headers.get('location')
		).toBe(`/ui/${clean.uid}/login`);
		expect(
			(
				await uiPost(`/ui/${clean.uid}/email-otp`, clean.cookie, {
					code: '123456'
				})
			).response.headers.get('location')
		).toBe(`/ui/${clean.uid}/login`);
		expect(
			(
				await uiPost(`/ui/${clean.uid}/email-otp/resend`, clean.cookie, {})
			).response.headers.get('location')
		).toBe(`/ui/${clean.uid}/login`);

		const flow1 = await startAuth('', TOR_IP);
		const login1 = await uiPost(
			`/ui/${flow1.uid}/login`,
			flow1.cookie,
			{ username: user.email, password: PASSWORD },
			TOR_IP
		);
		const wrongCode =
			codeInEmail(user.email) === '000000' ? '999999' : '000000';
		let cookie1 = login1.cookie;
		for (let i = 0; i < MAX_ATTEMPTS_PER_INTERACTION; i += 1) {
			const attempt = await uiPost(
				`/ui/${flow1.uid}/email-otp`,
				cookie1,
				{ code: wrongCode },
				TOR_IP
			);
			expect(attempt.response.status).toBe(400);
			cookie1 = attempt.cookie;
		}
		const afterFail = await uiGet(`/ui/${flow1.uid}/email-otp`, cookie1);
		expect(afterFail.response.headers.get('location')).toBe(
			`/ui/${flow1.uid}/login`
		);

		const bucket = present(await getBucketStore().find(bucketId), 'bucket');
		const security = await readProjectSecurity(bucket, 7);
		expect(security.totals.adaptiveFailed).toBe(1);
		expect(
			takeAll().some(
				(r) =>
					r.accountId === user.id &&
					r.reason === 'adaptive_step_up_failed' &&
					r.stepUpMethod === 'email_otp'
			)
		).toBe(true);

		const flow2 = await startAuth('', TOR_IP);
		const login2 = await uiPost(
			`/ui/${flow2.uid}/login`,
			flow2.cookie,
			{ username: user.email, password: PASSWORD },
			TOR_IP
		);
		await emailOtpChallenges().destroyByOwner('accountId', user.id);
		const expired = await uiGet(`/ui/${flow2.uid}/email-otp`, login2.cookie);
		expect(expired.response.status).toBe(400);

		const flow3 = await startAuth('', TOR_IP);
		const login3 = await uiPost(
			`/ui/${flow3.uid}/login`,
			flow3.cookie,
			{ username: user.email, password: PASSWORD },
			TOR_IP
		);
		await getUserStore(bucketId).update(user.id, { active: false });
		const deactivatedResend = await uiPost(
			`/ui/${flow3.uid}/email-otp/resend`,
			login3.cookie,
			{}
		);
		expect(deactivatedResend.response.headers.get('location')).toBe(
			`/ui/${flow3.uid}/login`
		);
	});

	it('handles verify_email, fail_open, TOTP step-up, TOTP failure, and TOTP enroll step-up', async () => {
		enableTorFacts();
		await setPolicy({
			mode: 'step_up',
			fallback: 'email_otp',
			signals: { tor: true }
		});

		const unverified = await createPerson({ verified: false });
		const uFlow = await startAuth('', TOR_IP);
		const uLogin = await uiPost(
			`/ui/${uFlow.uid}/login`,
			uFlow.cookie,
			{ username: unverified.email, password: PASSWORD },
			TOR_IP
		);
		expect(uLogin.response.status).toBe(400);
		expect(mailsTo(unverified.email).length).toBeGreaterThanOrEqual(1);

		const plain = await createPerson({ verified: true });
		await mailOn(false);
		const fFlow = await startAuth('', TOR_IP);
		const fLogin = await uiPost(
			`/ui/${fFlow.uid}/login`,
			fFlow.cookie,
			{ username: plain.email, password: PASSWORD },
			TOR_IP
		);
		expect(fLogin.response.status).toBe(303);
		expect(fLogin.response.headers.get('location')).toMatch(
			/\/(auth\/|ui\/[^/]+\/consent$)/
		);
		await mailOn(true);

		await setPolicy({
			mode: 'step_up',
			fallback: 'totp_enroll',
			signals: { tor: true }
		});
		const enrollUser = await createPerson({ verified: true });
		const eFlow = await startAuth('', TOR_IP);
		const eLogin = await uiPost(
			`/ui/${eFlow.uid}/login`,
			eFlow.cookie,
			{ username: enrollUser.email, password: PASSWORD },
			TOR_IP
		);
		expect(eLogin.response.headers.get('location')).toBe(
			`/ui/${eFlow.uid}/totp/enroll`
		);
		const ePage = await uiGet(`/ui/${eFlow.uid}/totp/enroll`, eLogin.cookie);
		expect(ePage.response.status).toBe(200);
		const enrollProps = shaped(
			TotpEnrollProps,
			propsFrom(await ePage.response.text())
		);
		const cleanSecret = enrollProps.secretText.replace(/\s+/g, '');
		const eDone = await uiPost(
			`/ui/${eFlow.uid}/totp/enroll`,
			ePage.cookie,
			{ code: codeFor(cleanSecret) },
			TOR_IP
		);
		expect(eDone.response.status).toBe(303);
		expect(eDone.response.headers.get('location')).toMatch(
			/\/(auth\/|ui\/[^/]+\/consent$)/
		);
		expect(
			takeAll().some(
				(r) =>
					r.accountId === enrollUser.id &&
					r.reason === 'adaptive_step_up_passed' &&
					r.stepUpMethod === 'totp'
			)
		).toBe(true);

		const totpUser = await createPerson({ totp: true });
		const tFlow = await startAuth('', TOR_IP);
		const tLogin = await uiPost(
			`/ui/${tFlow.uid}/login`,
			tFlow.cookie,
			{ username: totpUser.email, password: PASSWORD },
			TOR_IP
		);
		expect(tLogin.response.headers.get('location')).toBe(
			`/ui/${tFlow.uid}/totp`
		);
		const tDone = await uiPost(
			`/ui/${tFlow.uid}/totp`,
			tLogin.cookie,
			{ code: codeFor(SECRET) },
			TOR_IP
		);
		expect(tDone.response.status).toBe(303);
		expect(tDone.response.headers.get('location')).toMatch(
			/\/(auth\/|ui\/[^/]+\/consent$)/
		);

		const tFailFlow = await startAuth('', TOR_IP);
		const tFailLogin = await uiPost(
			`/ui/${tFailFlow.uid}/login`,
			tFailFlow.cookie,
			{ username: totpUser.email, password: PASSWORD },
			TOR_IP
		);
		const badCode = codeFor(SECRET) === '000000' ? '999999' : '000000';
		let tCookie = tFailLogin.cookie;
		for (let i = 0; i <= MAX_ATTEMPTS_PER_INTERACTION; i += 1) {
			const res = await uiPost(
				`/ui/${tFailFlow.uid}/totp`,
				tCookie,
				{ code: badCode },
				TOR_IP
			);
			tCookie = res.cookie;
		}
		expect(
			takeAll().some(
				(r) =>
					r.accountId === totpUser.id &&
					r.reason === 'adaptive_step_up_failed' &&
					r.stepUpMethod === 'totp'
			)
		).toBe(true);
	});

	it('completes and refuses passkey step-up ceremonies, including missing-passkey fallbacks', async () => {
		enableTorFacts();
		await setPolicy(
			{
				mode: 'step_up',
				fallback: 'email_otp',
				signals: { tor: true }
			},
			true
		);
		const user = await createPerson({ totp: true });
		const { passkeyId, device } = await attachFullPasskey(user.id);

		const noState = await startAuth('', TOR_IP);
		expect(
			(
				await uiGet(`/ui/${noState.uid}/step-up-passkey`, noState.cookie)
			).response.headers.get('location')
		).toBe(`/ui/${noState.uid}/login`);
		expect(
			(
				await uiPost(`/ui/${noState.uid}/step-up-passkey`, noState.cookie, {
					ceremonyId: 'x',
					credential: '{}'
				})
			).response.headers.get('location')
		).toBe(`/ui/${noState.uid}/login`);

		const flow = await startAuth('', TOR_IP);
		const login = await uiPost(
			`/ui/${flow.uid}/login`,
			flow.cookie,
			{ username: user.email, password: PASSWORD },
			TOR_IP
		);
		expect(login.response.headers.get('location')).toBe(
			`/ui/${flow.uid}/step-up-passkey`
		);

		const badCeremony = await uiPost(
			`/ui/${flow.uid}/step-up-passkey`,
			login.cookie,
			{ ceremonyId: 'wrong-id', credential: '{}' },
			TOR_IP
		);
		expect(badCeremony.response.headers.get('location')).toBe(
			`/ui/${flow.uid}/step-up-passkey`
		);

		const pageBadJson = await uiGet(
			`/ui/${flow.uid}/step-up-passkey`,
			badCeremony.cookie,
			TOR_IP
		);
		const propsBadJson = shaped(
			StepUpPasskeyProps,
			propsFrom(await pageBadJson.response.text())
		);
		expect(propsBadJson.hasTotp).toBe(true);
		const badJson = await uiPost(
			`/ui/${flow.uid}/step-up-passkey`,
			pageBadJson.cookie,
			{ ceremonyId: propsBadJson.ceremonyId, credential: 'not-json' },
			TOR_IP
		);
		expect(badJson.response.headers.get('location')).toBe(
			`/ui/${flow.uid}/step-up-passkey`
		);

		const unknownDevice = new SoftAuthenticator();
		await unknownDevice.create(
			{
				challenge: isoBase64URL.fromBuffer(
					crypto.getRandomValues(new Uint8Array(32))
				),
				rp: { id: rpId },
				user: { id: isoBase64URL.fromBuffer(new Uint8Array(16)) }
			},
			{ origin: ORIGIN }
		);
		const pageUnknown = await uiGet(
			`/ui/${flow.uid}/step-up-passkey`,
			badJson.cookie,
			TOR_IP
		);
		const propsUnknown = shaped(
			StepUpPasskeyProps,
			propsFrom(await pageUnknown.response.text())
		);
		const optsUnknown = JSON.parse(
			propsUnknown.optionsJson
		) as PublicKeyCredentialRequestOptionsJSON;
		const unknownAssertion = await unknownDevice.get(
			{ challenge: optsUnknown.challenge, rpId: optsUnknown.rpId },
			{ origin: ORIGIN }
		);
		const unknownRes = await uiPost(
			`/ui/${flow.uid}/step-up-passkey`,
			pageUnknown.cookie,
			{
				ceremonyId: propsUnknown.ceremonyId,
				credential: JSON.stringify(unknownAssertion)
			},
			TOR_IP
		);
		expect(unknownRes.response.headers.get('location')).toBe(
			`/ui/${flow.uid}/step-up-passkey`
		);

		const pageWrongOrigin = await uiGet(
			`/ui/${flow.uid}/step-up-passkey`,
			unknownRes.cookie,
			TOR_IP
		);
		const propsWrongOrigin = shaped(
			StepUpPasskeyProps,
			propsFrom(await pageWrongOrigin.response.text())
		);
		const optsWrongOrigin = JSON.parse(
			propsWrongOrigin.optionsJson
		) as PublicKeyCredentialRequestOptionsJSON;
		const wrongOriginAssertion = await device.get(
			{ challenge: optsWrongOrigin.challenge, rpId: optsWrongOrigin.rpId },
			{ origin: 'http://evil.example' }
		);
		const wrongOriginRes = await uiPost(
			`/ui/${flow.uid}/step-up-passkey`,
			pageWrongOrigin.cookie,
			{
				ceremonyId: propsWrongOrigin.ceremonyId,
				credential: JSON.stringify(wrongOriginAssertion)
			},
			TOR_IP
		);
		expect(wrongOriginRes.response.headers.get('location')).toBe(
			`/ui/${flow.uid}/step-up-passkey`
		);

		const pageGood = await uiGet(
			`/ui/${flow.uid}/step-up-passkey`,
			wrongOriginRes.cookie,
			TOR_IP
		);
		const propsGood = shaped(
			StepUpPasskeyProps,
			propsFrom(await pageGood.response.text())
		);
		const optsGood = JSON.parse(
			propsGood.optionsJson
		) as PublicKeyCredentialRequestOptionsJSON;
		const goodAssertion = await device.get(
			{ challenge: optsGood.challenge, rpId: optsGood.rpId },
			{ origin: ORIGIN }
		);
		const goodRes = await uiPost(
			`/ui/${flow.uid}/step-up-passkey`,
			pageGood.cookie,
			{
				ceremonyId: propsGood.ceremonyId,
				credential: JSON.stringify(goodAssertion)
			},
			TOR_IP
		);
		expect(goodRes.response.status).toBe(303);
		expect(goodRes.response.headers.get('location')).toMatch(
			/\/(auth\/|ui\/[^/]+\/consent$)/
		);
		expect(
			takeAll().some(
				(r) =>
					r.accountId === user.id &&
					r.reason === 'adaptive_step_up_passed' &&
					r.stepUpMethod === 'passkey'
			)
		).toBe(true);

		const fallbackFlow = await startAuth('', TOR_IP);
		const fallbackLogin = await uiPost(
			`/ui/${fallbackFlow.uid}/login`,
			fallbackFlow.cookie,
			{ username: user.email, password: PASSWORD },
			TOR_IP
		);
		await getPasskeyStore().remove(bucketId, user.id, passkeyId);
		const fallbackWithTotp = await uiGet(
			`/ui/${fallbackFlow.uid}/step-up-passkey`,
			fallbackLogin.cookie
		);
		expect(fallbackWithTotp.response.headers.get('location')).toBe(
			`/ui/${fallbackFlow.uid}/totp`
		);

		await getUserStore(bucketId).update(user.id, { totp: undefined });
		const fallbackNoTotp = await uiGet(
			`/ui/${fallbackFlow.uid}/step-up-passkey`,
			fallbackWithTotp.cookie
		);
		expect(fallbackNoTotp.response.headers.get('location')).toBe(
			`/ui/${fallbackFlow.uid}/login`
		);
	});

	it('skips password form for weak SSO sessions triggering adaptive_step_up and resumes cleanly if risk clears', async () => {
		await setPolicy({
			mode: 'step_up',
			fallback: 'email_otp',
			signals: { tor: true }
		});
		const user = await createPerson();

		const cleanAuth = await startAuth();
		const cleanLogin = await uiPost(
			`/ui/${cleanAuth.uid}/login`,
			cleanAuth.cookie,
			{ username: user.email, password: PASSWORD }
		);
		expect(cleanLogin.response.status).toBe(303);

		enableTorFacts();
		const ssoStep = await startAuth(cleanLogin.cookie, TOR_IP);
		expect(new URL(ssoStep.location, ORIGIN).pathname).toBe(
			`/ui/${ssoStep.uid}/login`
		);
		const jump = await uiGet(
			`/ui/${ssoStep.uid}/login`,
			ssoStep.cookie,
			TOR_IP
		);
		expect(jump.response.status).toBe(303);
		expect(jump.response.headers.get('location')).toBe(
			`/ui/${ssoStep.uid}/email-otp`
		);

		const ssoClear = await startAuth(cleanLogin.cookie, TOR_IP);
		resetNetworkFactsForTests();
		const cleared = await uiGet(
			`/ui/${ssoClear.uid}/login`,
			ssoClear.cookie,
			TOR_IP
		);
		expect(cleared.response.status).toBe(303);
		expect(cleared.response.headers.get('location')).toMatch(
			/\/(auth\/|ui\/[^/]+\/consent$)/
		);
	});
});
