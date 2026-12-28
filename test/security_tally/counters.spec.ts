import {
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it
} from 'bun:test';

import bootstrap from '../test_helper.ts';
import { ApplicationConfig } from 'lib/configs/application.js';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { noteAttack } from 'lib/attack_reports/tally.ts';
import { noteListed } from 'lib/attacker_list/counters.ts';
import {
	flushSecurityTallies,
	noteSecurityAlert,
	noteSecurityAttack,
	noteSecurityListed,
	noteSecurityNetwork,
	resetSecurityTalliesForTests,
	securityDayOf,
	securityTalliesStore
} from 'lib/security_tally/counters.ts';
import { forgetProjectSecurityTallies } from 'lib/security_tally/forget.ts';
import { readProjectSecurity } from 'lib/security_tally/read.ts';
import {
	INSTANCE_SECURITY_SCOPE,
	SECURITY_COUNTER_KEYS,
	SECURITY_TALLY_KEEP_SECONDS,
	zeroCounters
} from 'lib/security_tally/types.ts';
import { getBucketStore } from 'lib/adapters/index.js';
import epochTime from 'lib/helpers/epoch_time.js';
import { now } from 'lib/telemetry/clock.js';

/**
 * @proves Daily security tallies stay strictly in memory during request handling, persist idempotently per process,
 * merge accurately across processes, exclude records older than 30 UTC days, delete cleanly with their project, count
 * local attacks even while outbound reporting is off, and contain zero personal data or network addresses.
 */
describe('daily non-PII security tallies', () => {
	const bucketId = 'tally-test-project';

	beforeAll(async () => {
		await bootstrap(import.meta.url);
		await ensureAdminSeed();
		const existing = await getBucketStore().find(bucketId);
		if (!existing) {
			await getBucketStore().create({
				_id: bucketId,
				name: 'Tally Test',
				ownerGroupId: 'system',
				passwordLogin: true,
				registrationOpen: false,
				emailVerificationRequired: false,
				verificationMethod: 'link',
				totpRequired: false,
				federation: [],
				createdAt: new Date()
			} as Parameters<ReturnType<typeof getBucketStore>['create']>[0]);
		}
	});

	beforeEach(async () => {
		resetSecurityTalliesForTests();
		await forgetProjectSecurityTallies(bucketId);
		await forgetProjectSecurityTallies(INSTANCE_SECURITY_SCOPE);
	});

	afterEach(() => {
		resetSecurityTalliesForTests();
		ApplicationConfig['attackReports.enabled'] = true;
		ApplicationConfig['attackerList.enabled'] = true;
	});

	it('writes nothing to storage during request-path counting until flushed', async () => {
		noteSecurityAttack('signin_failures', bucketId);
		noteSecurityListed(bucketId, 'attempt');
		noteSecurityNetwork(bucketId, ['tor', 'vpn'], 'proxy_refused');
		noteSecurityAlert(bucketId, 'new_sign_in_alert');

		const before = await securityTalliesStore().findByIndexed(
			'scope',
			bucketId
		);
		expect(before).toHaveLength(0);

		await flushSecurityTallies();
		const after = await securityTalliesStore().findByIndexed('scope', bucketId);
		expect(after).toHaveLength(1);
		expect(after[0]).toMatchObject({
			scope: bucketId,
			signinFailures: 1,
			listedAttempts: 1,
			networkTor: 1,
			networkVpn: 1,
			proxyFactsRefused: 1,
			newSignInAlerts: 1
		});
	});

	it('flushes absolute totals idempotently without double-counting', async () => {
		noteSecurityAttack('flood', bucketId);
		noteListed(bucketId, 'refused');
		noteSecurityAlert(bucketId, 'not_me_click');

		await flushSecurityTallies();
		await flushSecurityTallies();

		const records = await securityTalliesStore().findByIndexed(
			'scope',
			bucketId
		);
		expect(records).toHaveLength(1);
		expect(records[0]?.flood).toBe(1);
		expect(records[0]?.listedAttempts).toBe(1);
		expect(records[0]?.listedRefused).toBe(1);
		expect(records[0]?.notMeClicks).toBe(1);
	});

	it('counts local attacks even when outbound attack reporting is off', async () => {
		ApplicationConfig['attackReports.enabled'] = false;
		ApplicationConfig['attackerList.enabled'] = false;

		noteAttack(
			new Request('https://auth.example.com/.env'),
			'probe',
			'dotenv',
			bucketId
		);
		await flushSecurityTallies();

		const records = await securityTalliesStore().findByIndexed(
			'scope',
			bucketId
		);
		expect(records[0]?.probe).toBe(1);
	});

	it('merges counts across multiple processes and excludes days older than 30 UTC days', async () => {
		const today = securityDayOf(now());
		const oldDay = securityDayOf(
			new Date(now().getTime() - 35 * 24 * 60 * 60 * 1000)
		);
		const store = securityTalliesStore();
		const exp = epochTime() + SECURITY_TALLY_KEEP_SECONDS;

		noteSecurityAttack('signin_failures', bucketId);
		await flushSecurityTallies();

		await store.upsert(
			`${bucketId}:${today}:proc-other`,
			{
				scope: bucketId,
				day: today,
				processId: 'proc-other',
				...zeroCounters(),
				signinFailures: 4,
				networkHosting: 2,
				exp
			},
			SECURITY_TALLY_KEEP_SECONDS
		);
		await store.upsert(
			`${bucketId}:${oldDay}:proc-old`,
			{
				scope: bucketId,
				day: oldDay,
				processId: 'proc-old',
				...zeroCounters(),
				signinFailures: 99,
				exp
			},
			SECURITY_TALLY_KEEP_SECONDS
		);

		const bucket = await getBucketStore().find(bucketId);
		if (!bucket) throw new Error('expected bucket');
		const view = await readProjectSecurity(bucket, 30);

		expect(view.totals.signinFailures).toBe(5);
		expect(view.totals.networkHosting).toBe(2);
		expect(view.daily).toHaveLength(30);
	});

	it('stores strictly declared non-PII fields with zero addresses, emails, or caller text', async () => {
		noteSecurityAttack('client_auth_failures', bucketId);
		await flushSecurityTallies();

		const records = await securityTalliesStore().findByIndexed(
			'scope',
			bucketId
		);
		const allowed = new Set([
			'scope',
			'day',
			'processId',
			'exp',
			...SECURITY_COUNTER_KEYS
		]);
		expect(Object.keys(records[0] ?? {}).every((k) => allowed.has(k))).toBe(
			true
		);
	});

	it('removes all stored and pending records when a project is forgotten', async () => {
		noteSecurityAttack('signin_failures', bucketId);
		await flushSecurityTallies();
		noteSecurityAttack('flood', bucketId);

		await forgetProjectSecurityTallies(bucketId);
		await flushSecurityTallies();

		const remaining = await securityTalliesStore().findByIndexed(
			'scope',
			bucketId
		);
		expect(remaining).toHaveLength(0);
	});
});
