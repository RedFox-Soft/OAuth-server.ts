import {
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it
} from 'bun:test';

import bootstrap from '../test_helper.ts';
import { elysia } from 'lib/index.ts';
import { ISSUER } from 'lib/configs/env.js';
import { ApplicationConfig } from 'lib/configs/application.js';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { ADMIN_BUCKET_ID, ADMIN_SESSION_COOKIE } from 'lib/admin/consts.ts';
import { getBucketStore, getGroupStore } from 'lib/adapters/index.js';
import {
	noteSecurityAlert,
	noteSecurityAttack,
	noteSecurityListed,
	noteSecurityNetwork,
	resetSecurityTalliesForTests
} from 'lib/security_tally/counters.ts';
import { forgetProjectSecurityTallies } from 'lib/security_tally/forget.ts';
import { INSTANCE_SECURITY_SCOPE } from 'lib/security_tally/types.ts';
import type { SecurityOverviewResponse } from 'lib/security_tally/read.ts';
import { sessionFor } from '../admin_session.ts';
import { createAdministrator } from '../administrators.ts';

function call(path: string, cookie?: string): Promise<Response> {
	return elysia.handle(
		new Request(`${ISSUER}${path}`, {
			method: 'GET',
			headers: cookie ? { cookie } : {}
		})
	);
}

/**
 * @proves The Security Dashboard API returns strictly non-PII 7/30-day summaries, enforces strict team isolation
 * (excluding other teams, the administrators' project, instance probes, and integration statuses for non-super
 * administrators), generates actionable nudges accurately, and rejects invalid query parameters with 422.
 */
describe('security dashboard API', () => {
	const teamAId = 'sec-team-a';
	const teamBId = 'sec-team-b';
	const projAId = 'sec-proj-a';
	const projBId = 'sec-proj-b';
	let superCookie = '';
	let teamACookie = '';

	beforeAll(async () => {
		await bootstrap(import.meta.url);
		await ensureAdminSeed();
		const superUser = await createAdministrator(
			'super',
			`sec-api-super-${Math.random()}@x.io`
		);
		const teamAUser = await createAdministrator(
			'plain',
			`sec-api-a-${Math.random()}@x.io`
		);
		superCookie = `${ADMIN_SESSION_COOKIE}=${(await sessionFor(superUser))._id}`;
		teamACookie = `${ADMIN_SESSION_COOKIE}=${(await sessionFor(teamAUser))._id}`;

		if (!(await getGroupStore().find(teamAId))) {
			await getGroupStore().create({
				_id: teamAId,
				name: 'Team A',
				kind: 'regular',
				members: [{ userId: teamAUser._id, role: 'owner' }]
			});
		}
		if (!(await getGroupStore().find(teamBId))) {
			await getGroupStore().create({
				_id: teamBId,
				name: 'Team B',
				kind: 'regular',
				members: [{ userId: superUser._id, role: 'owner' }]
			});
		}
		for (const [id, name, ownerGroupId] of [
			[projAId, 'Project A', teamAId],
			[projBId, 'Project B', teamBId]
		] as const) {
			if (!(await getBucketStore().find(id))) {
				await getBucketStore().create({
					_id: id,
					name,
					ownerGroupId,
					passwordLogin: true,
					registrationOpen: false,
					emailVerificationRequired: false,
					verificationMethod: 'link',
					totpRequired: false,
					federation: [],
					createdAt: new Date()
				} as Parameters<ReturnType<typeof getBucketStore>['create']>[0]);
			}
		}
	});

	beforeEach(async () => {
		resetSecurityTalliesForTests();
		await forgetProjectSecurityTallies(projAId);
		await forgetProjectSecurityTallies(projBId);
		await forgetProjectSecurityTallies(ADMIN_BUCKET_ID);
		await forgetProjectSecurityTallies(INSTANCE_SECURITY_SCOPE);
	});

	afterEach(() => {
		ApplicationConfig['clientAddress.source'] = 'automatic';
	});

	it('rejects unauthenticated requests and invalid query parameters', async () => {
		expect((await call('/admin/api/security/overview')).status).toBe(401);
		expect(
			(await call('/admin/api/security/overview?days=14', superCookie)).status
		).toBe(422);
		expect(
			(await call('/admin/api/security/overview?foo=bar', superCookie)).status
		).toBe(422);
		expect(
			(
				await call(
					`/admin/api/projects/${projAId}/security?days=90`,
					superCookie
				)
			).status
		).toBe(422);
	});

	it('returns instance-wide data, 4 FoxTrust layers, and observation nudges to a super administrator', async () => {
		noteSecurityAttack('signin_failures', projAId);
		noteSecurityAttack('probe');
		noteSecurityListed(projAId, 'attempt');
		noteSecurityNetwork(projBId, ['tor'], 'proxy_refused');
		noteSecurityAlert(ADMIN_BUCKET_ID, 'new_sign_in_alert');

		const res = await call('/admin/api/security/overview?days=7', superCookie);
		expect(res.status).toBe(200);
		const body = (await res.json()) as SecurityOverviewResponse;

		expect(body.scope).toBe('instance');
		expect(body.days).toBe(7);
		expect(body.daily).toHaveLength(7);
		expect(body.totals.signinFailures).toBe(1);
		expect(body.totals.probe).toBe(1);
		expect(body.totals.listedAttempts).toBe(1);
		expect(body.totals.networkTor).toBe(1);
		expect(body.totals.proxyFactsRefused).toBe(1);
		expect(body.totals.newSignInAlerts).toBe(1);
		expect(body.instanceAttacks?.probe).toBe(1);
		expect(body.foxtrust).not.toBeNull();
		expect(body.callerAddressSource).toBe('automatic');
		expect(
			body.nudges.some(
				(n) =>
					n.kind === 'observation_with_hits' &&
					n.projectId === projAId &&
					n.target === 'project_sign_in'
			)
		).toBe(true);
	});

	it('isolates non-super administrators strictly to their own teams', async () => {
		noteSecurityAttack('signin_failures', projAId);
		noteSecurityAttack('signin_failures', projBId);
		noteSecurityAttack('probe');
		noteSecurityAlert(ADMIN_BUCKET_ID, 'new_sign_in_alert');

		const overviewRes = await call(
			'/admin/api/security/overview?days=30',
			teamACookie
		);
		expect(overviewRes.status).toBe(200);
		const body = (await overviewRes.json()) as SecurityOverviewResponse;

		expect(body.scope).toBe('teams');
		expect(body.daily).toHaveLength(30);
		expect(body.instanceAttacks).toBeNull();
		expect(body.foxtrust).toBeNull();
		expect(body.callerAddressSource).toBeNull();
		expect(body.projects.map((p) => p.projectId)).toEqual([projAId]);
		expect(body.totals.signinFailures).toBe(1);
		expect(body.totals.probe).toBe(0);
		expect(body.totals.newSignInAlerts).toBe(0);

		expect(
			(await call(`/admin/api/projects/${projBId}/security`, teamACookie))
				.status
		).toBe(403);
		expect(
			(await call('/admin/api/projects/admin/security', teamACookie)).status
		).toBe(403);
	});

	it('emits caller_address_unconfigured targeting signin-abuse when direct sees local attacks without FoxTrust hits', async () => {
		ApplicationConfig['clientAddress.source'] = 'direct';
		noteSecurityAttack('signin_failures', projAId);

		const res = await call('/admin/api/security/overview?days=7', superCookie);
		expect(res.status).toBe(200);
		const body = (await res.json()) as SecurityOverviewResponse;

		expect(
			body.nudges.some(
				(n) =>
					n.kind === 'caller_address_unconfigured' &&
					n.target === 'settings_signin_abuse' &&
					n.count === 1
			)
		).toBe(true);
	});
});
