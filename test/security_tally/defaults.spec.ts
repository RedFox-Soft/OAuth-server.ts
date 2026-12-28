import { afterEach, beforeAll, describe, expect, it } from 'bun:test';

import bootstrap from '../test_helper.ts';
import { elysia } from 'lib/index.ts';
import { ISSUER } from 'lib/configs/env.js';
import {
	ApplicationConfig,
	resolveStoredAttackerListCompat
} from 'lib/configs/application.js';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { ADMIN_SESSION_COOKIE } from 'lib/admin/consts.ts';
import { sessionFor } from '../admin_session.ts';
import { createAdministrator } from '../administrators.ts';

async function superCookie(): Promise<string> {
	const user = await createAdministrator(
		'super',
		`sec-defaults-${Math.random()}@x.io`
	);
	return `${ADMIN_SESSION_COOKIE}=${(await sessionFor(user))._id}`;
}

function call(
	method: string,
	path: string,
	cookie: string,
	body?: unknown
): Promise<Response> {
	return elysia.handle(
		new Request(`${ISSUER}${path}`, {
			method,
			headers: {
				cookie,
				...(body === undefined ? {} : { 'content-type': 'application/json' })
			},
			body: body === undefined ? undefined : JSON.stringify(body)
		})
	);
}

/**
 * @proves Fresh deployments enable both FoxTrust attacker-list and network-facts downloads by default while keeping
 * projects in non-blocking observation mode, preserving explicit opt-outs, keeping legacy `attackReports.enabled: false`
 * instances booting cleanly, and enforcing the attacker-list dependency on attack reporting.
 */
describe('FoxTrust out-of-the-box defaults', () => {
	let cookie: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url);
		await ensureAdminSeed();
		cookie = await superCookie();
	});

	afterEach(async () => {
		await call('PUT', '/admin/api/settings', cookie, {
			'attackReports.enabled': true,
			'attackerList.enabled': true,
			'networkFacts.enabled': true
		});
	});

	it('enables both FoxTrust downloads by default on a fresh deployment', () => {
		expect(ApplicationConfig['attackReports.enabled']).toBe(true);
		expect(ApplicationConfig['attackerList.enabled']).toBe(true);
		expect(ApplicationConfig['networkFacts.enabled']).toBe(true);
	});

	it('keeps a project in non-blocking observation mode by default', async () => {
		const res = await call(
			'GET',
			'/admin/api/projects/redfox/password-guessing',
			cookie
		);

		expect(res.status).toBe(200);
		expect(await res.json()).toMatchObject({
			mode: 'count',
			modeIsDefault: true
		});
	});

	it('resolves legacy stored attackReports.enabled: false without explicit attackerList override to false', () => {
		expect(
			resolveStoredAttackerListCompat({ 'attackReports.enabled': false })
		).toBe(false);
		expect(
			resolveStoredAttackerListCompat({
				'attackReports.enabled': false,
				'attackerList.enabled': true
			})
		).toBeUndefined();
		expect(
			resolveStoredAttackerListCompat({
				'attackReports.enabled': false,
				'attackerList.enabled': false
			})
		).toBeUndefined();
		expect(resolveStoredAttackerListCompat({})).toBeUndefined();
	});

	it('refuses disabling attack reporting alone while attacker list stays on, and allows disabling both together', async () => {
		const refused = await call('PUT', '/admin/api/settings', cookie, {
			'attackReports.enabled': false
		});
		expect(refused.status).toBe(422);

		const bothOff = await call('PUT', '/admin/api/settings', cookie, {
			'attackReports.enabled': false,
			'attackerList.enabled': false
		});
		expect(bothOff.status).toBe(200);
		expect(ApplicationConfig['attackReports.enabled']).toBe(false);
		expect(ApplicationConfig['attackerList.enabled']).toBe(false);

		const refusedEnable = await call('PUT', '/admin/api/settings', cookie, {
			'attackerList.enabled': true
		});
		expect(refusedEnable.status).toBe(422);
	});

	it('allows turning network facts off independently', async () => {
		const saved = await call('PUT', '/admin/api/settings', cookie, {
			'networkFacts.enabled': false
		});
		expect(saved.status).toBe(200);
		expect(ApplicationConfig['networkFacts.enabled']).toBe(false);
		expect(ApplicationConfig['attackerList.enabled']).toBe(true);
	});
});
