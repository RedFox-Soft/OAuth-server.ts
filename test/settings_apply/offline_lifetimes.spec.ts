import { describe, it, expect, beforeAll, beforeEach } from 'bun:test';
import { Type } from '@sinclair/typebox';

import bootstrap from '../test_helper.js';
import { adminAuditStore, configStore } from 'lib/adapters/index.js';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { ADMIN_SESSION_COOKIE } from 'lib/admin/consts.js';
import { ApplicationConfig, applySettings } from 'lib/configs/application.js';
import {
	DEFAULT_REFRESH_BROWSER_MAX_TTL_SECONDS,
	DEFAULT_REFRESH_IDLE_TTL_SECONDS,
	DEFAULT_REFRESH_MAX_TTL_SECONDS,
	refreshLifetimePolicy
} from 'lib/configs/liveTime.js';
import { ADMIN_MCP_CLIENT_ID, MCP_RESOURCE } from 'lib/mcp/consts.ts';
import { AccessToken } from 'lib/models/access_token.js';
import { Client } from 'lib/models/client.js';
import { sessionFor } from '../admin_session.js';
import { createAdministrator } from '../administrators.ts';
import { send } from '../feature_gate/helpers.js';
import { shaped } from '../shape.js';
import { rpc } from '../mcp/rpc.ts';
import { readSettings, saveSettings, superAdminCookie } from './helpers.js';

const DAY = 24 * 60 * 60;

/**
 * @proves Super administrators can read and adjust all offline-access lifetime settings in both
 * Console Settings and the MCP control plane with synchronous effect, audit-first recording,
 * strict range and cross-key bounds, and ordinary-admin refusal.
 */
describe('offline-access and refresh lifetime settings', () => {
	let seq = 0;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'settings_apply' });
		await ensureAdminSeed();
	});

	beforeEach(async () => {
		await configStore.set({});
		applySettings({
			'mcp.enabled': true,
			'refreshToken.idleTtlSeconds': DEFAULT_REFRESH_IDLE_TTL_SECONDS,
			'refreshToken.maxTtlSeconds': DEFAULT_REFRESH_MAX_TTL_SECONDS,
			'refreshToken.browserMaxTtlSeconds':
				DEFAULT_REFRESH_BROWSER_MAX_TTL_SECONDS
		});
	});

	async function mcpSession(kind: 'super' | 'plain' = 'super') {
		const user = await createAdministrator(
			kind,
			`mcp-${kind}-${Math.random()}@lifetimes.test`
		);
		const at = new AccessToken({
			client: await Client.find(ADMIN_MCP_CLIENT_ID),
			accountId: user._id,
			scope: 'openid'
		});
		at.setAudience(MCP_RESOURCE);
		const token = await at.save();
		await rpc(
			{
				jsonrpc: '2.0',
				id: ++seq,
				method: 'initialize',
				params: {
					protocolVersion: '2026-07-28',
					capabilities: {},
					clientInfo: { name: 'test-agent', version: '1.0.0' }
				}
			},
			token
		);
		return { token, userId: user._id };
	}

	it('updates all three lifetime settings synchronously via PUT /admin/api/settings and records audit', async () => {
		const cookie = await superAdminCookie();
		const res = await saveSettings(cookie, {
			'refreshToken.idleTtlSeconds': 7 * DAY,
			'refreshToken.maxTtlSeconds': 180 * DAY,
			'refreshToken.browserMaxTtlSeconds': 10 * DAY
		});
		expect(res.status).toBe(200);
		const body = (await res.json()) as { pendingRestartKeys?: string[] };
		expect(body.pendingRestartKeys).not.toContain(
			'refreshToken.idleTtlSeconds'
		);
		expect(body.pendingRestartKeys).not.toContain('refreshToken.maxTtlSeconds');
		expect(body.pendingRestartKeys).not.toContain(
			'refreshToken.browserMaxTtlSeconds'
		);

		expect(refreshLifetimePolicy()).toEqual({
			idleTtlSeconds: 7 * DAY,
			maxTtlSeconds: 180 * DAY,
			browserMaxTtlSeconds: 10 * DAY
		});
		expect(ApplicationConfig['refreshToken.maxTtlSeconds']).toBe(180 * DAY);

		const state = await readSettings(cookie);
		expect(state.values['refreshToken.idleTtlSeconds']).toBe(7 * DAY);
		expect(state.values['refreshToken.maxTtlSeconds']).toBe(180 * DAY);
		expect(state.values['refreshToken.browserMaxTtlSeconds']).toBe(10 * DAY);

		const audit = await adminAuditStore.list();
		expect(audit.entries[0]).toMatchObject({ action: 'settings.update' });
	});

	it('exposes identical validation, live application, and audit through MCP settings_get and settings_update', async () => {
		const { token, userId } = await mcpSession('super');

		const got = await rpc(
			{
				jsonrpc: '2.0',
				id: ++seq,
				method: 'tools/call',
				params: { name: 'settings_get', arguments: {} }
			},
			token
		);
		expect(got.result?.isError).not.toBe(true);
		const gotValues = shaped(
			Type.Object({
				values: Type.Record(Type.String(), Type.Unknown())
			}),
			got.result?.structuredContent?.result
		).values;
		expect(gotValues['refreshToken.idleTtlSeconds']).toBe(
			DEFAULT_REFRESH_IDLE_TTL_SECONDS
		);

		const proposedArgs = {
			'refreshToken.idleTtlSeconds': 30 * DAY,
			'refreshToken.maxTtlSeconds': 120 * DAY,
			'refreshToken.browserMaxTtlSeconds': 7 * DAY
		};
		const described = await rpc(
			{
				jsonrpc: '2.0',
				id: ++seq,
				method: 'tools/call',
				params: { name: 'settings_update', arguments: proposedArgs }
			},
			token
		);
		expect(described.result?.isError).not.toBe(true);
		const confirmationToken =
			described.result?.structuredContent?.confirmationToken;
		expect(confirmationToken).toBeString();

		const updated = await rpc(
			{
				jsonrpc: '2.0',
				id: ++seq,
				method: 'tools/call',
				params: {
					name: 'settings_update',
					arguments: { ...proposedArgs, confirmationToken }
				}
			},
			token
		);
		expect(updated.result?.isError).not.toBe(true);
		expect(refreshLifetimePolicy()).toEqual({
			idleTtlSeconds: 30 * DAY,
			maxTtlSeconds: 120 * DAY,
			browserMaxTtlSeconds: 7 * DAY
		});

		const audit = await adminAuditStore.list();
		expect(audit.entries[0]).toMatchObject({
			action: 'settings.update',
			actorId: userId,
			viaClientId: ADMIN_MCP_CLIENT_ID,
			viaSurface: 'mcp'
		});
	});

	it('rejects out-of-range, zero, negative, non-integer, and contradictory bounds with 422', async () => {
		const cookie = await superAdminCookie();

		for (const bad of [
			{ 'refreshToken.idleTtlSeconds': 0 },
			{ 'refreshToken.idleTtlSeconds': -60 },
			{ 'refreshToken.idleTtlSeconds': 86_399 },
			{ 'refreshToken.idleTtlSeconds': 91 * DAY },
			{ 'refreshToken.idleTtlSeconds': 10 * DAY + 0.5 },
			{ 'refreshToken.maxTtlSeconds': 13 * DAY },
			{ 'refreshToken.maxTtlSeconds': 366 * DAY },
			{ 'refreshToken.browserMaxTtlSeconds': 86_399 },
			{ 'refreshToken.browserMaxTtlSeconds': 91 * DAY },
			// Cross-key contradictions against default or same-payload bounds
			{
				'refreshToken.idleTtlSeconds': 30 * DAY,
				'refreshToken.maxTtlSeconds': 20 * DAY
			},
			{
				'refreshToken.browserMaxTtlSeconds': 30 * DAY,
				'refreshToken.maxTtlSeconds': 20 * DAY
			}
		]) {
			const res = await saveSettings(cookie, bad);
			expect(res.status).toBe(422);
		}
		expect(refreshLifetimePolicy()).toEqual({
			idleTtlSeconds: DEFAULT_REFRESH_IDLE_TTL_SECONDS,
			maxTtlSeconds: DEFAULT_REFRESH_MAX_TTL_SECONDS,
			browserMaxTtlSeconds: DEFAULT_REFRESH_BROWSER_MAX_TTL_SECONDS
		});
	});

	it('refuses ordinary administrators from updating lifetime settings with 403', async () => {
		const user = await createAdministrator('plain');
		const session = await sessionFor(user);
		const cookie = `${ADMIN_SESSION_COOKIE}=${session._id}`;

		const res = await send('/admin/api/settings', {
			method: 'PUT',
			headers: { cookie, 'content-type': 'application/json' },
			body: JSON.stringify({ 'refreshToken.idleTtlSeconds': 7 * DAY })
		});
		expect(res.status).toBe(403);
	});
});
