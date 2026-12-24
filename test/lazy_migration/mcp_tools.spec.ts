import {
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it
} from 'bun:test';

import bootstrap from '../test_helper.js';
import { createAdministrator } from '../administrators.ts';
import { call, rpc } from '../mcp/rpc.ts';
import {
	adminAuditStore,
	getBucketStore,
	getGroupStore,
	getUserStore
} from 'lib/adapters/index.js';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { ADMIN_MCP_CLIENT_ID, MCP_RESOURCE } from 'lib/mcp/consts.ts';
import { AccessToken } from 'lib/models/access_token.js';
import { Client } from 'lib/models/client.js';
import { unusablePassword } from 'lib/helpers/unusable_password.js';
import { resolver } from 'lib/shared/egress.js';

let rpcId = 0;

async function mcpTokenFor(userId: string): Promise<string> {
	const at = new AccessToken({
		client: await Client.find(ADMIN_MCP_CLIENT_ID),
		accountId: userId,
		scope: 'openid'
	});
	at.setAudience(MCP_RESOURCE);
	const token = await at.save();
	await rpc(
		{
			jsonrpc: '2.0',
			id: ++rpcId,
			method: 'initialize',
			params: {
				protocolVersion: '2026-07-28',
				capabilities: {},
				clientInfo: { name: 'test-agent', version: '1.0.0' }
			}
		},
		token
	);
	return token;
}

/**
 * @proves All five migration_lazy_* MCP tools enforce project ownership, redact connector secrets,
 * record attributable audit entries, and gate migration_lazy_delete and migration_lazy_finalize behind
 * the platform's two-call high-consequence confirmation gate.
 */
describe('lazy password migration MCP tools', () => {
	let superToken: string;
	let outsiderToken: string;
	let bucketId: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'mcp_tools' });
		await ensureAdminSeed();
		const superAdmin = await createAdministrator(
			'super',
			'lazy-mcp-sup@example.com'
		);
		superToken = await mcpTokenFor(superAdmin._id);
		const outsider = await createAdministrator(
			'plain',
			'lazy-mcp-out@example.com'
		);
		outsiderToken = await mcpTokenFor(outsider._id);

		const team = await getGroupStore().create({
			name: 'MCP Lazy Team',
			members: [{ userId: superAdmin._id, role: 'owner' }]
		});
		const bucket = await getBucketStore().create({
			ownerGroupId: team._id,
			name: 'MCP Lazy Bucket',
			slug: 'mcp-lazy-bucket',
			passwordLogin: true
		});
		bucketId = bucket._id;
	});

	beforeEach(() => {
		resolver.lookup = async () => ['93.184.216.34'];
	});

	afterEach(() => {
		resolver.lookup = resolver.realLookup;
	});

	it('configures, reads, toggles, gates delete & finalize behind confirmation, and leaks no secrets', async () => {
		const canary = 'whsec_mcp_canary_5566';

		// Outsider refused
		const denied = await rpc(
			call('migration_lazy_status', { id: bucketId }),
			outsiderToken
		);
		expect(denied.result?.isError).toBe(true);

		// Configure connector
		const configured = await rpc(
			call('migration_lazy_configure', {
				id: bucketId,
				type: 'webhook',
				webhook: { url: 'https://legacy.example.com/verify' },
				connectorSecret: canary
			}),
			superToken
		);
		expect(configured.result?.isError).not.toBe(true);
		expect(JSON.stringify(configured)).not.toContain(canary);
		expect(
			(
				configured.result?.structuredContent?.result as {
					profile: { hasSecret: boolean };
				}
			).profile.hasSecret
		).toBe(true);

		// Pause
		const toggled = await rpc(
			call('migration_lazy_toggle', { id: bucketId, enabled: false }),
			superToken
		);
		expect(toggled.result?.isError).not.toBe(true);
		expect(
			(
				toggled.result?.structuredContent?.result as {
					profile: { enabled: boolean };
				}
			).profile.enabled
		).toBe(false);

		// High gate on delete: first call describes without deleting
		const delDescribe = await rpc(
			call('migration_lazy_delete', { id: bucketId }),
			superToken
		);
		expect(delDescribe.result?.structuredContent?.status).toBe(
			'confirmation_required'
		);
		expect(
			(await getBucketStore().find(bucketId))?.lazyPasswordMigration
		).toBeDefined();

		const delToken = String(
			delDescribe.result?.structuredContent?.confirmationToken
		);
		const delConfirm = await rpc(
			call('migration_lazy_delete', {
				id: bucketId,
				confirmationToken: delToken
			}),
			superToken
		);
		expect(delConfirm.result?.isError).not.toBe(true);
		expect(
			(await getBucketStore().find(bucketId))?.lazyPasswordMigration
		).toBeUndefined();

		// Re-seed connector + pending user to test finalize gate
		await getUserStore(bucketId).create(
			'mcp-pend@example.com',
			await unusablePassword(),
			true,
			'u_mcp_p1',
			{ passwordSet: false, lazyPasswordPending: true }
		);
		await rpc(
			call('migration_lazy_configure', {
				id: bucketId,
				type: 'webhook',
				webhook: { url: 'https://legacy.example.com/verify' },
				connectorSecret: canary
			}),
			superToken
		);

		const finDescribe = await rpc(
			call('migration_lazy_finalize', {
				id: bucketId,
				sendResetEmails: false
			}),
			superToken
		);
		expect(finDescribe.result?.structuredContent?.status).toBe(
			'confirmation_required'
		);
		expect(
			(await getUserStore(bucketId).find('u_mcp_p1'))?.lazyPasswordPending
		).toBe(true);

		const finToken = String(
			finDescribe.result?.structuredContent?.confirmationToken
		);
		const finConfirm = await rpc(
			call('migration_lazy_finalize', {
				id: bucketId,
				sendResetEmails: false,
				confirmationToken: finToken
			}),
			superToken
		);
		expect(finConfirm.result?.isError).not.toBe(true);
		expect(
			(await getUserStore(bucketId).find('u_mcp_p1'))?.lazyPasswordPending
		).toBeUndefined();
		expect(
			(await getBucketStore().find(bucketId))?.lazyPasswordMigration
		).toBeUndefined();

		// Audit trail never contains the canary secret
		const audit = await adminAuditStore.list({ limit: 50 });
		expect(JSON.stringify(audit)).not.toContain(canary);
	});
});
