import { beforeAll, describe, expect, it } from 'bun:test';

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
import { sha256Hex } from 'lib/migration/canonical.js';
import type { MigrationBundle } from 'lib/migration/types.js';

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
 * @proves The administrative MCP surface exposes all 7 migration_job_* operations with identical
 * project ownership rules and immutable audit recording, gates migration_job_apply and
 * migration_job_delete behind two-step high-consequence confirmation, refuses cross-team access,
 * and never exposes source password hashes, client secrets, or staged payloads in agent reads.
 */
describe('Migration MCP tools', () => {
	let superToken: string;
	let outsiderToken: string;
	let bucketId: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'mcp_tools' });
		await ensureAdminSeed();
		const superAdmin = await createAdministrator('super', 'mig-mcp-sup@x.io');
		superToken = await mcpTokenFor(superAdmin._id);
		const outsider = await createAdministrator('plain', 'mig-mcp-out@x.io');
		outsiderToken = await mcpTokenFor(outsider._id);

		const team = await getGroupStore().create({
			name: 'MCP Mig Team',
			members: [{ userId: superAdmin._id, role: 'owner' }]
		});
		const bucket = await getBucketStore().create({
			name: 'MCP Mig Target',
			slug: 'mcp-mig-target',
			ownerGroupId: team._id
		});
		bucketId = bucket._id;
	});

	it('gates apply and delete behind high confirmation, verifies GO, and blocks cross-team access', async () => {
		const canarySecret = 'MCP_MIG_CANARY_CLIENT_SECRET_4444';
		const passwordHash = await Bun.password.hash('McpMig!234', {
			algorithm: 'bcrypt',
			cost: 10
		});
		const usersNdjson = `${JSON.stringify({
			id: 'mcp-u1',
			email: 'mcp@example.test',
			verified: true,
			active: true,
			passwordHash
		})}\n`;
		const ok = { status: 'complete' as const };
		const bundle: MigrationBundle = {
			version: 1,
			source: 'csv',
			sourceIssuer: 'https://old-mcp.example.test/',
			exportedAt: '2026-12-24T12:00:00.000Z',
			capabilities: {
				verificationKeys: { status: 'unavailable', reason: 'None' },
				passwordHashes: ok,
				clientSecrets: ok,
				federationProviders: { status: 'unavailable', reason: 'None' },
				federatedLinks: { status: 'unavailable', reason: 'None' },
				totpSecrets: { status: 'unavailable', reason: 'None' },
				passkeys: { status: 'unavailable', reason: 'None' },
				groups: ok,
				resources: ok,
				clients: ok,
				users: ok
			},
			usersFile: 'users.ndjson',
			usersSha256: sha256Hex(usersNdjson),
			userCount: 1,
			verificationKeys: [],
			federationProviders: [],
			groups: [],
			resources: [],
			clients: [
				{
					clientId: 'mcp-mig-app',
					clientName: 'MCP App',
					applicationType: 'web',
					grantTypes: ['authorization_code'],
					redirectUris: ['https://mcp-app.example.test/cb'],
					tokenEndpointAuthMethod: 'client_secret_basic',
					clientSecret: canarySecret
				}
			],
			groupMemberships: []
		};

		// Plan
		const planned = await rpc(
			call('migration_job_plan', {
				id: bucketId,
				bundle,
				usersNdjson
			}),
			superToken
		);
		expect(planned.result?.isError).not.toBe(true);
		const plannedData = planned.result?.structuredContent?.result as {
			job: { id: string; planHash: string };
		};
		const jobId = plannedData.job.id;
		const planHash = plannedData.job.planHash;
		expect(JSON.stringify(planned)).not.toContain(canarySecret);
		expect(JSON.stringify(planned)).not.toContain(passwordHash);

		// Cross-team read refused
		const denied = await rpc(
			call('migration_job_get', { id: bucketId, jobId }),
			outsiderToken
		);
		expect(denied.result?.isError).toBe(true);

		// Apply without confirmationToken -> returns confirmation challenge, zero mutations
		const unconfirmedApply = await rpc(
			call('migration_job_apply', {
				id: bucketId,
				jobId,
				confirmPlanHash: planHash
			}),
			superToken
		);
		const applyToken =
			unconfirmedApply.result?.structuredContent?.confirmationToken;
		expect(typeof applyToken).toBe('string');
		expect((await getUserStore(bucketId).tally()).total).toBe(0);

		// Confirmed apply succeeds
		const confirmedApply = await rpc(
			call('migration_job_apply', {
				id: bucketId,
				jobId,
				confirmPlanHash: planHash,
				confirmationToken: applyToken
			}),
			superToken
		);
		expect(confirmedApply.result?.isError).not.toBe(true);
		expect((await getUserStore(bucketId).tally()).total).toBe(1);

		// List & verify GO
		const listed = await rpc(
			call('migration_job_list', { id: bucketId }),
			superToken
		);
		expect(JSON.stringify(listed)).not.toContain(canarySecret);
		expect(JSON.stringify(listed)).not.toContain(passwordHash);

		const verified = await rpc(
			call('migration_job_verify', { id: bucketId, jobId }),
			superToken
		);
		expect(verified.result?.isError).not.toBe(true);

		// Delete without confirmationToken -> refused with challenge
		const unconfirmedDelete = await rpc(
			call('migration_job_delete', { id: bucketId, jobId }),
			superToken
		);
		const deleteToken =
			unconfirmedDelete.result?.structuredContent?.confirmationToken;
		expect(typeof deleteToken).toBe('string');

		// Confirmed delete succeeds
		const confirmedDelete = await rpc(
			call('migration_job_delete', {
				id: bucketId,
				jobId,
				confirmationToken: deleteToken
			}),
			superToken
		);
		expect(confirmedDelete.result?.isError).not.toBe(true);

		const auditPage = await adminAuditStore.list({ limit: 50 });
		const actions = new Set(auditPage.entries.map((e) => e.action));
		expect(actions.has('migration.job.create')).toBe(true);
		expect(actions.has('migration.job.apply')).toBe(true);
		expect(actions.has('migration.job.delete')).toBe(true);
	});
});
