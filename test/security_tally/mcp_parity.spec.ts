import { beforeAll, beforeEach, describe, expect, it } from 'bun:test';

import bootstrap from '../test_helper.ts';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { elysia } from 'lib/index.ts';
import { ISSUER } from 'lib/configs/env.js';
import { ADMIN_SESSION_COOKIE } from 'lib/admin/consts.ts';
import { AccessToken } from 'lib/models/access_token.js';
import { Client } from 'lib/models/client.js';
import { ADMIN_MCP_CLIENT_ID, MCP_RESOURCE } from 'lib/mcp/consts.ts';
import { getBucketStore, getGroupStore } from 'lib/adapters/index.js';
import {
	noteSecurityAttack,
	noteSecurityListed,
	resetSecurityTalliesForTests
} from 'lib/security_tally/counters.ts';
import { forgetProjectSecurityTallies } from 'lib/security_tally/forget.ts';
import { sessionFor } from '../admin_session.ts';
import { createAdministrator } from '../administrators.ts';
import { postMcp } from '../mcp/rpc.ts';
import { present } from '../shape.ts';

let rpcId = 0;

async function mcpCall(
	name: string,
	args: Record<string, unknown>,
	token: string
) {
	const { message } = await postMcp(
		{
			jsonrpc: '2.0',
			id: ++rpcId,
			method: 'tools/call',
			params: { name, arguments: args }
		},
		token
	);
	return present(message, 'a JSON-RPC message') as {
		result?: {
			isError?: boolean;
			content?: { text?: string }[];
		};
	};
}

async function tokenFor(userId: string): Promise<string> {
	const at = new AccessToken({
		client: await Client.find(ADMIN_MCP_CLIENT_ID),
		accountId: userId,
		scope: 'openid'
	});
	at.setAudience(MCP_RESOURCE);
	const token = await at.save();
	await postMcp(
		{
			jsonrpc: '2.0',
			id: ++rpcId,
			method: 'initialize',
			params: {
				protocolVersion: '2026-07-28',
				capabilities: {},
				clientInfo: { name: 'security-parity-test', version: '1.0.0' }
			}
		},
		token
	);
	return token;
}

/**
 * @proves The MCP tools `security_overview_get` and `project_security_get` match the admin API exactly and enforce
 * the same team isolation and reserved-project denials.
 */
describe('security MCP parity', () => {
	const teamId = 'sec-mcp-team';
	const projAllowed = 'sec-mcp-proj-a';
	const projDenied = 'sec-mcp-proj-b';
	let superCookie = '';
	let superToken = '';
	let plainToken = '';

	beforeAll(async () => {
		await bootstrap(import.meta.url);
		await ensureAdminSeed();
		const superUser = await createAdministrator(
			'super',
			`sec-mcp-super-${Math.random()}@x.io`
		);
		const plainUser = await createAdministrator(
			'plain',
			`sec-mcp-plain-${Math.random()}@x.io`
		);
		superCookie = `${ADMIN_SESSION_COOKIE}=${(await sessionFor(superUser))._id}`;
		superToken = await tokenFor(superUser._id);
		plainToken = await tokenFor(plainUser._id);

		if (!(await getGroupStore().find(teamId))) {
			await getGroupStore().create({
				_id: teamId,
				name: 'MCP Team',
				kind: 'regular',
				members: [{ userId: plainUser._id, role: 'owner' }]
			});
		}
		for (const [id, name, ownerGroupId] of [
			[projAllowed, 'MCP Allowed', teamId],
			[projDenied, 'MCP Denied', 'unassigned']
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
		await forgetProjectSecurityTallies(projAllowed);
		await forgetProjectSecurityTallies(projDenied);
	});

	it('returns identical overview and project payloads to the console API for a super administrator', async () => {
		noteSecurityAttack('signin_failures', projAllowed);
		noteSecurityListed(projAllowed, 'attempt');

		const apiOverview = await elysia.handle(
			new Request(`${ISSUER}/admin/api/security/overview?days=7`, {
				headers: { cookie: superCookie }
			})
		);
		const mcpOverview = await mcpCall(
			'security_overview_get',
			{ days: '7' },
			superToken
		);
		const mcpOverviewBody: unknown = JSON.parse(
			mcpOverview.result?.content?.[0]?.text ?? '{}'
		);
		expect(mcpOverview.result?.isError).not.toBe(true);
		expect(mcpOverviewBody).toEqual(await apiOverview.json());

		const apiProject = await elysia.handle(
			new Request(
				`${ISSUER}/admin/api/projects/${projAllowed}/security?days=7`,
				{
					headers: { cookie: superCookie }
				}
			)
		);
		const mcpProject = await mcpCall(
			'project_security_get',
			{ id: projAllowed, days: '7' },
			superToken
		);
		const mcpProjectBody: unknown = JSON.parse(
			mcpProject.result?.content?.[0]?.text ?? '{}'
		);
		expect(mcpProject.result?.isError).not.toBe(true);
		expect(mcpProjectBody).toEqual(await apiProject.json());
	});

	it('enforces team isolation and denies unauthorized projects for team-scoped agents', async () => {
		noteSecurityAttack('signin_failures', projAllowed);
		noteSecurityAttack('signin_failures', projDenied);

		const scoped = await mcpCall(
			'security_overview_get',
			{ days: '7' },
			plainToken
		);
		const body = JSON.parse(scoped.result?.content?.[0]?.text ?? '{}') as {
			scope?: string;
			projects?: { projectId: string }[];
			foxtrust?: unknown;
		};
		expect(body.scope).toBe('teams');
		expect(body.foxtrust).toBeNull();
		expect(body.projects?.map((p) => p.projectId)).toEqual([projAllowed]);

		const denied = await mcpCall(
			'project_security_get',
			{ id: projDenied, days: '7' },
			plainToken
		);
		expect(denied.result?.isError).toBe(true);

		const reserved = await mcpCall(
			'project_security_get',
			{ id: 'admin', days: '7' },
			plainToken
		);
		expect(reserved.result?.isError).toBe(true);
	});
});
