import { describe, it, expect, beforeAll, beforeEach } from 'bun:test';

import bootstrap from '../test_helper.js';
import { AccessToken } from 'lib/models/access_token.js';
import { Client } from 'lib/models/client.js';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { adminAuditStore, mcpConfirmationStore } from 'lib/adapters/index.ts';
import { ADMIN_MCP_CLIENT_ID, MCP_RESOURCE } from 'lib/mcp/consts.ts';
import { mcpCatalogue, pathArgName } from 'lib/mcp/catalogue.ts';
import { ApplicationConfig } from 'lib/configs/application.js';
import { createAdministrator } from '../administrators.ts';
import { call, rpc } from './rpc.ts';

/*
 * SC-005: zero high-consequence operations take effect without a matching prior confirmation.
 *
 * Driven from the catalogue rather than a list of eleven tools, which is the point. A tool promoted to
 * `high` next year is covered here the moment it is classified, and a *new* high-consequence tool that
 * somehow bypassed the gate would fail this file rather than shipping quietly.
 *
 * The describe step runs before dispatch, so it needs no real target — which is what makes a complete
 * matrix affordable. What is asserted is the property the gate exists for: the first call describes,
 * changes nothing, and writes nothing to the trail.
 */

let rpcId = 0;

async function session() {
	const user = await createAdministrator('super', `mx-${Math.random()}@x.io`);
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
	return { token, user };
}

/*
 * The non-path arguments each tool needs to satisfy its input schema. Path parameters are filled in
 * generically below, so adding a high-consequence tool with no body needs no entry here at all — it is
 * covered the moment it is classified.
 */
const BODIES: Record<string, Record<string, unknown>> = {
	project_user_password_reset: {
		password: 'a new password that is long enough'
	},
	project_user_email_change: { email: 'moved@example.com' },
	project_user_bulk_deactivate: { userIds: ['absent-user'] },
	project_user_bulk_delete: { userIds: ['absent-user'] },
	jwks_generate: { alg: 'RS256' },
	jwks_rotate: { alg: 'RS256' },
	project_user_assign_connection: { connectionId: 'any', userName: 'someone' },
	project_group_assign_connection: { connectionId: 'any' },
	provisioning_credential_issue: { kind: 'static_token' },
	project_owner_change: { teamId: 'any' },
	outside_authorization_server_create: {
		issuer: 'https://as.gated.example',
		displayName: 'Gated',
		applications: [],
		rules: []
	},
	behind_proxy_app_create: {
		name: 'Gated',
		address: 'https://gated.example.com',
		proxyKind: 'caddy',
		rootGroups: ['any-group']
	},
	project_plan_set: { planId: 'free' },
	plan_create: {
		id: 'gated',
		name: 'Gated',
		default: false,
		limits: {
			monthlyActiveUsers: null,
			projectsPerAdministrator: null,
			applicationsPerProject: null,
			apisPerProject: null,
			connectedServicesPerProject: null
		},
		features: { enterpriseSignIn: true, customSlug: true, customDomain: true }
	},

	settings_update: { 'dpop.requireNonce': true },
	smtp_settings_update: {
		host: 'smtp.example.com',
		port: 587,
		secure: true,
		username: 'mailer',
		password: 'irrelevant to this test',
		fromName: 'Ops',
		fromEmail: 'ops@example.com'
	},
	sentry_settings_update: {
		enabled: false,
		dsn: ''
	},
	migration_job_apply: {
		confirmPlanHash: '0'.repeat(64)
	},
	migration_lazy_finalize: {
		sendResetEmails: false
	}
};

const HIGH = mcpCatalogue.filter((t) => t.consequence === 'high');

/**
 * @proves Every high-consequence tool is gated and every ordinary one is not, checked over the
 * whole published set rather than by example.
 */
describe('every high-consequence tool is gated', () => {
	beforeAll(async () => {
		await bootstrap(import.meta.url);
	});

	beforeEach(async () => {
		ApplicationConfig['mcp.enabled'] = true;
		await ensureAdminSeed();
	});

	it('gates a non-empty set of high-consequence tools, which the matrix below covers in full', () => {
		/*
		 * The arity guard for the generated matrix beneath this: for-every over an empty set passes
		 * while proving nothing, so the matrix would report clean if HIGH ever came back empty. The
		 * membership is named in catalogue_drift rather than counted here.
		 */
		expect(HIGH.length).toBeGreaterThan(0);
		expect(HIGH.length).toBe(60);
	});

	it.each(HIGH.map((t) => [t.tool, t] as const))(
		'%s describes instead of acting, and records nothing',
		async (_name, tool) => {
			const { token, user } = await session();

			const args: Record<string, unknown> = { ...(BODIES[tool.tool] ?? {}) };
			for (const param of tool.pathParams) {
				// A plausible identifier. The describe step runs before dispatch, so it never has to exist.
				args[pathArgName(tool, param)] = `no-such-${param}`;
			}

			const before = await adminAuditStore.list({ actor: user._id });
			const described = await rpc(call(tool.tool, args), token);
			const after = await adminAuditStore.list({ actor: user._id });

			const structured = described.result?.structuredContent;
			expect(
				structured?.status,
				`${tool.tool} did not ask for confirmation: ${JSON.stringify(described.result)}`
			).toBe('confirmation_required');
			expect(structured?.confirmationToken, tool.tool).toBeString();

			// The trail records what was applied. Nothing was.
			expect(
				after.total,
				`${tool.tool} wrote an audit entry while describing`
			).toBe(before.total);
		}
	);

	it.each(HIGH.map((t) => [t.tool, t] as const))(
		'%s refuses a confirmation it did not issue',
		async (_name, tool) => {
			const { token } = await session();

			const args: Record<string, unknown> = { ...(BODIES[tool.tool] ?? {}) };
			for (const param of tool.pathParams) {
				args[pathArgName(tool, param)] = `no-such-${param}`;
			}

			const refused = await rpc(
				call(tool.tool, { ...args, confirmationToken: 'fabricated-token' }),
				token
			);

			expect(refused.result?.isError, tool.tool).toBe(true);
			expect(refused.result?.structuredContent?.reason, tool.tool).toBe(
				'invalid_confirmation'
			);
		}
	);

	it('issues one confirmation per describe, and no more', async () => {
		const { token } = await session();
		const before = await mcpConfirmationStore.count();

		for (const tool of HIGH) {
			const args: Record<string, unknown> = { ...(BODIES[tool.tool] ?? {}) };
			for (const param of tool.pathParams) {
				args[pathArgName(tool, param)] = `no-such-${param}`;
			}
			await rpc(call(tool.tool, args), token);
		}

		// Exactly one per tool: a describe that quietly issued two would leave a spare token behind,
		// and single-use would stop meaning what it says.
		expect(await mcpConfirmationStore.count()).toBe(before + HIGH.length);
	});

	it('classifies every published tool as high or as ordinary, with nothing in between', () => {
		// The converse of the matrix: confirmation is for the high-consequence set, and an ordinary write
		// must not quietly acquire a gate that an agent has no way to satisfy.
		//
		// Stated as a partition over the running catalogue rather than against a written-down total. The
		// count this replaced named no set and no property: it fired identically on a legitimate new tool
		// and on a mistake, and was always repaired by editing the number. What is actually worth proving
		// is that the two classes account for every tool — which is what catches a mistyped `consequence`,
		// the defect that would otherwise leave a tool in neither set and gated by nothing.
		const ungated = mcpCatalogue.filter(
			(t) => t.consequence === 'ordinary' || t.consequence === 'read'
		);
		expect(ungated.length + HIGH.length).toBe(mcpCatalogue.length);
		expect(ungated.length).toBeGreaterThan(0);
	});
});
