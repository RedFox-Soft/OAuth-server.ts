import {
	describe,
	it,
	expect,
	beforeAll,
	beforeEach,
	afterEach,
	spyOn,
	mock,
	setSystemTime
} from 'bun:test';
import { Type } from '@sinclair/typebox';
import { decodeJwt } from 'jose';

import bootstrap, {
	agent,
	redirectParameter,
	type Setup
} from '../test_helper.js';
import { AuthorizationRequest } from '../AuthorizationRequest.js';
import { elysia } from 'lib/index.js';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { ADMIN_BUCKET_ID, DEFAULT_BUCKET_ID } from 'lib/admin/consts.ts';
import { grantSuperAdmin } from 'lib/admin/super_admins.ts';
import { OIDCContext } from 'lib/helpers/oidc_context.js';
import {
	ADMIN_MCP_CLIENT_ID,
	MCP_RESOURCE,
	MCP_ROUTE
} from 'lib/mcp/consts.ts';
import { ApplicationConfig, applySettings } from 'lib/configs/application.js';
import {
	getProtectedResourceStore,
	mcpClientPermissionStore
} from 'lib/adapters/index.ts';
import { ROOT_NAMESPACE } from 'lib/resources/namespace.ts';
import { AccessToken } from 'lib/models/access_token.ts';
import { present, shaped } from 'test/shape.js';

const Tokens = Type.Object({
	access_token: Type.String(),
	refresh_token: Type.Optional(Type.String()),
	scope: Type.Optional(Type.String())
});

const THIRD_PARTY_MCP = 'https://mcp.example.com/mcp';

let seq = 0;

async function callAdminMcp(token: string) {
	return elysia.handle(
		new Request(`http://e.ly${MCP_ROUTE}`, {
			method: 'POST',
			headers: {
				'content-type': 'application/json',
				accept: 'application/json, text/event-stream',
				authorization: `Bearer ${token}`
			},
			body: JSON.stringify({
				jsonrpc: '2.0',
				id: ++seq,
				method: 'tools/list',
				params: {}
			})
		})
	);
}

/**
 * @proves An OAuth 2.1 / MCP client that requests offline_access for a protected resource without
 * prompt=consent receives a refresh token after consent and keeps receiving audience-bound access
 * tokens when refreshing without repeating the resource parameter.
 */
describe('OAuth 2.1 / MCP offline access and single-resource refresh', () => {
	let setup: Setup;

	beforeAll(async () => {
		setup = await bootstrap(import.meta.url, { config: 'oauth21_refresh' });
	});

	beforeEach(async () => {
		ApplicationConfig['mcp.enabled'] = true;
		ApplicationConfig['clientIdMetadataDocument.enabled'] = true;
		await ensureAdminSeed();
		const store = getProtectedResourceStore();
		for (const resource of await store.list()) {
			await store.destroy(resource.namespace, resource.identifier);
		}
		for (const entry of await mcpClientPermissionStore.list()) {
			await mcpClientPermissionStore.destroy(entry._id);
		}
	});

	afterEach(() => {
		setSystemTime();
		mock.restore();
		applySettings({
			'clientIdMetadataDocument.enabled': false
		});
	});

	it('prompts for consent before granting offline_access without prompt=consent for a resource', async () => {
		const accountId = `admin-${++seq}`;
		const cookie = await setup.login({
			bucketId: ADMIN_BUCKET_ID,
			accountId,
			scope: 'openid',
			resources: { [MCP_RESOURCE]: 'openid' }
		});
		await grantSuperAdmin(accountId);

		const request = new AuthorizationRequest({
			client_id: ADMIN_MCP_CLIENT_ID,
			scope: 'openid offline_access',
			resource: [MCP_RESOURCE]
		});
		const auth = await request.authorize({ headers: { cookie } });

		expect(auth.status).toBe(303);
		expect(auth.headers.get('location')).toMatch(/^\/ui\//);
	});

	it('issues a refresh token without prompt=consent and preserves the MCP audience when refreshing without resource', async () => {
		spyOn(OIDCContext.prototype, 'promptPending').mockReturnValue(false);
		const accountId = `admin-${++seq}`;
		const cookie = await setup.login({
			bucketId: ADMIN_BUCKET_ID,
			accountId,
			scope: 'openid offline_access',
			resources: { [MCP_RESOURCE]: 'openid' }
		});
		await grantSuperAdmin(accountId);

		const request = new AuthorizationRequest({
			client_id: ADMIN_MCP_CLIENT_ID,
			scope: 'openid offline_access',
			resource: [MCP_RESOURCE]
		});
		const auth = await request.authorize({ headers: { cookie } });

		const initial = await agent.token.post({
			grant_type: 'authorization_code',
			client_id: ADMIN_MCP_CLIENT_ID,
			code: redirectParameter(auth, 'code'),
			code_verifier: request.code_verifier,
			redirect_uri: request.params.redirect_uri,
			resource: MCP_RESOURCE
		});
		expect(initial.status).toBe(200);
		const firstTokens = shaped(Tokens, initial.data);
		expect(firstTokens.refresh_token).toBeString();
		expect((await callAdminMcp(firstTokens.access_token)).status).toBe(200);

		const refreshed = await agent.token.post({
			grant_type: 'refresh_token',
			client_id: ADMIN_MCP_CLIENT_ID,
			refresh_token: present(firstTokens.refresh_token, 'refresh_token')
		});
		expect(refreshed.status).toBe(200);
		const nextTokens = shaped(Tokens, refreshed.data);
		expect(nextTokens.refresh_token).toBeString();
		expect((await callAdminMcp(nextTokens.access_token)).status).toBe(200);
	});

	it('issues a refresh token and preserves a third-party declared MCP audience when refreshing without resource', async () => {
		spyOn(OIDCContext.prototype, 'promptPending').mockReturnValue(false);
		await getProtectedResourceStore().create({
			namespace: ROOT_NAMESPACE,
			identifier: THIRD_PARTY_MCP,
			bucketId: DEFAULT_BUCKET_ID,
			name: 'Third-party MCP',
			scopes: ['mcp:read'],
			tokenFormat: 'jwt'
		});

		const cookie = await setup.login({
			bucketId: DEFAULT_BUCKET_ID,
			accountId: `user-${++seq}`,
			scope: 'openid offline_access',
			resources: { [THIRD_PARTY_MCP]: 'mcp:read' }
		});

		const request = new AuthorizationRequest({
			client_id: 'mcp-third-party-client',
			redirect_uri: 'https://agent.example.com/callback',
			scope: 'openid offline_access mcp:read',
			resource: [THIRD_PARTY_MCP]
		});
		const auth = await request.authorize({ headers: { cookie } });

		const initial = await agent.token.post({
			grant_type: 'authorization_code',
			client_id: 'mcp-third-party-client',
			code: redirectParameter(auth, 'code'),
			code_verifier: request.code_verifier,
			redirect_uri: request.params.redirect_uri,
			resource: THIRD_PARTY_MCP
		});
		expect(initial.status).toBe(200);
		const firstTokens = shaped(Tokens, initial.data);
		expect(firstTokens.refresh_token).toBeString();
		expect(decodeJwt(firstTokens.access_token).aud).toBe(THIRD_PARTY_MCP);

		const refreshed = await agent.token.post({
			grant_type: 'refresh_token',
			client_id: 'mcp-third-party-client',
			refresh_token: present(firstTokens.refresh_token, 'refresh_token')
		});
		expect(refreshed.status).toBe(200);
		const nextTokens = shaped(Tokens, refreshed.data);
		expect(decodeJwt(nextTokens.access_token).aud).toBe(THIRD_PARTY_MCP);
		expect(nextTokens.scope).toBe('mcp:read');

		const oidcOnly = await agent.token.post({
			grant_type: 'refresh_token',
			client_id: 'mcp-third-party-client',
			refresh_token: present(nextTokens.refresh_token, 'rotated refresh_token'),
			scope: 'openid'
		});
		expect(oidcOnly.status).toBe(200);
		const oidcTokens = shaped(Tokens, oidcOnly.data);
		const stored = await AccessToken.tryFind(oidcTokens.access_token);
		expect(stored?.payload.aud).toBeUndefined();
	});

	it('still ignores offline_access without prompt=consent when the client waives consent', async () => {
		await getProtectedResourceStore().create({
			namespace: ROOT_NAMESPACE,
			identifier: THIRD_PARTY_MCP,
			bucketId: DEFAULT_BUCKET_ID,
			name: 'Third-party MCP',
			scopes: ['mcp:read'],
			tokenFormat: 'jwt'
		});

		const cookie = await setup.login({
			bucketId: DEFAULT_BUCKET_ID,
			accountId: `user-${++seq}`,
			scope: 'openid offline_access',
			resources: { [THIRD_PARTY_MCP]: 'mcp:read' }
		});

		const request = new AuthorizationRequest({
			client_id: 'first-party-no-consent',
			redirect_uri: 'https://app.example.com/callback',
			scope: 'openid offline_access mcp:read',
			resource: [THIRD_PARTY_MCP]
		});
		const auth = await request.authorize({ headers: { cookie } });

		const initial = await agent.token.post({
			grant_type: 'authorization_code',
			client_id: 'first-party-no-consent',
			code: redirectParameter(auth, 'code'),
			code_verifier: request.code_verifier,
			redirect_uri: request.params.redirect_uri,
			resource: THIRD_PARTY_MCP
		});
		expect(initial.status).toBe(200);
		const tokens = shaped(Tokens, initial.data);
		expect(tokens.refresh_token).toBeUndefined();
	});

	it('lets a permitted administrative MCP client omitting application_type slide past 14 days up to max lifetime', async () => {
		spyOn(OIDCContext.prototype, 'promptPending').mockReturnValue(false);
		const t0 = Date.now();
		setSystemTime(t0);
		const DAY = 24 * 60 * 60;
		const agentClientId = 'mcp-third-party-client';
		await mcpClientPermissionStore.create({
			_id: agentClientId,
			kind: 'identifier',
			requireKeyProof: false,
			loopbackAcknowledged: false,
			acknowledgedBy: 'test'
		});

		const accountId = `admin-slide-${++seq}`;
		const cookie = await setup.login({
			bucketId: ADMIN_BUCKET_ID,
			accountId,
			scope: 'openid offline_access',
			resources: { [MCP_RESOURCE]: 'openid' }
		});
		await grantSuperAdmin(accountId);

		const req = new AuthorizationRequest({
			client_id: agentClientId,
			redirect_uri: 'https://agent.example.com/callback',
			scope: 'openid offline_access',
			resource: [MCP_RESOURCE]
		});
		const auth = await req.authorize({ headers: { cookie } });
		const initial = await agent.token.post({
			grant_type: 'authorization_code',
			client_id: agentClientId,
			code: redirectParameter(auth, 'code'),
			code_verifier: req.code_verifier,
			redirect_uri: req.params.redirect_uri,
			resource: MCP_RESOURCE
		});
		expect(initial.status).toBe(200);
		let current = present(
			shaped(Tokens, initial.data).refresh_token,
			'initial refresh_token'
		);

		for (const day of [10, 20, 30]) {
			setSystemTime(new Date(t0 + day * DAY * 1000));
			const res = await agent.token.post({
				grant_type: 'refresh_token',
				client_id: agentClientId,
				refresh_token: current
			});
			expect(res.status).toBe(200);
			const next = shaped(Tokens, res.data);
			current = present(next.refresh_token, 'rotated refresh_token');
			expect((await callAdminMcp(next.access_token)).status).toBe(200);
		}
	});
});
