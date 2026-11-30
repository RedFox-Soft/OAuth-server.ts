import {
	describe,
	it,
	expect,
	beforeAll,
	beforeEach,
	afterEach
} from 'bun:test';

import bootstrap from '../test_helper.js';
import { elysia } from 'lib/index.js';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import {
	adapter,
	adminSessionStore,
	getBucketStore,
	mcpBlockedAttemptStore,
	mcpClientPermissionStore
} from 'lib/adapters/index.ts';
import { ensurePersonalGroup } from 'lib/admin/groups/personal.ts';
import { ADMIN_BUCKET_ID, ADMIN_SESSION_COOKIE } from 'lib/admin/consts.ts';
import { applySettings } from 'lib/configs/application.ts';
import { AccessToken } from 'lib/models/access_token.js';
import { Client } from 'lib/models/client.js';
import {
	ADMIN_MCP_CLIENT_ID,
	MCP_RESOURCE,
	MCP_ROUTE
} from 'lib/mcp/consts.ts';
import {
	BLOCKED_ATTEMPT_MAX_ENTRIES,
	recordBlockedMcpAttemptNow
} from 'lib/mcp/blocked_attempts.ts';
import { clearDocumentCache } from 'lib/client_metadata_document/cache.ts';
import { resolver } from 'lib/client_metadata_document/fetch.ts';
import { serveDocument, mock } from '../cimd/document_host.js';
import { sessionFor } from '../admin_session.ts';
import { clearPermissions, permitIdentifier } from './permissions.ts';
import { createAdministrator } from '../administrators.ts';

const publicAddress = '93.184.216.34';

async function adminCookie(kind: 'super' | 'plain', signInAcr?: string) {
	const user = await createAdministrator(kind, `${kind}-${Math.random()}@x.io`);
	const session = signInAcr
		? await adminSessionStore.create({
				userId: user._id,
				bucketId: ADMIN_BUCKET_ID,
				activeGroupId: (await ensurePersonalGroup(user._id, user.email))._id,
				tokens: {},
				ttlSeconds: 60,
				absoluteTtlSeconds: 3600,
				signInAcr
			})
		: await sessionFor(user);
	return {
		cookie: `${ADMIN_SESSION_COOKIE}=${session._id}`,
		userId: user._id
	};
}

async function flushMicrotasks() {
	await new Promise((resolve) => setTimeout(resolve, 15));
}

async function getBlockedAttempts(cookie: string) {
	const res = await elysia.handle(
		new Request('http://e.ly/admin/api/mcp/blocked-attempts', {
			headers: { cookie }
		})
	);
	return {
		status: res.status,
		body: (await res.json()) as {
			windowHours: number;
			maxEntries: number;
			attempts: {
				id: string;
				reason: string;
				summary: string;
				remedy: string;
				clientId: string | null;
				permittable: boolean;
				alreadyPermitted: boolean;
				canPermit: boolean;
				count: number;
			}[];
		}
	};
}

async function callMcp(token: string) {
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
				id: 1,
				method: 'initialize',
				params: {
					protocolVersion: '2026-07-28',
					capabilities: {},
					clientInfo: { name: 'test-agent', version: '1.0.0' }
				}
			})
		})
	);
}

/**
 * @proves Refused administrative MCP connection attempts are recorded in bounded, privacy-safe
 * diagnostics visible only to super administrators without altering external protocol refusals.
 */
describe('recent blocked administrative MCP attempts', () => {
	beforeAll(async () => {
		await bootstrap(import.meta.url);
	});

	beforeEach(async () => {
		await ensureAdminSeed();
		await clearPermissions();
		clearDocumentCache();
		// Clear any prior blocked attempts by advancing expiry cutoff past current window.
		await mcpBlockedAttemptStore.clearExpired(
			new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)
		);
		applySettings({
			'mcp.enabled': true,
			'clientIdMetadataDocument.enabled': true,
			'registration.enabled': true
		});
		await getBucketStore().update(ADMIN_BUCKET_ID, {
			passkeyLogin: false,
			consolePasskeyRequired: false
		});
		resolver.lookup = async () => [publicAddress];
	});

	afterEach(() => {
		mock.restore();
		resolver.lookup = resolver.realLookup;
	});

	it('records an unpermitted URL client attempt without changing the OAuth invalid_target refusal and flips canPermit once permitted', async () => {
		const { cookie } = await adminCookie('super');
		const { identifier } = serveDocument({
			overrides: {
				client_name: 'Unpermitted Agent',
				redirect_uris: ['https://agent.example.com/callback']
			}
		});

		const authRes = await elysia.handle(
			new Request(
				`http://e.ly/auth?client_id=${encodeURIComponent(identifier)}&redirect_uri=${encodeURIComponent('https://agent.example.com/callback')}&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&resource=${encodeURIComponent(MCP_RESOURCE)}`
			)
		);
		expect(authRes.status).toBe(400);
		expect(await authRes.text()).toContain('invalid_target');

		await flushMicrotasks();

		const beforePermit = await getBlockedAttempts(cookie);
		expect(beforePermit.status).toBe(200);
		const row = beforePermit.body.attempts.find(
			(entry) =>
				entry.reason === 'client_not_permitted' && entry.clientId === identifier
		);
		expect(row).toBeDefined();
		expect(row?.permittable).toBe(true);
		expect(row?.alreadyPermitted).toBe(false);
		expect(row?.canPermit).toBe(true);
		expect(row?.count).toBe(1);

		await permitIdentifier(identifier);

		const afterPermit = await getBlockedAttempts(cookie);
		const updated = afterPermit.body.attempts.find(
			(entry) =>
				entry.reason === 'client_not_permitted' && entry.clientId === identifier
		);
		expect(updated?.alreadyPermitted).toBe(true);
		expect(updated?.canPermit).toBe(false);
	});

	it('records cimd_disabled when a valid URL client targets /mcp while URL client documents are off', async () => {
		const { cookie } = await adminCookie('super');
		applySettings({ 'clientIdMetadataDocument.enabled': false });
		const identifier = 'https://vscode-agent.example.com/oauth/client.json';

		const authRes = await elysia.handle(
			new Request(
				`http://e.ly/auth?client_id=${encodeURIComponent(identifier)}&redirect_uri=http://127.0.0.1/callback&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&resource=${encodeURIComponent(MCP_RESOURCE)}`
			)
		);
		expect(authRes.status).toBe(400);

		await flushMicrotasks();

		const { body } = await getBlockedAttempts(cookie);
		const row = body.attempts.find(
			(entry) =>
				entry.reason === 'cimd_disabled' && entry.clientId === identifier
		);
		expect(row).toBeDefined();
		expect(row?.canPermit).toBe(false);
	});

	it('records dcr_not_allowed without offering a Permit button when a dynamically registered client targets /mcp', async () => {
		const { cookie } = await adminCookie('super');
		const dcrClientId = `dcr-${Math.random().toString(36).slice(2)}`;
		await adapter('Client').upsert(dcrClientId, {
			clientId: dcrClientId,
			registeredDynamically: true,
			token_endpoint_auth_method: 'none',
			grantTypes: ['authorization_code'],
			responseTypes: ['code'],
			redirectUris: ['http://127.0.0.1/callback']
		});

		const authRes = await elysia.handle(
			new Request(
				`http://e.ly/auth?client_id=${encodeURIComponent(dcrClientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1/callback')}&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&resource=${encodeURIComponent(MCP_RESOURCE)}`
			)
		);
		expect(authRes.status).toBe(400);
		expect(await authRes.text()).toContain('invalid_target');

		await flushMicrotasks();

		const { body } = await getBlockedAttempts(cookie);
		const row = body.attempts.find(
			(entry) =>
				entry.reason === 'dcr_not_allowed' && entry.clientId === dcrClientId
		);
		expect(row).toBeDefined();
		expect(row?.permittable).toBe(false);
		expect(row?.canPermit).toBe(false);
	});

	it('records redirect_uri_mismatch for the built-in admin-mcp client without storing the untrusted redirect URI', async () => {
		const { cookie } = await adminCookie('super');

		const authRes = await elysia.handle(
			new Request(
				`http://e.ly/auth?client_id=${ADMIN_MCP_CLIENT_ID}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9999/wrong-path?secret=leak')}&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&resource=${encodeURIComponent(MCP_RESOURCE)}`
			)
		);
		expect(authRes.status).toBe(400);

		await flushMicrotasks();

		const { body } = await getBlockedAttempts(cookie);
		const row = body.attempts.find(
			(entry) => entry.reason === 'redirect_uri_mismatch'
		);
		expect(row).toBeDefined();
		expect(row?.clientId).toBe(ADMIN_MCP_CLIENT_ID);
		expect(row?.canPermit).toBe(false);
		expect(JSON.stringify(body)).not.toContain('secret=leak');
		expect(JSON.stringify(body)).not.toContain('wrong-path');
	});

	it('records key_proof_required and passkey_required on refused MCP calls without altering the generic 401 response', async () => {
		const { cookie, userId } = await adminCookie('super', 'phr');

		// 1. key_proof_required
		const kpUrl = 'https://keyed-agent.example.com/client.json';
		await adapter('Client').upsert(kpUrl, {
			clientId: kpUrl,
			token_endpoint_auth_method: 'none',
			grantTypes: ['authorization_code'],
			responseTypes: ['code'],
			redirectUris: ['http://127.0.0.1/callback']
		});
		await mcpClientPermissionStore.create({
			_id: kpUrl,
			kind: 'identifier',
			requireKeyProof: true,
			loopbackAcknowledged: true,
			acknowledgedBy: userId
		});
		const kpToken = new AccessToken({
			client: await Client.find(kpUrl),
			accountId: userId,
			scope: 'openid'
		});
		kpToken.setAudience(MCP_RESOURCE);
		const kpRes = await callMcp(await kpToken.save());
		expect(kpRes.status).toBe(401);

		// 2. passkey_required
		await getBucketStore().update(ADMIN_BUCKET_ID, {
			passkeyLogin: true,
			consolePasskeyRequired: true
		});
		const pkToken = new AccessToken({
			client: await Client.find(ADMIN_MCP_CLIENT_ID),
			accountId: userId,
			scope: 'openid'
		});
		pkToken.setAudience(MCP_RESOURCE);
		const pkRes = await callMcp(await pkToken.save());
		expect(pkRes.status).toBe(401);

		await flushMicrotasks();

		const { body } = await getBlockedAttempts(cookie);
		expect(
			body.attempts.some(
				(e) => e.reason === 'key_proof_required' && e.clientId === kpUrl
			)
		).toBe(true);
		expect(
			body.attempts.some(
				(e) =>
					e.reason === 'passkey_required' && e.clientId === ADMIN_MCP_CLIENT_ID
			)
		).toBe(true);
	});

	it('enforces the 50-entry cap, 24-hour expiry window, and control-character sanitization under flooding', async () => {
		const { cookie } = await adminCookie('super');
		const baseTime = Date.now();

		// Expired record older than 24h must not appear.
		await recordBlockedMcpAttemptNow(
			'client_not_permitted',
			'https://expired.example.com/client.json',
			new Date(baseTime - 25 * 60 * 60 * 1000)
		);

		// Control characters stripped and marked non-permittable.
		await recordBlockedMcpAttemptNow(
			'client_not_permitted',
			'https://evil.example.com/client\r\n.json',
			new Date(baseTime)
		);

		// Flood 65 distinct entries — must remain capped at 50 with oldest evicted.
		for (let i = 1; i <= 65; i++) {
			await recordBlockedMcpAttemptNow(
				'client_not_permitted',
				`https://flood-${i}.example.com/client.json`,
				new Date(baseTime + i * 1000)
			);
		}

		const { body } = await getBlockedAttempts(cookie);
		expect(body.attempts.length).toBe(BLOCKED_ATTEMPT_MAX_ENTRIES);
		expect(
			body.attempts.some((e) => e.clientId?.includes('expired.example.com'))
		).toBe(false);
		expect(
			body.attempts.some((e) => e.clientId?.includes('flood-65.example.com'))
		).toBe(true);
		expect(
			body.attempts.some((e) => e.clientId?.includes('flood-1.example.com'))
		).toBe(false);
	});

	it('refuses a non-super administrator reading recent blocked attempts', async () => {
		const { cookie } = await adminCookie('plain');
		const res = await getBlockedAttempts(cookie);
		expect(res.status).toBe(403);
	});
});
