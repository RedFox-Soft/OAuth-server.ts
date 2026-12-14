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
	adminAuditStore,
	adminSessionStore,
	configStore,
	getBucketStore,
	getPasskeyStore
} from 'lib/adapters/index.ts';
import { ensurePersonalGroup } from 'lib/admin/groups/personal.ts';
import { ADMIN_BUCKET_ID, ADMIN_SESSION_COOKIE } from 'lib/admin/consts.ts';
import { applySettings } from 'lib/configs/application.ts';
import { clearDocumentCache } from 'lib/client_metadata_document/cache.ts';
import { resolver } from 'lib/client_metadata_document/fetch.ts';
import { LOOPBACK_ACKNOWLEDGEMENT } from 'lib/admin/mcp-clients/routes.ts';
import {
	ADMIN_MCP_CLIENT_ID,
	MCP_RESOURCE,
	MCP_ROUTE
} from 'lib/mcp/consts.ts';
import { serveDocument, mock } from '../cimd/document_host.js';
import { sessionFor } from '../admin_session.ts';
import { clearPermissions, permitIdentifier } from './permissions.ts';
import { createAdministrator } from '../administrators.ts';
import { relyingPartyOf } from 'lib/passkeys/relying_party.ts';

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

async function adminRequest(
	method: string,
	path: string,
	cookie: string,
	body?: unknown
) {
	return elysia.handle(
		new Request(`http://e.ly${path}`, {
			method,
			headers: {
				cookie,
				...(body !== undefined ? { 'content-type': 'application/json' } : {})
			},
			...(body !== undefined ? { body: JSON.stringify(body) } : {})
		})
	);
}

/**
 * @proves Every signed-in administrator can read canonical administrative MCP connection readiness
 * without exposing the allowlist, while only super administrators can enable MCP capabilities and
 * pre-inspect client identities before permitting them with the loopback interlock intact.
 */
describe('administrative MCP onboarding and pre-submit inspection', () => {
	beforeAll(async () => {
		await bootstrap(import.meta.url);
	});

	beforeEach(async () => {
		await ensureAdminSeed();
		await clearPermissions();
		clearDocumentCache();
		await configStore.set({
			'mcp.enabled': false,
			'clientIdMetadataDocument.enabled': false
		});
		applySettings({
			'mcp.enabled': false,
			'clientIdMetadataDocument.enabled': false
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

	describe('one-place activation through settings', () => {
		it('enables administrative MCP and URL client documents together and records one audit entry', async () => {
			const { cookie } = await adminCookie('super');

			const beforeMcp = await elysia.handle(
				new Request(`http://e.ly${MCP_ROUTE}`, { method: 'POST' })
			);
			expect(beforeMcp.status).toBe(404);

			const res = await adminRequest('PUT', '/admin/api/settings', cookie, {
				'mcp.enabled': true,
				'clientIdMetadataDocument.enabled': true
			});
			expect(res.status).toBe(200);
			const body = (await res.json()) as {
				values: Record<string, unknown>;
				appliedKeys: string[];
			};
			expect(body.values['mcp.enabled']).toBe(true);
			expect(body.values['clientIdMetadataDocument.enabled']).toBe(true);
			expect(body.appliedKeys).toContain('mcp.enabled');
			expect(body.appliedKeys).toContain('clientIdMetadataDocument.enabled');

			const afterMcp = await elysia.handle(
				new Request(`http://e.ly${MCP_ROUTE}`, { method: 'POST' })
			);
			expect(afterMcp.status).toBe(401);

			const audit = await adminAuditStore.list({ action: 'settings.update' });
			expect(audit.entries.length).toBeGreaterThan(0);
			expect(audit.entries[0].attributes).toEqual([
				'clientIdMetadataDocument.enabled',
				'mcp.enabled'
			]);
		});

		it('enables administrative MCP alone without turning on URL client documents', async () => {
			const { cookie } = await adminCookie('super');

			const res = await adminRequest('PUT', '/admin/api/settings', cookie, {
				'mcp.enabled': true
			});
			expect(res.status).toBe(200);
			const body = (await res.json()) as { values: Record<string, unknown> };
			expect(body.values['mcp.enabled']).toBe(true);
			expect(body.values['clientIdMetadataDocument.enabled']).toBe(false);
		});

		it('refuses a non-super administrator enabling administrative MCP settings', async () => {
			const { cookie } = await adminCookie('plain');

			const res = await adminRequest('PUT', '/admin/api/settings', cookie, {
				'mcp.enabled': true,
				'clientIdMetadataDocument.enabled': true
			});
			expect(res.status).toBe(403);
		});
	});

	describe('connect view for ordinary and super administrators', () => {
		it('returns canonical endpoint and live readiness to an ordinary administrator without exposing allowlist entries', async () => {
			await permitIdentifier('https://secret-agent.example.com/client.json');
			applySettings({
				'mcp.enabled': true,
				'clientIdMetadataDocument.enabled': false
			});
			const { cookie } = await adminCookie('plain');

			const res = await adminRequest('GET', '/admin/api/mcp/connect', cookie);
			expect(res.status).toBe(200);
			const body = (await res.json()) as Record<string, unknown>;
			expect(body).toEqual({
				mcpEnabled: true,
				clientDocumentsEnabled: false,
				mcpEndpoint: MCP_RESOURCE,
				issuer: 'http://e.ly',
				reservedClientId: ADMIN_MCP_CLIENT_ID,
				passkeyRequired: false,
				callerHasPasskey: false,
				canManage: false,
				sessionLifetime: {
					idleTtlSeconds: 1_209_600,
					maxTtlSeconds: 7_776_000
				}
			});
			expect(JSON.stringify(body)).not.toContain('secret-agent.example.com');
		});

		it('includes live sessionLifetime and canManage=true for a super administrator on GET /admin/api/mcp/connect', async () => {
			applySettings({
				'refreshToken.idleTtlSeconds': 7 * 86_400,
				'refreshToken.maxTtlSeconds': 60 * 86_400,
				'refreshToken.browserMaxTtlSeconds': 7 * 86_400
			});
			try {
				const { cookie } = await adminCookie('super');
				const res = await adminRequest('GET', '/admin/api/mcp/connect', cookie);
				expect(res.status).toBe(200);
				expect(await res.json()).toMatchObject({
					canManage: true,
					sessionLifetime: {
						idleTtlSeconds: 7 * 86_400,
						maxTtlSeconds: 60 * 86_400
					}
				});
			} finally {
				applySettings({
					'refreshToken.idleTtlSeconds': 1_209_600,
					'refreshToken.maxTtlSeconds': 7_776_000,
					'refreshToken.browserMaxTtlSeconds': 1_209_600
				});
			}
		});

		it('reports passkey requirement and whether the signed-in administrator holds a working passkey', async () => {
			const { cookie, userId } = await adminCookie('plain', 'phr');
			await getBucketStore().update(ADMIN_BUCKET_ID, {
				passkeyLogin: true,
				consolePasskeyRequired: true
			});

			const withoutPasskey = await adminRequest(
				'GET',
				'/admin/api/mcp/connect',
				cookie
			);
			expect(withoutPasskey.status).toBe(200);
			expect(await withoutPasskey.json()).toMatchObject({
				passkeyRequired: true,
				callerHasPasskey: false
			});

			const updatedBucket = await getBucketStore().find(ADMIN_BUCKET_ID);
			if (!updatedBucket) throw new Error('admin bucket missing');
			await getPasskeyStore().create({
				_id: 'aaaaaaaaaaaaaaaaaaaaaa',
				bucketId: ADMIN_BUCKET_ID,
				accountId: userId,
				credentialId: 'cred-onboarding-1',
				rpId: relyingPartyOf(updatedBucket).rpId,
				publicKey: 'AQID',
				counter: 0,
				backupEligible: true,
				backedUp: true,
				transports: ['internal'],
				aaguid: '00000000-0000-0000-0000-000000000000',
				createdAt: new Date(),
				createdVia: 'password_mail',
				createdOn: { browser: 'chrome', system: 'windows' },
				name: 'Work laptop'
			});

			const withPasskey = await adminRequest(
				'GET',
				'/admin/api/mcp/connect',
				cookie
			);
			expect(withPasskey.status).toBe(200);
			expect(await withPasskey.json()).toMatchObject({
				passkeyRequired: true,
				callerHasPasskey: true
			});
		});

		it('refuses an ordinary administrator reading the allowlist or inspecting identities', async () => {
			const { cookie } = await adminCookie('plain');

			const listRes = await adminRequest(
				'GET',
				'/admin/api/mcp/clients',
				cookie
			);
			expect(listRes.status).toBe(403);

			const inspectRes = await adminRequest(
				'POST',
				'/admin/api/mcp/clients/inspect',
				cookie,
				{ kind: 'host', value: 'claude.ai' }
			);
			expect(inspectRes.status).toBe(403);
		});
	});

	describe('pre-submit inspection of candidate client identities', () => {
		it('reports loopback risk with the verbatim server acknowledgement for a loopback-only document', async () => {
			const { cookie } = await adminCookie('super');
			const { identifier } = serveDocument({
				overrides: {
					client_name: 'Claude Code',
					redirect_uris: [
						'http://localhost/callback',
						'http://127.0.0.1/callback'
					]
				}
			});

			const res = await adminRequest(
				'POST',
				'/admin/api/mcp/clients/inspect',
				cookie,
				{ kind: 'identifier', value: identifier }
			);
			expect(res.status).toBe(200);
			expect(await res.json()).toEqual({
				kind: 'identifier',
				value: identifier,
				alreadyPermitted: false,
				loopbackOnly: true,
				acknowledgementText: LOOPBACK_ACKNOWLEDGEMENT,
				clientName: 'Claude Code',
				redirectUrisCount: 2
			});
		});

		it('reports no loopback acknowledgement needed for a client with a non-loopback HTTPS redirect', async () => {
			const { cookie } = await adminCookie('super');
			const { identifier } = serveDocument({
				overrides: {
					client_name: 'Cloud Agent',
					redirect_uris: ['https://agent.example.com/oauth/callback']
				}
			});

			const res = await adminRequest(
				'POST',
				'/admin/api/mcp/clients/inspect',
				cookie,
				{ kind: 'identifier', value: identifier }
			);
			expect(res.status).toBe(200);
			expect(await res.json()).toEqual({
				kind: 'identifier',
				value: identifier,
				alreadyPermitted: false,
				loopbackOnly: false,
				acknowledgementText: null,
				clientName: 'Cloud Agent',
				redirectUrisCount: 1
			});
		});

		it('marks an already-permitted identity without creating an audit entry', async () => {
			const { cookie } = await adminCookie('super');
			const { identifier } = serveDocument({
				overrides: {
					client_name: 'Already Allowed',
					redirect_uris: ['https://agent.example.com/callback']
				}
			});
			await permitIdentifier(identifier);
			const auditsBefore = (await adminAuditStore.list()).entries.length;

			const res = await adminRequest(
				'POST',
				'/admin/api/mcp/clients/inspect',
				cookie,
				{ kind: 'identifier', value: identifier }
			);
			expect(res.status).toBe(200);
			expect(await res.json()).toMatchObject({
				alreadyPermitted: true,
				loopbackOnly: false
			});
			expect((await adminAuditStore.list()).entries.length).toBe(auditsBefore);
		});

		it('keeps enforcing the server 409 loopback interlock when permitting without acknowledgement', async () => {
			const { cookie } = await adminCookie('super');
			const { identifier } = serveDocument({
				overrides: {
					client_name: 'Local Agent',
					redirect_uris: ['http://127.0.0.1/callback']
				}
			});

			const refused = await adminRequest(
				'POST',
				'/admin/api/mcp/clients',
				cookie,
				{ kind: 'identifier', value: identifier }
			);
			expect(refused.status).toBe(409);
			expect(await refused.json()).toMatchObject({
				acknowledgementRequired: true,
				message: LOOPBACK_ACKNOWLEDGEMENT
			});
		});

		it('refuses inspection when the client metadata document is unreachable', async () => {
			const { cookie } = await adminCookie('super');
			const { identifier } = serveDocument({ status: 404 });

			const res = await adminRequest(
				'POST',
				'/admin/api/mcp/clients/inspect',
				cookie,
				{ kind: 'identifier', value: identifier }
			);
			expect(res.status).toBe(400);
		});
	});
});
