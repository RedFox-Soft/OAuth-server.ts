import { Elysia } from 'elysia';

import {
	getBucketStore,
	getPasskeyStore,
	mcpClientPermissionStore
} from '../../adapters/index.js';
import { ApplicationConfig } from '../../configs/application.js';
import { refreshLifetimePolicy } from '../../configs/liveTime.js';
import { ISSUER } from '../../configs/env.js';
import { ADMIN_BUCKET_ID } from '../consts.js';
import { ADMIN_MCP_CLIENT_ID, MCP_RESOURCE } from '../../mcp/consts.js';
import { listBlockedMcpAttempts } from '../../mcp/blocked_attempts.js';
import { passkeyState } from '../../passkeys/ways_in.js';
import {
	assertAuth,
	assertSuperAdmin,
	AdminError,
	adminErrorBody,
	resolveAdmin
} from '../auth/rbac.js';
import { recordAdminAudit } from '../audit/record.js';
import {
	isLoopbackRedirect,
	parseClientIdentifierUrl
} from '../../client_metadata_document/identifier.js';
import { fetchClientDocument } from '../../client_metadata_document/fetch.js';
import { validateClientDocument } from '../../client_metadata_document/validate.js';
import {
	InspectMcpClientBody,
	PermitMcpClientBody,
	UpdateMcpClientBody
} from './schema.js';

/*
 * Which client identities may reach the administrative MCP plane.
 *
 * Super-administrator only, and withheld from the agent surface entirely — an agent granting another
 * agent administrative access is a privilege-escalation path with no legitimate use a human could not
 * perform. `lib/mcp/catalogue.ts` names all four routes as exclusions with that reason.
 *
 * The list is empty on a new install and after an upgrade that changes nothing, which is what makes
 * "no deployment gains a new way in" true by construction rather than by a migration nobody runs.
 */

/*
 * The words an administrator reads before granting authority to a loopback-only client, and the words
 * the route answers with when they have not. One string, deliberately: the console renders this as the
 * acknowledgement it asks them to accept, so what they agreed to and what the route enforced cannot be
 * two different statements.
 */
export const LOOPBACK_ACKNOWLEDGEMENT =
	'This client offers only loopback redirect targets. Its document proves control of a domain, but it cannot prove which program on a machine will receive the authorization code — so anyone able to run a process on an administrator’s computer could receive it instead. Permit it only if you accept that.';

function validateValue(kind: 'identifier' | 'host', value: string): string {
	if (kind === 'identifier') {
		const parsed = parseClientIdentifierUrl(value);
		if (!parsed.ok) {
			throw new AdminError(
				400,
				'an identifier must be an https URL with a path component, no dot segments, no fragment and no embedded credentials'
			);
		}
		/*
		 * Kept as written, not as parsed. Draft -02 §3 compares client identifier URLs as simple strings, and a
		 * parsed URL lowercases the host and drops a default port, so an entry stored that way could never match
		 * an identifier a client presents spelled any other way.
		 */
		return value;
	}

	/*
	 * A bare host, checked by what it must NOT contain rather than by a hostname pattern — a pattern
	 * would have to encode the whole of IDN and would refuse something legitimate before it refused
	 * anything dangerous.
	 */
	if (/[/:@\s]/.test(value) || !value.includes('.')) {
		throw new AdminError(
			400,
			'a host entry must be a bare hostname, with no scheme, port or path'
		);
	}
	return value.toLowerCase();
}

/*
 * Whether granting this entry needs the operator to accept the loopback risk.
 *
 * Retrieving the document is what makes the question answerable, and a document that cannot be
 * retrieved is refused rather than permitted on trust: an entry whose risk profile is unknown is one
 * nobody can be said to have accepted.
 *
 * A host-wide entry is not resolved this way. There is no single document behind it, so the honest
 * answer is that the risk is unknown for every identifier it will ever cover — the acknowledgement is
 * therefore always required.
 */
interface InspectedIdentity {
	readonly loopbackOnly: boolean;
	readonly clientName: string | null;
	readonly redirectUrisCount: number | null;
}

function stripControlChars(input: string): string {
	let out = '';
	for (let i = 0; i < input.length; i++) {
		const code = input.charCodeAt(i);
		if (code >= 0x20 && code !== 0x7f) out += input[i];
	}
	return out;
}

function sanitizeClientName(raw: unknown): string | null {
	if (typeof raw !== 'string') return null;
	// Strip ASCII control characters and cap display length so an untrusted metadata document cannot abuse the UI.
	const cleaned = stripControlChars(raw).trim();
	if (!cleaned) return null;
	return cleaned.length > 120 ? cleaned.slice(0, 120) : cleaned;
}

async function inspectIdentity(
	kind: 'identifier' | 'host',
	value: string
): Promise<InspectedIdentity> {
	if (kind === 'host') {
		return { loopbackOnly: true, clientName: null, redirectUrisCount: null };
	}

	/*
	 * Retrieved through the fetch and validation layers directly rather than through
	 * `resolveClientDocument`, which is gated on the capability that lets *unauthenticated* clients
	 * cause an outbound request. That gate is about who may make this server fetch a URL, and the
	 * answer for an authenticated super administrator establishing facts before granting administrative
	 * authority is plainly yes. The SSRF guards are the same either way — they live in the fetch layer,
	 * not in the gate.
	 *
	 * A permission may therefore be granted while the capability is off. That is deliberate: the entry
	 * is a standing decision, inert until document identifiers are accepted at all, exactly as the
	 * reserved client's place in the administrators' bucket is inert until the MCP surface is switched on.
	 */
	const retrieved = await fetchClientDocument(value);
	if (!retrieved.ok) {
		throw new AdminError(
			400,
			`could not retrieve the client description document at that identifier (${retrieved.reason})`
		);
	}

	const validated = validateClientDocument(retrieved.body, value);
	if (!validated.ok) {
		throw new AdminError(
			400,
			`the document at that identifier is not a valid client description (${validated.reason})`
		);
	}

	const redirectUris = validated.metadata.redirectUris;
	const validUris = Array.isArray(redirectUris) ? redirectUris : [];
	const loopbackOnly =
		validUris.length === 0 ||
		validUris.every(
			(uri) => typeof uri === 'string' && isLoopbackRedirect(uri)
		);
	return {
		loopbackOnly,
		clientName: sanitizeClientName(
			validated.metadata.clientName ?? validated.metadata.client_name
		),
		redirectUrisCount: validUris.length
	};
}

export const mcpClientRoutes = new Elysia({ name: 'admin-mcp-clients' })
	.use(resolveAdmin)
	.onError(({ error, set }) => {
		if (error instanceof AdminError) {
			set.status = error.status;
			return adminErrorBody(error);
		}
	})
	/*
	 * Readiness and canonical connection details for every signed-in administrator (specs/146).
	 * Deliberately exposes no allowlist entries and no blocked attempts — those remain super-admin only.
	 */
	.get('/admin/api/mcp/connect', async ({ admin }) => {
		const ctx = assertAuth(admin);
		const adminBucket = await getBucketStore().find(ADMIN_BUCKET_ID);
		const passkeyRequired = adminBucket?.consolePasskeyRequired === true;
		let callerHasPasskey = false;
		if (adminBucket) {
			const passkeys = await getPasskeyStore().listOf(
				ADMIN_BUCKET_ID,
				ctx.userId
			);
			callerHasPasskey = passkeys.some(
				(passkey) => passkeyState(passkey, adminBucket) === 'works'
			);
		}
		const policy = refreshLifetimePolicy();
		return {
			mcpEnabled: ApplicationConfig['mcp.enabled'],
			clientDocumentsEnabled:
				ApplicationConfig['clientIdMetadataDocument.enabled'],
			mcpEndpoint: MCP_RESOURCE,
			issuer: ISSUER.replace(/\/$/, ''),
			reservedClientId: ADMIN_MCP_CLIENT_ID,
			passkeyRequired,
			callerHasPasskey,
			canManage: ctx.superAdmin,
			sessionLifetime: {
				idleTtlSeconds: policy.idleTtlSeconds,
				maxTtlSeconds: policy.maxTtlSeconds
			}
		};
	})
	.get('/admin/api/mcp/clients', async ({ admin }) => {
		const ctx = assertAuth(admin);
		assertSuperAdmin(ctx);
		return mcpClientPermissionStore.list();
	})
	.get('/admin/api/mcp/blocked-attempts', async ({ admin }) => {
		const ctx = assertAuth(admin);
		assertSuperAdmin(ctx);
		return listBlockedMcpAttempts();
	})
	/*
	 * Pre-submit inspection of a candidate client identity (specs/146): lets the console surface the
	 * server's authoritative loopback warning before submission without weakening POST's 409 interlock.
	 */
	.post(
		'/admin/api/mcp/clients/inspect',
		async ({ admin, body }) => {
			const ctx = assertAuth(admin);
			assertSuperAdmin(ctx);

			const value = validateValue(body.kind, body.value);
			const alreadyPermitted = Boolean(
				await mcpClientPermissionStore.find(value)
			);
			const inspected = await inspectIdentity(body.kind, value);
			return {
				kind: body.kind,
				value,
				alreadyPermitted,
				loopbackOnly: inspected.loopbackOnly,
				acknowledgementText: inspected.loopbackOnly
					? LOOPBACK_ACKNOWLEDGEMENT
					: null,
				clientName: inspected.clientName,
				redirectUrisCount: inspected.redirectUrisCount
			};
		},
		{ body: InspectMcpClientBody }
	)
	.post(
		'/admin/api/mcp/clients',
		async ({ admin, body, set }) => {
			const ctx = assertAuth(admin);
			assertSuperAdmin(ctx);

			const value = validateValue(body.kind, body.value);
			if (await mcpClientPermissionStore.find(value)) {
				throw new AdminError(409, 'that identity is already permitted');
			}

			const { loopbackOnly } = await inspectIdentity(body.kind, value);
			if (loopbackOnly && body.acknowledgeLoopbackRisk !== true) {
				throw new AdminError(409, LOOPBACK_ACKNOWLEDGEMENT, {
					acknowledgementRequired: true
				});
			}

			await recordAdminAudit(ctx, 'mcp.client.permit', value, {
				attributes: Object.keys(body)
			});

			const entry = await mcpClientPermissionStore.create({
				_id: value,
				kind: body.kind,
				requireKeyProof: body.requireKeyProof,
				loopbackAcknowledged: loopbackOnly,
				...(loopbackOnly ? { acknowledgedBy: ctx.userId } : {})
			});
			set.status = 201;
			return entry;
		},
		{ body: PermitMcpClientBody }
	)
	.patch(
		'/admin/api/mcp/clients/:entryId',
		async ({ admin, params, body }) => {
			const ctx = assertAuth(admin);
			assertSuperAdmin(ctx);

			const entryId = decodeURIComponent(params.entryId);
			if (!(await mcpClientPermissionStore.find(entryId))) {
				throw new AdminError(404, 'no such permitted identity');
			}

			await recordAdminAudit(ctx, 'mcp.client.update', entryId, {
				attributes: Object.keys(body)
			});

			return mcpClientPermissionStore.update(entryId, body);
		},
		{ body: UpdateMcpClientBody }
	)
	.delete('/admin/api/mcp/clients/:entryId', async ({ admin, params, set }) => {
		const ctx = assertAuth(admin);
		assertSuperAdmin(ctx);

		const entryId = decodeURIComponent(params.entryId);
		if (!(await mcpClientPermissionStore.find(entryId))) {
			throw new AdminError(404, 'no such permitted identity');
		}

		await recordAdminAudit(ctx, 'mcp.client.withdraw', entryId, {});

		await mcpClientPermissionStore.destroy(entryId);
		set.status = 204;
		return null;
	});
