import crypto from 'node:crypto';

import {
	mcpBlockedAttemptStore,
	mcpClientPermissionStore
} from '../adapters/index.js';
import type { BlockedMcpAttemptReason } from '../adapters/types.js';
import { parseClientIdentifierUrl } from '../client_metadata_document/identifier.js';

export const MAX_CLIENT_ID_LENGTH = 512;
export const BLOCKED_ATTEMPT_TTL_SECONDS = 24 * 60 * 60;
export const BLOCKED_ATTEMPT_WINDOW_HOURS = 24;
export const BLOCKED_ATTEMPT_MAX_ENTRIES = 50;

export interface BlockedMcpAttemptView {
	id: string;
	reason: BlockedMcpAttemptReason;
	summary: string;
	remedy: string;
	clientId: string | null;
	permittable: boolean;
	alreadyPermitted: boolean;
	canPermit: boolean;
	count: number;
	firstSeenAt: string;
	lastSeenAt: string;
}

const REASON_COPY: Readonly<
	Record<BlockedMcpAttemptReason, { summary: string; remedy: string }>
> = {
	client_not_permitted: {
		summary: 'Client identity is not permitted to administer this instance.',
		remedy:
			'Permit this client identity below if you trust this agent host, or configure the agent to use admin-mcp.'
	},
	cimd_disabled: {
		summary:
			'Agent presented a URL client identity, but URL client documents are switched off.',
		remedy:
			'Enable URL client identity documents above, then permit this client identity.'
	},
	dcr_not_allowed: {
		summary:
			'A dynamically registered client attempted to administer this instance.',
		remedy:
			'Dynamic client registration cannot administer this instance. Use a URL-identified client host or the built-in admin-mcp client.'
	},
	key_proof_required: {
		summary:
			'This permitted client identity requires private_key_jwt proof, which the agent did not present.',
		remedy:
			'Configure the agent to authenticate with its published key, or relax key proof on its entry below.'
	},
	passkey_required: {
		summary:
			'An administrator tried to authorize or call the agent without a passkey sign-in.',
		remedy:
			'The Administrators project requires a passkey for console and agent access. Sign in with a passkey when connecting the agent.'
	},
	redirect_uri_mismatch: {
		summary:
			'The built-in admin-mcp client presented an unregistered redirect URI.',
		remedy:
			'Use a loopback /callback redirect URI with admin-mcp, or connect with a URL-identified client host instead.'
	}
};

function stripControlChars(input: string): string {
	let out = '';
	for (let i = 0; i < input.length; i++) {
		const code = input.charCodeAt(i);
		if (code >= 0x20 && code !== 0x7f) out += input[i];
	}
	return out;
}

export function sanitizeBlockedClientId(raw: unknown): {
	clientId?: string;
	permittable: boolean;
} {
	if (typeof raw !== 'string') return { permittable: false };
	// Strip ASCII control characters so unvalidated callers cannot inject control codes into storage or UI.
	const stripped = stripControlChars(raw).trim();
	if (!stripped) return { permittable: false };
	const truncated = stripped.length > MAX_CLIENT_ID_LENGTH;
	const clientId = truncated
		? stripped.slice(0, MAX_CLIENT_ID_LENGTH)
		: stripped;
	// Only an exact, unmodified valid HTTPS Client ID Metadata Document URL may offer a one-click Permit shortcut.
	const permittable =
		!truncated && clientId === raw && parseClientIdentifierUrl(clientId).ok;
	return { clientId, permittable };
}

function attemptKey(
	reason: BlockedMcpAttemptReason,
	clientId: string | undefined
): string {
	return crypto.hash('sha256', `${reason}\0${clientId ?? ''}`, 'hex');
}

/*
 * Records a refused administrative-MCP attempt without ever blocking, delaying, or altering the caller's
 * protocol refusal. Failures are swallowed quietly so diagnostic storage issues never turn an OAuth/MCP
 * refusal into a 500.
 */
export function noteBlockedMcpAttempt(
	reason: BlockedMcpAttemptReason,
	rawClientId?: unknown,
	now: Date = new Date()
): void {
	const { clientId, permittable } = sanitizeBlockedClientId(rawClientId);
	const expiresAt = new Date(
		now.getTime() + BLOCKED_ATTEMPT_TTL_SECONDS * 1000
	);
	void mcpBlockedAttemptStore
		.record({
			_id: attemptKey(reason, clientId),
			reason,
			...(clientId !== undefined ? { clientId } : {}),
			permittable,
			now,
			expiresAt,
			maxEntries: BLOCKED_ATTEMPT_MAX_ENTRIES
		})
		.catch(() => {});
}

/*
 * Direct awaitable helper for tests that need deterministic ordering without sleeping.
 */
export async function recordBlockedMcpAttemptNow(
	reason: BlockedMcpAttemptReason,
	rawClientId?: unknown,
	now: Date = new Date()
): Promise<void> {
	const { clientId, permittable } = sanitizeBlockedClientId(rawClientId);
	const expiresAt = new Date(
		now.getTime() + BLOCKED_ATTEMPT_TTL_SECONDS * 1000
	);
	await mcpBlockedAttemptStore.record({
		_id: attemptKey(reason, clientId),
		reason,
		...(clientId !== undefined ? { clientId } : {}),
		permittable,
		now,
		expiresAt,
		maxEntries: BLOCKED_ATTEMPT_MAX_ENTRIES
	});
}

export async function listBlockedMcpAttempts(now: Date = new Date()): Promise<{
	windowHours: number;
	maxEntries: number;
	attempts: BlockedMcpAttemptView[];
}> {
	const rows = await mcpBlockedAttemptStore.listRecent(
		now,
		BLOCKED_ATTEMPT_MAX_ENTRIES
	);
	const attempts = await Promise.all(
		rows.map(async (row): Promise<BlockedMcpAttemptView> => {
			const copy = REASON_COPY[row.reason];
			const alreadyPermitted =
				row.clientId !== undefined &&
				row.permittable &&
				(await mcpClientPermissionStore.findFor(row.clientId)) !== null;
			return {
				id: row._id,
				reason: row.reason,
				summary: copy.summary,
				remedy: copy.remedy,
				clientId: row.clientId ?? null,
				permittable: row.permittable,
				alreadyPermitted,
				canPermit:
					row.reason === 'client_not_permitted' &&
					row.permittable &&
					!alreadyPermitted,
				count: row.count,
				firstSeenAt: row.firstSeenAt.toISOString(),
				lastSeenAt: row.lastSeenAt.toISOString()
			};
		})
	);
	return {
		windowHours: BLOCKED_ATTEMPT_WINDOW_HOURS,
		maxEntries: BLOCKED_ATTEMPT_MAX_ENTRIES,
		attempts
	};
}
