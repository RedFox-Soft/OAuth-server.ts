import { sql } from './db.js';
import { docOf } from './json.js';
import { STORE_AREAS } from '../../consts/storage_inventory.js';
import { documentOf } from '../documents.js';
import {
	McpBlockedAttempt,
	type BlockedMcpAttemptReason,
	type McpBlockedAttemptStoreInstance
} from '../types.js';

export class McpBlockedAttemptStore implements McpBlockedAttemptStoreInstance {
	private area: string = STORE_AREAS.mcpBlockedAttempts;

	async record(entry: {
		_id: string;
		reason: BlockedMcpAttemptReason;
		clientId?: string;
		permittable: boolean;
		now: Date;
		expiresAt: Date;
		maxEntries: number;
	}): Promise<void> {
		const handle = sql();
		await this.clearExpired(entry.now);

		const initialDoc: McpBlockedAttempt = {
			_id: entry._id,
			reason: entry.reason,
			...(entry.clientId !== undefined ? { clientId: entry.clientId } : {}),
			permittable: entry.permittable,
			count: 1,
			firstSeenAt: entry.now,
			lastSeenAt: entry.now,
			expiresAt: entry.expiresAt
		};

		await handle`
			INSERT INTO ${handle(this.area)} (id, doc, expires_at)
			VALUES (${entry._id}, ${initialDoc}, ${entry.expiresAt})
			ON CONFLICT (id) DO UPDATE SET
				doc = jsonb_set(
					jsonb_set(
						jsonb_set(
							${handle(this.area)}.doc,
							'{count}',
							to_jsonb(COALESCE((${handle(this.area)}.doc->>'count')::int, 0) + 1)
						),
						'{lastSeenAt}',
						to_jsonb(${entry.now.toISOString()}::text)
					),
					'{expiresAt}',
					to_jsonb(${entry.expiresAt.toISOString()}::text)
				),
				expires_at = EXCLUDED.expires_at
		`;

		await handle`
			DELETE FROM ${handle(this.area)}
			WHERE id IN (
				SELECT id FROM ${handle(this.area)}
				ORDER BY (doc->>'lastSeenAt') DESC
				OFFSET ${entry.maxEntries}
			)
		`;
	}

	async listRecent(now: Date, limit: number): Promise<McpBlockedAttempt[]> {
		const handle = sql();
		const rows = await handle`
			SELECT doc FROM ${handle(this.area)}
			WHERE expires_at > ${now}
			ORDER BY (doc->>'lastSeenAt') DESC
			LIMIT ${limit}
		`;
		return rows
			.map((row: unknown) => this.attemptOf(row))
			.filter(
				(entry: McpBlockedAttempt | null): entry is McpBlockedAttempt =>
					entry !== null
			);
	}

	async clearExpired(now: Date): Promise<void> {
		const handle = sql();
		await handle`
			DELETE FROM ${handle(this.area)}
			WHERE expires_at <= ${now}
		`;
	}

	private attemptOf(row: unknown): McpBlockedAttempt | null {
		const doc = docOf(row);
		return doc === undefined
			? null
			: documentOf(this.area, McpBlockedAttempt, doc);
	}
}
