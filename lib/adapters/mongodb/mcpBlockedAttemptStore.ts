import { db } from './db.js';
import { STORE_AREAS } from '../../consts/storage_inventory.js';
import { documentOf } from '../documents.js';
import {
	McpBlockedAttempt,
	type BlockedMcpAttemptReason,
	type McpBlockedAttemptStoreInstance
} from '../types.js';

export class McpBlockedAttemptStore implements McpBlockedAttemptStoreInstance {
	private collection = db.collection<McpBlockedAttempt>(
		STORE_AREAS.mcpBlockedAttempts
	);

	async record(entry: {
		_id: string;
		reason: BlockedMcpAttemptReason;
		clientId?: string;
		permittable: boolean;
		now: Date;
		expiresAt: Date;
		maxEntries: number;
	}): Promise<void> {
		await this.clearExpired(entry.now);

		await this.collection.updateOne(
			{ _id: entry._id },
			{
				$inc: { count: 1 },
				$set: {
					lastSeenAt: entry.now,
					expiresAt: entry.expiresAt,
					permittable: entry.permittable,
					...(entry.clientId !== undefined ? { clientId: entry.clientId } : {})
				},
				$setOnInsert: {
					reason: entry.reason,
					firstSeenAt: entry.now
				}
			},
			{ upsert: true }
		);

		const overflow = await this.collection
			.find({}, { projection: { _id: 1 } })
			.sort({ lastSeenAt: -1 })
			.skip(entry.maxEntries)
			.toArray();
		if (overflow.length > 0) {
			await this.collection.deleteMany({
				_id: { $in: overflow.map((doc) => doc._id) }
			});
		}
	}

	async listRecent(now: Date, limit: number): Promise<McpBlockedAttempt[]> {
		const found = await this.collection
			.find({ expiresAt: { $gt: now } })
			.sort({ lastSeenAt: -1 })
			.limit(limit)
			.toArray();
		return found.map((entry) =>
			documentOf(STORE_AREAS.mcpBlockedAttempts, McpBlockedAttempt, entry)
		);
	}

	async clearExpired(now: Date): Promise<void> {
		await this.collection.deleteMany({ expiresAt: { $lte: now } });
	}
}
