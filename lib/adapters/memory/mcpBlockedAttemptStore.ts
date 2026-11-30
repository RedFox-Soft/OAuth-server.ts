import type {
	BlockedMcpAttemptReason,
	McpBlockedAttempt,
	McpBlockedAttemptStoreInstance
} from '../types.js';

export class McpBlockedAttemptStore implements McpBlockedAttemptStoreInstance {
	private entries = new Map<string, McpBlockedAttempt>();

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

		const existing = this.entries.get(entry._id);
		if (existing && existing.expiresAt.getTime() > entry.now.getTime()) {
			this.entries.set(entry._id, {
				...existing,
				...(entry.clientId !== undefined ? { clientId: entry.clientId } : {}),
				permittable: entry.permittable,
				count: existing.count + 1,
				lastSeenAt: entry.now,
				expiresAt: entry.expiresAt
			});
		} else {
			this.entries.set(entry._id, {
				_id: entry._id,
				reason: entry.reason,
				...(entry.clientId !== undefined ? { clientId: entry.clientId } : {}),
				permittable: entry.permittable,
				count: 1,
				firstSeenAt: entry.now,
				lastSeenAt: entry.now,
				expiresAt: entry.expiresAt
			});
		}

		if (this.entries.size > entry.maxEntries) {
			const sorted = [...this.entries.values()].sort(
				(a, b) => a.lastSeenAt.getTime() - b.lastSeenAt.getTime()
			);
			const toRemove = sorted.length - entry.maxEntries;
			for (let i = 0; i < toRemove; i++) {
				this.entries.delete(sorted[i]._id);
			}
		}
	}

	async listRecent(now: Date, limit: number): Promise<McpBlockedAttempt[]> {
		const cutoff = now.getTime();
		return [...this.entries.values()]
			.filter((entry) => entry.expiresAt.getTime() > cutoff)
			.sort((a, b) => b.lastSeenAt.getTime() - a.lastSeenAt.getTime())
			.slice(0, limit);
	}

	async clearExpired(now: Date): Promise<void> {
		const cutoff = now.getTime();
		for (const [id, entry] of this.entries) {
			if (entry.expiresAt.getTime() <= cutoff) {
				this.entries.delete(id);
			}
		}
	}
}
