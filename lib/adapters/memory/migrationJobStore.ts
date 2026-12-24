import type {
	MigrationJobPatch,
	MigrationJobRecord,
	MigrationJobStoreInstance
} from '../types.js';

const RUNNABLE_STATUSES = new Set([
	'planned',
	'failed',
	'completed_with_errors'
]);

export class MigrationJobStore implements MigrationJobStoreInstance {
	private records = new Map<string, MigrationJobRecord>();

	async create(record: MigrationJobRecord): Promise<void> {
		this.records.set(record._id, { ...record });
	}

	async findById(
		bucketId: string,
		jobId: string
	): Promise<MigrationJobRecord | null> {
		const record = this.records.get(jobId);
		if (!record || record.bucketId !== bucketId) return null;
		return { ...record };
	}

	async listByBucket(
		bucketId: string,
		limit = 50
	): Promise<MigrationJobRecord[]> {
		return [...this.records.values()]
			.filter((r) => r.bucketId === bucketId)
			.sort((a, b) => b.updatedAt.getTime() - a.updatedAt.getTime())
			.slice(0, limit)
			.map((r) => ({ ...r }));
	}

	async update(
		bucketId: string,
		jobId: string,
		patch: MigrationJobPatch
	): Promise<MigrationJobRecord | null> {
		const existing = this.records.get(jobId);
		if (!existing || existing.bucketId !== bucketId) return null;
		const next: MigrationJobRecord = {
			...existing,
			...patch,
			updatedAt: patch.updatedAt ?? new Date()
		};
		for (const key of Object.keys(patch) as Array<keyof MigrationJobPatch>) {
			if (patch[key] === undefined) {
				delete next[key];
			}
		}
		this.records.set(jobId, next);
		return { ...next };
	}

	async tryAcquireRunLock(
		bucketId: string,
		jobId: string,
		now: Date
	): Promise<boolean> {
		const existing = this.records.get(jobId);
		if (
			!existing ||
			existing.bucketId !== bucketId ||
			!RUNNABLE_STATUSES.has(existing.status)
		) {
			return false;
		}
		this.records.set(jobId, {
			...existing,
			status: 'running',
			updatedAt: now
		});
		return true;
	}

	async delete(bucketId: string, jobId: string): Promise<boolean> {
		const existing = this.records.get(jobId);
		if (!existing || existing.bucketId !== bucketId) return false;
		return this.records.delete(jobId);
	}

	async deleteForBucket(bucketId: string): Promise<number> {
		let deleted = 0;
		for (const [id, record] of this.records) {
			if (record.bucketId === bucketId) {
				this.records.delete(id);
				deleted += 1;
			}
		}
		return deleted;
	}

	async listAllWithStagedPackage(): Promise<
		Array<{ _id: string; stagedPackage: string }>
	> {
		const found: Array<{ _id: string; stagedPackage: string }> = [];
		for (const record of this.records.values()) {
			if (
				typeof record.stagedPackage === 'string' &&
				record.stagedPackage !== ''
			) {
				found.push({ _id: record._id, stagedPackage: record.stagedPackage });
			}
		}
		return found;
	}

	/* Used exclusively by the in-memory sealing pass to compare-and-set raw stored bytes. */
	sealRaw(id: string, observed: string, next: string): boolean {
		const existing = this.records.get(id);
		if (!existing || existing.stagedPackage !== observed) return false;
		this.records.set(id, { ...existing, stagedPackage: next });
		return true;
	}
}
