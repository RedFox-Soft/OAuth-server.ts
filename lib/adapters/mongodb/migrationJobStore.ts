import { db } from './db.js';
import { STORE_AREAS } from '../../consts/storage_inventory.js';
import { documentOf } from '../documents.js';
import {
	MigrationJobRecord,
	type MigrationJobPatch,
	type MigrationJobStoreInstance
} from '../types.js';

export class MigrationJobStore implements MigrationJobStoreInstance {
	private collection = db.collection<MigrationJobRecord>(
		STORE_AREAS.migrationJobs
	);

	async create(record: MigrationJobRecord): Promise<void> {
		await this.collection.insertOne({ ...record });
	}

	async findById(
		bucketId: string,
		jobId: string
	): Promise<MigrationJobRecord | null> {
		const found = await this.collection.findOne({ _id: jobId, bucketId });
		return found
			? documentOf(STORE_AREAS.migrationJobs, MigrationJobRecord, found)
			: null;
	}

	async listByBucket(
		bucketId: string,
		limit = 50
	): Promise<MigrationJobRecord[]> {
		const found = await this.collection
			.find({ bucketId })
			.sort({ updatedAt: -1 })
			.limit(limit)
			.toArray();
		return found.map((entry) =>
			documentOf(STORE_AREAS.migrationJobs, MigrationJobRecord, entry)
		);
	}

	async update(
		bucketId: string,
		jobId: string,
		patch: MigrationJobPatch
	): Promise<MigrationJobRecord | null> {
		const setDoc: Record<string, unknown> = {
			updatedAt: patch.updatedAt ?? new Date()
		};
		const unsetDoc: Record<string, ''> = {};
		for (const [key, rawValue] of Object.entries(patch)) {
			if (key === 'updatedAt') continue;
			const value: unknown = rawValue;
			if (value === undefined) unsetDoc[key] = '';
			else setDoc[key] = value;
		}
		const updateOp: Record<string, unknown> = { $set: setDoc };
		if (Object.keys(unsetDoc).length > 0) updateOp.$unset = unsetDoc;

		const updated = await this.collection.findOneAndUpdate(
			{ _id: jobId, bucketId },
			updateOp,
			{ returnDocument: 'after' }
		);
		return updated
			? documentOf(STORE_AREAS.migrationJobs, MigrationJobRecord, updated)
			: null;
	}

	async tryAcquireRunLock(
		bucketId: string,
		jobId: string,
		now: Date
	): Promise<boolean> {
		const res = await this.collection.updateOne(
			{
				_id: jobId,
				bucketId,
				status: { $in: ['planned', 'failed', 'completed_with_errors'] }
			},
			{ $set: { status: 'running', updatedAt: now } }
		);
		return res.modifiedCount === 1;
	}

	async delete(bucketId: string, jobId: string): Promise<boolean> {
		const res = await this.collection.deleteOne({ _id: jobId, bucketId });
		return res.deletedCount === 1;
	}

	async deleteForBucket(bucketId: string): Promise<number> {
		const res = await this.collection.deleteMany({ bucketId });
		return res.deletedCount;
	}
}
