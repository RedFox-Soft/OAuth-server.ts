import { sql } from './db.js';
import { docOf } from './json.js';
import { STORE_AREAS } from '../../consts/storage_inventory.js';
import { documentOf } from '../documents.js';
import {
	MigrationJobRecord,
	type MigrationJobPatch,
	type MigrationJobStoreInstance
} from '../types.js';

export class MigrationJobStore implements MigrationJobStoreInstance {
	private area: string = STORE_AREAS.migrationJobs;

	async create(record: MigrationJobRecord): Promise<void> {
		const handle = sql();
		await handle`
			INSERT INTO ${handle(this.area)} (id, doc)
			VALUES (${record._id}, ${record})
		`;
	}

	async findById(
		bucketId: string,
		jobId: string
	): Promise<MigrationJobRecord | null> {
		const handle = sql();
		const rows = await handle`
			SELECT doc FROM ${handle(this.area)}
			WHERE id = ${jobId} AND doc->>'bucketId' = ${bucketId}
			LIMIT 1
		`;
		if (rows.length === 0) return null;
		return this.recordOf(rows[0]);
	}

	async listByBucket(
		bucketId: string,
		limit = 50
	): Promise<MigrationJobRecord[]> {
		const handle = sql();
		const rows = await handle`
			SELECT doc FROM ${handle(this.area)}
			WHERE doc->>'bucketId' = ${bucketId}
			ORDER BY (doc->>'updatedAt') DESC
			LIMIT ${limit}
		`;
		return rows
			.map((row: unknown) => this.recordOf(row))
			.filter(
				(entry: MigrationJobRecord | null): entry is MigrationJobRecord =>
					entry !== null
			);
	}

	async update(
		bucketId: string,
		jobId: string,
		patch: MigrationJobPatch
	): Promise<MigrationJobRecord | null> {
		const existing = await this.findById(bucketId, jobId);
		if (!existing) return null;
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
		const handle = sql();
		const rows = await handle`
			UPDATE ${handle(this.area)}
			SET doc = ${next}
			WHERE id = ${jobId} AND doc->>'bucketId' = ${bucketId}
			RETURNING doc
		`;
		if (rows.length === 0) return null;
		return this.recordOf(rows[0]);
	}

	async tryAcquireRunLock(
		bucketId: string,
		jobId: string,
		now: Date
	): Promise<boolean> {
		const handle = sql();
		const rows = await handle`
			UPDATE ${handle(this.area)}
			SET doc = jsonb_set(
				jsonb_set(doc, '{status}', '"running"'::jsonb),
				'{updatedAt}',
				to_jsonb(${now.toISOString()}::text)
			)
			WHERE id = ${jobId}
				AND doc->>'bucketId' = ${bucketId}
				AND (doc->>'status') IN ('planned', 'failed', 'completed_with_errors')
			RETURNING id
		`;
		return rows.length === 1;
	}

	async delete(bucketId: string, jobId: string): Promise<boolean> {
		const handle = sql();
		const rows = await handle`
			DELETE FROM ${handle(this.area)}
			WHERE id = ${jobId} AND doc->>'bucketId' = ${bucketId}
			RETURNING id
		`;
		return rows.length === 1;
	}

	async deleteForBucket(bucketId: string): Promise<number> {
		const handle = sql();
		const rows = await handle`
			DELETE FROM ${handle(this.area)}
			WHERE doc->>'bucketId' = ${bucketId}
			RETURNING id
		`;
		return rows.length;
	}

	private recordOf(row: unknown): MigrationJobRecord | null {
		const doc = docOf(row);
		return doc === undefined
			? null
			: documentOf(this.area, MigrationJobRecord, doc);
	}
}
