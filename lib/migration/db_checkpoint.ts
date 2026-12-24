import { migrationJobStore } from '../adapters/index.js';
import type { CheckpointStore } from './checkpoint.js';
import type { CheckpointState } from './types.js';

/*
 * Persists Spec 149 apply checkpoints inside the target project's durable `migrationJobs` record
 * so interrupted console or MCP migrations resume cleanly across restarts without local disk files.
 */
export class DatabaseCheckpointStore implements CheckpointStore {
	constructor(
		private readonly bucketId: string,
		private readonly jobId: string
	) {}

	async load(jobId: string): Promise<CheckpointState | null> {
		if (jobId !== this.jobId) return null;
		const job = await migrationJobStore.findById(this.bucketId, this.jobId);
		if (!job?.checkpoint) return null;
		return job.checkpoint as unknown as CheckpointState;
	}

	async save(state: CheckpointState): Promise<void> {
		await migrationJobStore.update(this.bucketId, this.jobId, {
			checkpoint: state as unknown as Record<string, unknown>
		});
	}

	async clear(jobId: string): Promise<void> {
		if (jobId !== this.jobId) return;
		await migrationJobStore.update(this.bucketId, this.jobId, {
			checkpoint: undefined
		});
	}
}
