import fs from 'node:fs/promises';
import path from 'node:path';

import { MigrationError } from './errors.js';
import type { CheckpointState } from './types.js';

const JOB_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;

export function assertValidJobId(jobId: string): string {
	if (!JOB_ID_PATTERN.test(jobId) || jobId === '.' || jobId === '..') {
		throw new MigrationError(
			'validation_error',
			`invalid jobId "${jobId}" (must match ^[A-Za-z0-9._-]{1,64}$)`,
			2
		);
	}
	return jobId;
}

export interface CheckpointStore {
	load(jobId: string): Promise<CheckpointState | null>;
	save(state: CheckpointState): Promise<void>;
	clear(jobId: string): Promise<void>;
}

/*
 * File-backed checkpoint store for CLI runs (specs/149). Writes a sibling temp file with owner-only
 * permissions (0600) and atomically renames it into place so a crash never leaves half-written JSON.
 * Spec 152 swaps in a database-backed MigrationJob implementation behind this same interface.
 */
export class FileCheckpointStore implements CheckpointStore {
	constructor(readonly directory: string) {}

	private filePath(jobId: string): string {
		return path.join(this.directory, `${assertValidJobId(jobId)}.json`);
	}

	async load(jobId: string): Promise<CheckpointState | null> {
		const target = this.filePath(jobId);
		try {
			const raw = await fs.readFile(target, 'utf8');
			return JSON.parse(raw) as CheckpointState;
		} catch (error) {
			if (
				error &&
				typeof error === 'object' &&
				'code' in error &&
				error.code === 'ENOENT'
			) {
				return null;
			}
			throw new MigrationError(
				'io_error',
				`failed to read checkpoint for job ${jobId}`,
				1
			);
		}
	}

	async save(state: CheckpointState): Promise<void> {
		const target = this.filePath(state.jobId);
		const tmp = `${target}.tmp`;
		await fs.mkdir(this.directory, { recursive: true, mode: 0o700 });
		const handle = await fs.open(tmp, 'w', 0o600);
		try {
			await handle.writeFile(JSON.stringify(state, null, 2), 'utf8');
		} finally {
			await handle.close();
		}
		await fs.rename(tmp, target);
	}

	async clear(jobId: string): Promise<void> {
		const target = this.filePath(jobId);
		try {
			await fs.unlink(target);
		} catch (error) {
			if (
				error &&
				typeof error === 'object' &&
				'code' in error &&
				error.code === 'ENOENT'
			) {
				return;
			}
			throw new MigrationError(
				'io_error',
				`failed to remove checkpoint for job ${jobId}`,
				1
			);
		}
	}
}

/* In-memory CheckpointStore for hermetic tests. */
export class MemoryCheckpointStore implements CheckpointStore {
	private readonly states = new Map<string, CheckpointState>();

	load(jobId: string): Promise<CheckpointState | null> {
		assertValidJobId(jobId);
		const found = this.states.get(jobId);
		return Promise.resolve(found ? structuredClone(found) : null);
	}

	save(state: CheckpointState): Promise<void> {
		assertValidJobId(state.jobId);
		this.states.set(state.jobId, structuredClone(state));
		return Promise.resolve();
	}

	clear(jobId: string): Promise<void> {
		assertValidJobId(jobId);
		this.states.delete(jobId);
		return Promise.resolve();
	}
}
