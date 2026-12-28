import { dropPendingScope, securityTalliesStore } from './counters.js';

/*
 * Removes all daily security tallies belonging to a permanently deleted project (specs/154).
 * Pending in-memory keys are dropped first so a concurrent flush cannot recreate a deleted scope.
 */
export async function forgetProjectSecurityTallies(
	bucketId: string
): Promise<void> {
	dropPendingScope(bucketId);
	const store = securityTalliesStore();
	const records = await store.findByIndexed('scope', bucketId);
	for (const record of records) {
		await store.destroy(`${record.scope}:${record.day}:${record.processId}`);
	}
}
