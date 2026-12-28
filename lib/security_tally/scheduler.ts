import { flushSecurityTallies } from './counters.js';

export const SECURITY_TALLY_FLUSH_MS = 60_000;

let timer: ReturnType<typeof setInterval> | null = null;
let drainInstalled = false;

/*
 * Flush pending non-PII daily security counters on SIGTERM/SIGINT within two seconds, matching
 * lib/person_activity/flush.ts so graceful restarts do not drop the current minute's counts.
 */
function installShutdownDrain(): void {
	if (drainInstalled) return;
	drainInstalled = true;
	for (const signal of ['SIGTERM', 'SIGINT'] as const) {
		process.once(signal, () => {
			void Promise.race([
				flushSecurityTallies(),
				new Promise<void>((resolve) => {
					setTimeout(resolve, 2000).unref();
				})
			]);
		});
	}
}

export function startSecurityTallies(): void {
	if (timer) return;
	timer = setInterval(() => {
		void flushSecurityTallies();
	}, SECURITY_TALLY_FLUSH_MS);
	timer.unref();
	installShutdownDrain();
}
