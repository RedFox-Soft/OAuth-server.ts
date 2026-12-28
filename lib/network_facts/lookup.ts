import type { Condition, NetworkFacts } from '../behind_proxy/conditions.js';
import { parseAddress } from '../behind_proxy/net.js';
import { now } from '../telemetry/clock.js';
import { factsAt } from './state.js';

/*
 * The network facts a check hands to the decision (specs/129 FR-016, FR-017): only for the address the check believed,
 * only when some condition asks for them, and as facts, never as the snapshot. No believed address, no facts: the
 * condition then fails as "From where" does today.
 */
export function factsForBelieved(
	address: string | null,
	conditions: readonly Condition[]
): NetworkFacts | undefined {
	if (address === null) return undefined;
	if (!conditions.some((c) => c.kind === 'network' && c.facts))
		return undefined;
	const parsed = parseAddress(address);
	if (!parsed) return undefined;
	return factsAt(parsed, now().getTime());
}

/*
 * Synchronous in-memory lookup for interactive OAuth/OIDC sign-in and Adaptive MFA (specs/155).
 * Always fails open (`{ known: false }`) when the feed is off, not yet loaded, stale, or unparseable.
 */
export function factsForCaller(address: string | null): NetworkFacts {
	if (address === null) return { known: false };
	const parsed = parseAddress(address);
	if (!parsed) return { known: false };
	return factsAt(parsed, now().getTime());
}
