import crypto from 'crypto';

import { checkedAdapter } from '../adapters/index.js';
import type { AdaptiveSignal } from '../adaptive_mfa/types.js';
import type { ListOutcome } from '../attacker_list/counters.js';
import type { AttackTypeName } from '../consts/attack_report_fields.js';
import type { NetworkCategory } from '../consts/network_facts.js';
import epochTime from '../helpers/epoch_time.js';
import { now } from '../telemetry/clock.js';
import {
	INSTANCE_SECURITY_SCOPE,
	SECURITY_TALLY_KEEP_SECONDS,
	SECURITY_TALLY_MAX_SCOPES_PER_DAY,
	SecurityTallyPayload,
	zeroCounters,
	type SecurityCounters
} from './types.js';

/*
 * Process-local daily non-PII security counters (specs/154).
 *
 * Every recorder on the request path is synchronous, O(1), bounded and never throws: a burst of attacks or
 * credential-stuffing traffic must never turn security monitoring into a storage-amplification vector. Each
 * process flushes its absolute totals to its own `${scope}:${day}:${processId}` record, so concurrent processes
 * never race and retries never double-count.
 */

const ATTACK_FIELD: Readonly<Record<AttackTypeName, keyof SecurityCounters>> = {
	signin_failures: 'signinFailures',
	client_auth_failures: 'clientAuthFailures',
	admin_credential_failures: 'adminCredentialFailures',
	mail_requests: 'mailRequests',
	flood: 'flood',
	probe: 'probe'
};

const NETWORK_FIELD: Readonly<Record<NetworkCategory, keyof SecurityCounters>> =
	{
		tor: 'networkTor',
		vpn: 'networkVpn',
		hosting: 'networkHosting'
	};

const ADAPTIVE_SIGNAL_FIELD: Readonly<
	Record<AdaptiveSignal, keyof SecurityCounters>
> = {
	attacker_list: 'adaptiveSignalAttackerList',
	tor: 'adaptiveSignalTor',
	vpn: 'adaptiveSignalVpn',
	hosting: 'adaptiveSignalHosting',
	country: 'adaptiveSignalCountry',
	new_country: 'adaptiveSignalNewCountry',
	new_device: 'adaptiveSignalNewDevice'
};

const processId = crypto.randomUUID();

const totals = new Map<string, SecurityCounters>();
const scopesByDay = new Map<string, Set<string>>();
const dirty = new Set<string>();

export function securityTalliesStore() {
	return checkedAdapter('SecurityTally', SecurityTallyPayload);
}

export const securityDayOf = (at: Date): string =>
	at.toISOString().slice(0, 10);

function entryFor(
	scope: string
): { key: string; entry: SecurityCounters } | null {
	const day = securityDayOf(now());
	const key = `${scope}:${day}`;
	const existing = totals.get(key);
	if (existing) return { key, entry: existing };
	let dayScopes = scopesByDay.get(day);
	if (!dayScopes) {
		dayScopes = new Set();
		scopesByDay.set(day, dayScopes);
	}
	if (dayScopes.size >= SECURITY_TALLY_MAX_SCOPES_PER_DAY) return null;
	dayScopes.add(scope);
	const created = zeroCounters();
	totals.set(key, created);
	return { key, entry: created };
}

function splitKey(key: string): { scope: string; day: string } {
	const separator = key.lastIndexOf(':');
	return {
		scope: key.slice(0, separator),
		day: key.slice(separator + 1)
	};
}

export function noteSecurityAttack(
	type: AttackTypeName,
	bucketId?: string
): void {
	try {
		const scope =
			bucketId && bucketId.length > 0 ? bucketId : INSTANCE_SECURITY_SCOPE;
		const slot = entryFor(scope);
		if (!slot) return;
		slot.entry[ATTACK_FIELD[type]] += 1;
		dirty.add(slot.key);
	} catch {
		// Counting is never a reason for a request to fail.
	}
}

export function noteSecurityListed(
	bucketId: string,
	outcome: ListOutcome
): void {
	try {
		const slot = entryFor(bucketId);
		if (!slot) return;
		if (outcome === 'attempt') {
			slot.entry.listedAttempts += 1;
		} else if (outcome === 'rightPassword') {
			slot.entry.listedRightPassword += 1;
		} else {
			slot.entry.listedAttempts += 1;
			slot.entry.listedRefused += 1;
		}
		dirty.add(slot.key);
	} catch {
		// Counting is never a reason for a request to fail.
	}
}

export function noteSecurityNetwork(
	bucketId: string,
	categories: readonly NetworkCategory[],
	outcome?: 'proxy_refused' | 'proxy_reauth'
): void {
	try {
		if (categories.length === 0 && outcome === undefined) return;
		const slot = entryFor(bucketId);
		if (!slot) return;
		for (const category of categories) {
			slot.entry[NETWORK_FIELD[category]] += 1;
		}
		if (outcome === 'proxy_refused') slot.entry.proxyFactsRefused += 1;
		else if (outcome === 'proxy_reauth') slot.entry.proxyFactsReauth += 1;
		dirty.add(slot.key);
	} catch {
		// Counting is never a reason for a request to fail.
	}
}

export function noteSecurityAlert(
	bucketId: string,
	kind: 'new_sign_in_alert' | 'not_me_click'
): void {
	try {
		const slot = entryFor(bucketId);
		if (!slot) return;
		if (kind === 'new_sign_in_alert') slot.entry.newSignInAlerts += 1;
		else slot.entry.notMeClicks += 1;
		dirty.add(slot.key);
	} catch {
		// Counting is never a reason for a request to fail.
	}
}

export function noteSecurityAdaptiveCounted(
	bucketId: string,
	signals: readonly AdaptiveSignal[]
): void {
	try {
		if (signals.length === 0) return;
		const slot = entryFor(bucketId);
		if (!slot) return;
		slot.entry.adaptiveCounted += 1;
		for (const signal of signals) {
			slot.entry[ADAPTIVE_SIGNAL_FIELD[signal]] += 1;
		}
		dirty.add(slot.key);
	} catch {
		// Counting is never a reason for a sign-in to fail.
	}
}

export function noteSecurityAdaptiveChallenged(
	bucketId: string,
	signals: readonly AdaptiveSignal[]
): void {
	try {
		if (signals.length === 0) return;
		const slot = entryFor(bucketId);
		if (!slot) return;
		slot.entry.adaptiveChallenged += 1;
		if (signals.includes('attacker_list')) {
			slot.entry.listedStepUp += 1;
		}
		for (const signal of signals) {
			slot.entry[ADAPTIVE_SIGNAL_FIELD[signal]] += 1;
		}
		dirty.add(slot.key);
	} catch {
		// Counting is never a reason for a sign-in to fail.
	}
}

export function noteSecurityAdaptiveOutcome(
	bucketId: string,
	outcome: 'passed' | 'failed'
): void {
	try {
		const slot = entryFor(bucketId);
		if (!slot) return;
		if (outcome === 'passed') slot.entry.adaptivePassed += 1;
		else slot.entry.adaptiveFailed += 1;
		dirty.add(slot.key);
	} catch {
		// Counting is never a reason for a sign-in to fail.
	}
}

export function noteSecurityAdaptiveEmailOtp(bucketId: string): void {
	try {
		const slot = entryFor(bucketId);
		if (!slot) return;
		slot.entry.adaptiveEmailOtpSent += 1;
		dirty.add(slot.key);
	} catch {
		// Counting is never a reason for a sign-in to fail.
	}
}

let flushing: Promise<void> = Promise.resolve();

async function flushOnce(): Promise<void> {
	const today = securityDayOf(now());
	for (const key of [...dirty]) {
		const entry = totals.get(key);
		dirty.delete(key);
		if (!entry) continue;
		const { scope, day } = splitKey(key);
		try {
			await securityTalliesStore().upsert(
				`${key}:${processId}`,
				{
					scope,
					day,
					processId,
					...entry,
					exp: epochTime() + SECURITY_TALLY_KEEP_SECONDS
				},
				SECURITY_TALLY_KEEP_SECONDS
			);
		} catch {
			// Re-mark dirty so the next tick writes the same absolute totals again.
			dirty.add(key);
			continue;
		}
		if (day < today) {
			totals.delete(key);
			const dayScopes = scopesByDay.get(day);
			if (dayScopes) {
				dayScopes.delete(scope);
				if (dayScopes.size === 0) scopesByDay.delete(day);
			}
		}
	}
}

/* One flush at a time so concurrent callers do not overlap writes for the same keys. */
export function flushSecurityTallies(): Promise<void> {
	const run = () => flushOnce();
	flushing = flushing.then(run, run);
	return flushing;
}

export function dropPendingScope(scope: string): void {
	const prefix = `${scope}:`;
	for (const key of [...totals.keys()]) {
		if (!key.startsWith(prefix)) continue;
		const { day } = splitKey(key);
		totals.delete(key);
		dirty.delete(key);
		const dayScopes = scopesByDay.get(day);
		if (dayScopes) {
			dayScopes.delete(scope);
			if (dayScopes.size === 0) scopesByDay.delete(day);
		}
	}
}

/* Test-only: clear in-memory totals between spec files. */
export function resetSecurityTalliesForTests(): void {
	totals.clear();
	scopesByDay.clear();
	dirty.clear();
}
