import { getPersonActivityStore } from '../adapters/index.js';
import type { AdaptiveMfaPolicy, UserBucket } from '../adapters/types.js';
import {
	formatAddress,
	inAnyRange,
	isPublic,
	parseAddress,
	parseRanges,
	type Address
} from '../behind_proxy/net.js';
import { listedCandidate } from '../attacker_list/at_sign_in.js';
import { isExempt, listDecision } from '../attacker_list/decision.js';
import { recentFailures } from '../attacker_list/local_failures.js';
import { listInEffect } from '../attacker_list/state.js';
import { CLOUDFLARE_RANGES } from '../consts/cloudflare_ranges.js';
import { isTrustedProxy } from '../helpers/caller_address.js';
import { factsForCaller } from '../network_facts/lookup.js';
import { deviceOf } from '../person_activity/device.js';
import { isSignedIn } from '../sign_in_alerts/judge.js';
import { now } from '../telemetry/clock.js';
import type { AdaptiveSignal } from './types.js';

/*
 * Pure, transparent, fact-based Adaptive MFA risk evaluator (specs/155).
 *
 * - Never computes or stores an opaque numeric risk score (GDPR Art. 22 line).
 * - Unconditionally excludes federated sign-ins and full phishing-resistant passkeys.
 * - Fails open on unavailable/stale FoxTrust feeds and skips unattributed/proxy/edge addresses.
 * - Compares unfamiliar country/device only when both sides have comparable 90-day history.
 */

export const DEFAULT_ADAPTIVE_POLICY: AdaptiveMfaPolicy = {
	mode: 'off',
	fallback: 'email_otp',
	signals: {}
};

export function policyOf(
	bucket: Pick<UserBucket, 'adaptiveMfa'>
): AdaptiveMfaPolicy {
	return bucket.adaptiveMfa ?? DEFAULT_ADAPTIVE_POLICY;
}

export type AdaptiveDecision =
	| { action: 'none'; signals: [] }
	| { action: 'count'; signals: AdaptiveSignal[] }
	| { action: 'step_up'; signals: AdaptiveSignal[]; attackerListHit: boolean };

export interface EvaluateAdaptiveInput {
	bucket: Pick<UserBucket, '_id' | 'adaptiveMfa' | 'passwordGuessing'>;
	accountId: string;
	/* Explicit caller address or raw Request. */
	request?: Request;
	callerAddress?: string | null;
	userAgent?: string | null;
	/* Unconditional exclusions: upstream federated sign-in or full phishing-resistant passkey. */
	federated?: boolean;
	phishingResistant?: boolean;
	/* Set to true when evaluating an existing weak SSO session (no attacker-list password door hit). */
	fromSsoSession?: boolean;
}

const CLOUDFLARE = parseRanges(CLOUDFLARE_RANGES);

function validCandidateAddress(raw: string | null | undefined): Address | null {
	if (!raw) return null;
	if (isTrustedProxy(raw)) return null;
	const parsed = parseAddress(raw);
	if (!parsed || !isPublic(parsed) || inAnyRange(parsed, CLOUDFLARE)) {
		return null;
	}
	return parsed;
}

export async function evaluateAdaptiveMfa(
	input: EvaluateAdaptiveInput
): Promise<AdaptiveDecision> {
	if (input.federated === true || input.phishingResistant === true) {
		return { action: 'none', signals: [] };
	}

	const policy = policyOf(input.bucket);
	const listMode = input.bucket.passwordGuessing?.mode ?? 'count';
	const listEnforces = listMode === 'step_up';
	const policyActive = policy.mode === 'count' || policy.mode === 'step_up';

	if (!policyActive && !listEnforces) {
		return { action: 'none', signals: [] };
	}

	const atDate = now();
	const atMs = atDate.getTime();

	const candidate = input.request
		? listedCandidate(input.request)
		: validCandidateAddress(input.callerAddress);

	if (
		candidate &&
		isExempt(candidate, input.bucket.passwordGuessing?.exempt, atMs)
	) {
		return { action: 'none', signals: [] };
	}

	const policySignals: AdaptiveSignal[] = [];
	let attackerListHit = false;

	if (listEnforces && candidate && !input.fromSsoSession) {
		const list = listInEffect(atMs);
		if (list) {
			const decision = listDecision({
				inEffect: true,
				mode: 'step_up',
				entry: list.matcher.lookup(candidate),
				exempt: false,
				recentFailures: recentFailures(candidate, atMs),
				nowSeconds: Math.floor(atMs / 1000)
			});
			if (decision === 'step_up') {
				attackerListHit = true;
			}
		}
	}

	const facts =
		candidate && policyActive
			? factsForCaller(formatAddress(candidate))
			: { known: false as const };

	if (policyActive && facts.known) {
		if (policy.signals.tor === true && facts.categories.includes('tor')) {
			policySignals.push('tor');
		}
		if (policy.signals.vpn === true && facts.categories.includes('vpn')) {
			policySignals.push('vpn');
		}
		if (
			policy.signals.hosting === true &&
			facts.categories.includes('hosting')
		) {
			policySignals.push('hosting');
		}
		const countryRule = policy.signals.countries;
		if (countryRule && facts.country !== null) {
			const listed = countryRule.codes.includes(facts.country);
			if (
				(countryRule.rule === 'only' && !listed) ||
				(countryRule.rule === 'not' && listed)
			) {
				policySignals.push('country');
			}
		}
	}

	const currentCountry =
		policyActive && policy.signals.newCountry === true && facts.known
			? facts.country
			: null;
	const currentUa =
		input.userAgent ?? input.request?.headers.get('user-agent') ?? null;
	const currentDevice =
		policyActive && policy.signals.newDevice === true
			? deviceOf(currentUa)
			: undefined;

	if (currentCountry !== null || currentDevice !== undefined) {
		const page = await getPersonActivityStore().listForPerson(
			input.bucket._id,
			input.accountId,
			{ kind: 'signIn', outcome: 'let_in', now: atDate, limit: 200 }
		);
		const earlier = page.rows.filter((row) => isSignedIn(row));
		if (currentCountry !== null) {
			const knownCountries = earlier
				.map((row) => row.facts?.country)
				.filter((code): code is string => typeof code === 'string');
			if (
				knownCountries.length > 0 &&
				!knownCountries.includes(currentCountry)
			) {
				policySignals.push('new_country');
			}
		}
		if (currentDevice !== undefined) {
			const currentKey = `${currentDevice.browser}/${currentDevice.system}`;
			const knownDevices = earlier
				.map((row) =>
					row.device ? `${row.device.browser}/${row.device.system}` : undefined
				)
				.filter((key): key is string => key !== undefined);
			if (knownDevices.length > 0 && !knownDevices.includes(currentKey)) {
				policySignals.push('new_device');
			}
		}
	}

	const allSignals: AdaptiveSignal[] = [];
	if (attackerListHit) allSignals.push('attacker_list');
	for (const signal of policySignals) {
		if (!allSignals.includes(signal)) allSignals.push(signal);
	}

	if (allSignals.length === 0) {
		return { action: 'none', signals: [] };
	}

	if (attackerListHit || policy.mode === 'step_up') {
		return { action: 'step_up', signals: allSignals, attackerListHit };
	}

	return { action: 'count', signals: policySignals };
}
