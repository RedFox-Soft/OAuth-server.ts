import type { AdaptiveSignal } from './types.js';

/*
 * Closed-union plain-language explanations for Adaptive MFA signals (specs/155).
 * Never interpolates IP addresses, ASN details, or internal threat-feed names.
 */
export const ADAPTIVE_SIGNAL_LABELS: Readonly<Record<AdaptiveSignal, string>> =
	{
		attacker_list: 'an address flagged for suspicious password attempts',
		tor: 'a privacy network (Tor)',
		vpn: 'a commercial VPN network',
		hosting: 'a hosting or cloud network',
		country: 'an unusual country under this project’s location rules',
		new_country: 'a country you have not signed in from recently',
		new_device: 'a browser or device you have not signed in from recently'
	};

export const ADAPTIVE_SIGNAL_SHORT_LABELS: Readonly<
	Record<AdaptiveSignal, string>
> = {
	attacker_list: 'Listed address',
	tor: 'Tor network',
	vpn: 'Commercial VPN',
	hosting: 'Hosting / cloud',
	country: 'Country rule',
	new_country: 'New country',
	new_device: 'New device'
};

export function describeSignals(signals: readonly AdaptiveSignal[]): string[] {
	const seen = new Set<AdaptiveSignal>();
	const labels: string[] = [];
	for (const signal of signals) {
		if (seen.has(signal)) continue;
		seen.add(signal);
		labels.push(ADAPTIVE_SIGNAL_LABELS[signal]);
	}
	return labels;
}
