import { Type as t, type Static } from '@sinclair/typebox';

/*
 * One process's cumulative non-PII defensive counters for one scope (a project id or '*') and one UTC day
 * (specs/154), keyed `${scope}:${day}:${processId}`.
 *
 * Each process writes absolute totals to a record of its own, so a flush is one upsert and concurrent processes
 * never race on a counter. `processId` is stored on the payload solely so `forgetProjectSecurityTallies` can
 * reconstruct the exact record id when deleting a project through `findByIndexed('scope', bucketId)` across all
 * storage backends.
 */
export const INSTANCE_SECURITY_SCOPE = '*';
export const SECURITY_TALLY_KEEP_SECONDS = 31 * 24 * 60 * 60;
export const SECURITY_TALLY_MAX_SCOPES_PER_DAY = 10_000;

export const SECURITY_COUNTER_KEYS = [
	'signinFailures',
	'clientAuthFailures',
	'adminCredentialFailures',
	'mailRequests',
	'flood',
	'probe',
	'listedAttempts',
	'listedRightPassword',
	'listedRefused',
	'networkTor',
	'networkVpn',
	'networkHosting',
	'proxyFactsRefused',
	'proxyFactsReauth',
	'newSignInAlerts',
	'notMeClicks',
	'listedStepUp',
	'adaptiveCounted',
	'adaptiveChallenged',
	'adaptivePassed',
	'adaptiveFailed',
	'adaptiveEmailOtpSent',
	'adaptiveSignalAttackerList',
	'adaptiveSignalTor',
	'adaptiveSignalVpn',
	'adaptiveSignalHosting',
	'adaptiveSignalCountry',
	'adaptiveSignalNewCountry',
	'adaptiveSignalNewDevice'
] as const;

export type SecurityCounterKey = (typeof SECURITY_COUNTER_KEYS)[number];
export type SecurityCounters = Record<SecurityCounterKey, number>;

export const SecurityCountersSchema = t.Object(
	{
		signinFailures: t.Integer({ minimum: 0 }),
		clientAuthFailures: t.Integer({ minimum: 0 }),
		adminCredentialFailures: t.Integer({ minimum: 0 }),
		mailRequests: t.Integer({ minimum: 0 }),
		flood: t.Integer({ minimum: 0 }),
		probe: t.Integer({ minimum: 0 }),
		listedAttempts: t.Integer({ minimum: 0 }),
		listedRightPassword: t.Integer({ minimum: 0 }),
		listedRefused: t.Integer({ minimum: 0 }),
		networkTor: t.Integer({ minimum: 0 }),
		networkVpn: t.Integer({ minimum: 0 }),
		networkHosting: t.Integer({ minimum: 0 }),
		proxyFactsRefused: t.Integer({ minimum: 0 }),
		proxyFactsReauth: t.Integer({ minimum: 0 }),
		newSignInAlerts: t.Integer({ minimum: 0 }),
		notMeClicks: t.Integer({ minimum: 0 }),
		listedStepUp: t.Integer({ minimum: 0 }),
		adaptiveCounted: t.Integer({ minimum: 0 }),
		adaptiveChallenged: t.Integer({ minimum: 0 }),
		adaptivePassed: t.Integer({ minimum: 0 }),
		adaptiveFailed: t.Integer({ minimum: 0 }),
		adaptiveEmailOtpSent: t.Integer({ minimum: 0 }),
		adaptiveSignalAttackerList: t.Integer({ minimum: 0 }),
		adaptiveSignalTor: t.Integer({ minimum: 0 }),
		adaptiveSignalVpn: t.Integer({ minimum: 0 }),
		adaptiveSignalHosting: t.Integer({ minimum: 0 }),
		adaptiveSignalCountry: t.Integer({ minimum: 0 }),
		adaptiveSignalNewCountry: t.Integer({ minimum: 0 }),
		adaptiveSignalNewDevice: t.Integer({ minimum: 0 })
	},
	{ additionalProperties: false }
);

export const SecurityTallyPayload = t.Object(
	{
		scope: t.String(),
		day: t.String(),
		processId: t.String(),
		signinFailures: t.Integer({ minimum: 0 }),
		clientAuthFailures: t.Integer({ minimum: 0 }),
		adminCredentialFailures: t.Integer({ minimum: 0 }),
		mailRequests: t.Integer({ minimum: 0 }),
		flood: t.Integer({ minimum: 0 }),
		probe: t.Integer({ minimum: 0 }),
		listedAttempts: t.Integer({ minimum: 0 }),
		listedRightPassword: t.Integer({ minimum: 0 }),
		listedRefused: t.Integer({ minimum: 0 }),
		networkTor: t.Integer({ minimum: 0 }),
		networkVpn: t.Integer({ minimum: 0 }),
		networkHosting: t.Integer({ minimum: 0 }),
		proxyFactsRefused: t.Integer({ minimum: 0 }),
		proxyFactsReauth: t.Integer({ minimum: 0 }),
		newSignInAlerts: t.Integer({ minimum: 0 }),
		notMeClicks: t.Integer({ minimum: 0 }),
		/* Optional on stored Stage 1 records; zero-defaulted on read (specs/155). */
		listedStepUp: t.Optional(t.Integer({ minimum: 0 })),
		adaptiveCounted: t.Optional(t.Integer({ minimum: 0 })),
		adaptiveChallenged: t.Optional(t.Integer({ minimum: 0 })),
		adaptivePassed: t.Optional(t.Integer({ minimum: 0 })),
		adaptiveFailed: t.Optional(t.Integer({ minimum: 0 })),
		adaptiveEmailOtpSent: t.Optional(t.Integer({ minimum: 0 })),
		adaptiveSignalAttackerList: t.Optional(t.Integer({ minimum: 0 })),
		adaptiveSignalTor: t.Optional(t.Integer({ minimum: 0 })),
		adaptiveSignalVpn: t.Optional(t.Integer({ minimum: 0 })),
		adaptiveSignalHosting: t.Optional(t.Integer({ minimum: 0 })),
		adaptiveSignalCountry: t.Optional(t.Integer({ minimum: 0 })),
		adaptiveSignalNewCountry: t.Optional(t.Integer({ minimum: 0 })),
		adaptiveSignalNewDevice: t.Optional(t.Integer({ minimum: 0 })),
		/* Mirrors the adapter's expiry (epoch seconds), which TestAdapter.upsert asserts against the TTL. */
		exp: t.Number()
	},
	{ additionalProperties: false }
);

export type SecurityTallyPayload = Static<typeof SecurityTallyPayload>;

export function zeroCounters(): SecurityCounters {
	return {
		signinFailures: 0,
		clientAuthFailures: 0,
		adminCredentialFailures: 0,
		mailRequests: 0,
		flood: 0,
		probe: 0,
		listedAttempts: 0,
		listedRightPassword: 0,
		listedRefused: 0,
		networkTor: 0,
		networkVpn: 0,
		networkHosting: 0,
		proxyFactsRefused: 0,
		proxyFactsReauth: 0,
		newSignInAlerts: 0,
		notMeClicks: 0,
		listedStepUp: 0,
		adaptiveCounted: 0,
		adaptiveChallenged: 0,
		adaptivePassed: 0,
		adaptiveFailed: 0,
		adaptiveEmailOtpSent: 0,
		adaptiveSignalAttackerList: 0,
		adaptiveSignalTor: 0,
		adaptiveSignalVpn: 0,
		adaptiveSignalHosting: 0,
		adaptiveSignalCountry: 0,
		adaptiveSignalNewCountry: 0,
		adaptiveSignalNewDevice: 0
	};
}

export function addCounters(
	target: SecurityCounters,
	source: Partial<Pick<SecurityCounters, SecurityCounterKey>>
): void {
	for (const key of SECURITY_COUNTER_KEYS) {
		target[key] += source[key] ?? 0;
	}
}

export function localAttacksOf(counters: SecurityCounters): number {
	return (
		counters.signinFailures +
		counters.clientAuthFailures +
		counters.adminCredentialFailures +
		counters.mailRequests +
		counters.flood +
		counters.probe
	);
}
