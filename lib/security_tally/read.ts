import { getBucketStore } from '../adapters/index.js';
import type { UserBucket } from '../adapters/types.js';
import type { AdminContext } from '../admin/auth/rbac.js';
import { bucketCan } from '../admin/auth/can.js';
import { ADMIN_BUCKET_ID, reservedOf } from '../admin/consts.js';
import { addressLookupStatus } from '../address_lookup/status.js';
import { attackReportsStatus } from '../attack_reports/status.js';
import { listStatus } from '../attacker_list/state.js';
import { ApplicationConfig } from '../configs/application.js';
import epochTime from '../helpers/epoch_time.js';
import { networkFactsStatus } from '../network_facts/state.js';
import { now } from '../telemetry/clock.js';
import {
	flushSecurityTallies,
	securityDayOf,
	securityTalliesStore
} from './counters.js';
import {
	addCounters,
	INSTANCE_SECURITY_SCOPE,
	localAttacksOf,
	zeroCounters,
	type SecurityCounters
} from './types.js';

export type SecurityWindow = 7 | 30;

export interface SecurityDayPoint {
	day: string;
	localAttacks: number;
	listedAttempts: number;
	listedStepUp: number;
	listedRefused: number;
	networkTor: number;
	networkVpn: number;
	networkHosting: number;
	proxyFactsRefused: number;
	proxyFactsReauth: number;
	newSignInAlerts: number;
	notMeClicks: number;
	adaptiveCounted: number;
	adaptiveChallenged: number;
	adaptivePassed: number;
	adaptiveFailed: number;
}

export interface ProjectSecurityRow {
	projectId: string;
	name: string;
	reserved: 'administrators' | 'default' | null;
	passwordGuessingMode: 'nothing' | 'count' | 'step_up' | 'refuse';
	adaptiveMfaMode: 'off' | 'count' | 'step_up';
	totals: SecurityCounters;
}

export interface SecurityNudge {
	id: string;
	severity: 'info' | 'warning';
	kind:
		| 'observation_with_hits'
		| 'adaptive_observation_with_hits'
		| 'layer_off'
		| 'layer_unhealthy'
		| 'caller_address_unconfigured';
	message: string;
	projectId: string | null;
	target: 'project_sign_in' | 'settings_integrations' | 'settings_signin_abuse';
	count: number | null;
}

export interface FoxTrustLayerStatus {
	attackReports: {
		enabled: boolean;
		offBecause?: 'setting' | 'no-datastore';
		lastDeliveredAt: string | null;
	};
	attackerList: {
		enabled: boolean;
		state: 'off' | 'not-yet' | 'current' | 'out-of-date' | 'unknown-format';
		builtAt: string | null;
		entries: number | null;
		projectsCounting: number;
		projectsSteppingUp: number;
		projectsRefusing: number;
	};
	networkFacts: {
		enabled: boolean;
		state: 'off' | 'not-yet' | 'current' | 'stale';
		builtAt: string | null;
		ageSeconds: number | null;
		ranges: number | null;
	};
	addressLookup: {
		enabled: boolean;
		state:
			'off' | 'key-unreadable' | 'on' | 'stopped' | 'reporting-off' | 'waiting';
		usedToday: number | null;
		limitToday: number | null;
		nextTryAfter: string | null;
	};
}

export interface SecurityOverviewResponse {
	days: SecurityWindow;
	from: string;
	to: string;
	scope: 'instance' | 'teams';
	totals: SecurityCounters;
	instanceAttacks: SecurityCounters | null;
	daily: SecurityDayPoint[];
	projects: ProjectSecurityRow[];
	foxtrust: FoxTrustLayerStatus | null;
	callerAddressSource: string | null;
	nudges: SecurityNudge[];
}

export interface ProjectSecurityResponse {
	projectId: string;
	name: string;
	days: SecurityWindow;
	from: string;
	to: string;
	passwordGuessingMode: 'nothing' | 'count' | 'step_up' | 'refuse';
	adaptiveMfaMode: 'off' | 'count' | 'step_up';
	refuseAvailable: boolean;
	totals: SecurityCounters;
	daily: SecurityDayPoint[];
	nudges: SecurityNudge[];
}

const DAY_MS = 24 * 60 * 60 * 1000;

function windowDays(days: SecurityWindow, at: Date): string[] {
	const result: string[] = [];
	const baseMs = at.getTime();
	for (let offset = days - 1; offset >= 0; offset -= 1) {
		result.push(securityDayOf(new Date(baseMs - offset * DAY_MS)));
	}
	return result;
}

function zeroDayPoint(day: string): SecurityDayPoint {
	return {
		day,
		localAttacks: 0,
		listedAttempts: 0,
		listedStepUp: 0,
		listedRefused: 0,
		networkTor: 0,
		networkVpn: 0,
		networkHosting: 0,
		proxyFactsRefused: 0,
		proxyFactsReauth: 0,
		newSignInAlerts: 0,
		notMeClicks: 0,
		adaptiveCounted: 0,
		adaptiveChallenged: 0,
		adaptivePassed: 0,
		adaptiveFailed: 0
	};
}

function addToDayPoint(
	point: SecurityDayPoint,
	source: SecurityCounters
): void {
	point.localAttacks += localAttacksOf(source);
	point.listedAttempts += source.listedAttempts;
	point.listedStepUp += source.listedStepUp;
	point.listedRefused += source.listedRefused;
	point.networkTor += source.networkTor;
	point.networkVpn += source.networkVpn;
	point.networkHosting += source.networkHosting;
	point.proxyFactsRefused += source.proxyFactsRefused;
	point.proxyFactsReauth += source.proxyFactsReauth;
	point.newSignInAlerts += source.newSignInAlerts;
	point.notMeClicks += source.notMeClicks;
	point.adaptiveCounted += source.adaptiveCounted;
	point.adaptiveChallenged += source.adaptiveChallenged;
	point.adaptivePassed += source.adaptivePassed;
	point.adaptiveFailed += source.adaptiveFailed;
}

function modeOf(
	bucket: UserBucket
): 'nothing' | 'count' | 'step_up' | 'refuse' {
	return bucket.passwordGuessing?.mode ?? 'count';
}

function adaptiveModeOf(bucket: UserBucket): 'off' | 'count' | 'step_up' {
	return bucket.adaptiveMfa?.mode ?? 'off';
}

function rowWeight(row: ProjectSecurityRow): number {
	return (
		localAttacksOf(row.totals) +
		row.totals.listedAttempts +
		row.totals.networkTor +
		row.totals.networkVpn +
		row.totals.networkHosting +
		row.totals.proxyFactsRefused +
		row.totals.proxyFactsReauth
	);
}

async function loadScopeBuckets(
	scope: string,
	daySet: ReadonlySet<string>,
	nowSeconds: number
): Promise<Map<string, SecurityCounters>> {
	const records = await securityTalliesStore().findByIndexed('scope', scope);
	const byDay = new Map<string, SecurityCounters>();
	for (const record of records) {
		if (!daySet.has(record.day) || record.exp <= nowSeconds) continue;
		let dayTotals = byDay.get(record.day);
		if (!dayTotals) {
			dayTotals = zeroCounters();
			byDay.set(record.day, dayTotals);
		}
		addCounters(dayTotals, record);
	}
	return byDay;
}

function observationNudgesFor(
	bucket: UserBucket,
	totals: SecurityCounters
): SecurityNudge[] {
	const found: SecurityNudge[] = [];
	if (modeOf(bucket) === 'count' && totals.listedAttempts > 0) {
		found.push({
			id: `count-mode:${bucket._id}`,
			severity: 'info',
			kind: 'observation_with_hits',
			message: `${bucket.name} is in observation mode and recorded ${String(totals.listedAttempts)} password sign-in${totals.listedAttempts === 1 ? '' : 's'} from addresses on FoxTrust's attacker list.`,
			projectId: bucket._id,
			target: 'project_sign_in',
			count: totals.listedAttempts
		});
	}
	if (adaptiveModeOf(bucket) === 'count' && totals.adaptiveCounted > 0) {
		found.push({
			id: `adaptive-count-mode:${bucket._id}`,
			severity: 'info',
			kind: 'adaptive_observation_with_hits',
			message: `${bucket.name} is observing Adaptive MFA and saw ${String(totals.adaptiveCounted)} sign-in${totals.adaptiveCounted === 1 ? '' : 's'} that would have been challenged.`,
			projectId: bucket._id,
			target: 'project_sign_in',
			count: totals.adaptiveCounted
		});
	}
	return found;
}

async function foxTrustStatusOf(
	buckets: readonly UserBucket[],
	at: Date
): Promise<FoxTrustLayerStatus> {
	const atMs = at.getTime();
	const [reports, lookup] = await Promise.all([
		attackReportsStatus(),
		addressLookupStatus(at)
	]);
	const list = listStatus(atMs);
	const facts = networkFactsStatus(atMs);
	const using = buckets.filter((bucket) => modeOf(bucket) !== 'nothing');
	const usedToday =
		lookup.today &&
		lookup.today.limit !== null &&
		lookup.today.remaining !== null
			? lookup.today.limit - lookup.today.remaining
			: null;
	return {
		attackReports: {
			enabled: reports.enabled,
			...(reports.offBecause === undefined
				? {}
				: { offBecause: reports.offBecause }),
			lastDeliveredAt: reports.lastDeliveredAt
		},
		attackerList: {
			enabled: list.enabled,
			state: list.state,
			builtAt: list.held?.builtAt ?? null,
			entries: list.held?.entries ?? null,
			projectsCounting: using.length,
			projectsSteppingUp: using.filter((bucket) => modeOf(bucket) === 'step_up')
				.length,
			projectsRefusing: using.filter((bucket) => modeOf(bucket) === 'refuse')
				.length
		},
		networkFacts: {
			enabled: facts.enabled,
			state: facts.state,
			builtAt: facts.held?.builtAt ?? null,
			ageSeconds: facts.held?.ageSeconds ?? null,
			ranges: facts.held?.ranges ?? null
		},
		addressLookup: {
			enabled: lookup.setting,
			state: lookup.state,
			usedToday,
			limitToday: lookup.today?.limit ?? null,
			nextTryAfter: lookup.registration.nextTryAfter
		}
	};
}

function instanceNudgesOf(
	foxtrust: FoxTrustLayerStatus,
	callerAddressSource: string,
	totals: SecurityCounters
): SecurityNudge[] {
	const nudges: SecurityNudge[] = [];
	if (!foxtrust.attackReports.enabled) {
		nudges.push({
			id: 'layer-off:attackReports',
			severity: 'info',
			kind: 'layer_off',
			message:
				'FoxTrust attack reporting is off; attacker-list protection is disabled with it.',
			projectId: null,
			target: 'settings_integrations',
			count: null
		});
	}
	if (!foxtrust.attackerList.enabled && foxtrust.attackReports.enabled) {
		nudges.push({
			id: 'layer-off:attackerList',
			severity: 'info',
			kind: 'layer_off',
			message: "FoxTrust's attacker list is turned off.",
			projectId: null,
			target: 'settings_integrations',
			count: null
		});
	} else if (
		foxtrust.attackerList.state === 'out-of-date' ||
		foxtrust.attackerList.state === 'unknown-format'
	) {
		nudges.push({
			id: 'layer-unhealthy:attackerList',
			severity: 'warning',
			kind: 'layer_unhealthy',
			message:
				"FoxTrust's attacker list is out of date or unreadable, so nobody is being refused.",
			projectId: null,
			target: 'settings_integrations',
			count: null
		});
	}
	if (!foxtrust.networkFacts.enabled) {
		nudges.push({
			id: 'layer-off:networkFacts',
			severity: 'info',
			kind: 'layer_off',
			message:
				'FoxTrust network facts are turned off; Tor, VPN, hosting, and country attribution are disabled.',
			projectId: null,
			target: 'settings_integrations',
			count: null
		});
	} else if (foxtrust.networkFacts.state === 'stale') {
		nudges.push({
			id: 'layer-unhealthy:networkFacts',
			severity: 'warning',
			kind: 'layer_unhealthy',
			message:
				'FoxTrust network facts are more than 26 hours old; proxy paths with network-facts conditions are closed until refreshed.',
			projectId: null,
			target: 'settings_integrations',
			count: null
		});
	}
	if (
		foxtrust.addressLookup.state === 'stopped' ||
		foxtrust.addressLookup.state === 'key-unreadable'
	) {
		nudges.push({
			id: 'layer-unhealthy:addressLookup',
			severity: 'warning',
			kind: 'layer_unhealthy',
			message:
				'FoxTrust address owner and location lookups need attention in Settings.',
			projectId: null,
			target: 'settings_integrations',
			count: null
		});
	}
	const localAttacks = localAttacksOf(totals);
	const foxtrustHits =
		totals.listedAttempts +
		totals.networkTor +
		totals.networkVpn +
		totals.networkHosting;
	if (
		callerAddressSource === 'direct' &&
		localAttacks > 0 &&
		foxtrustHits === 0
	) {
		nudges.push({
			id: 'caller-address-direct',
			severity: 'info',
			kind: 'caller_address_unconfigured',
			message:
				'Local attacks were detected while caller address source is set to direct. If this server sits behind a reverse proxy, configure Caller address so FoxTrust sees real client addresses.',
			projectId: null,
			target: 'settings_signin_abuse',
			count: localAttacks
		});
	}
	return nudges;
}

export async function readSecurityOverview(
	admin: AdminContext,
	days: SecurityWindow
): Promise<SecurityOverviewResponse> {
	await flushSecurityTallies();
	const at = now();
	const nowSeconds = epochTime();
	const dayList = windowDays(days, at);
	const daySet = new Set(dayList);
	const dailyByDay = new Map(dayList.map((day) => [day, zeroDayPoint(day)]));
	const allBuckets = await getBucketStore().list();
	const visibleBuckets = admin.superAdmin
		? allBuckets
		: allBuckets.filter(
				(bucket) =>
					bucket._id !== ADMIN_BUCKET_ID && bucketCan(admin, bucket).read
			);

	const totals = zeroCounters();
	const projects: ProjectSecurityRow[] = [];
	const nudges: SecurityNudge[] = [];

	for (const bucket of visibleBuckets) {
		const byDay = await loadScopeBuckets(bucket._id, daySet, nowSeconds);
		const projectTotals = zeroCounters();
		for (const [day, dayCounters] of byDay) {
			addCounters(projectTotals, dayCounters);
			addCounters(totals, dayCounters);
			const point = dailyByDay.get(day);
			if (point) addToDayPoint(point, dayCounters);
		}
		projects.push({
			projectId: bucket._id,
			name: bucket.name,
			reserved: reservedOf(bucket._id),
			passwordGuessingMode: modeOf(bucket),
			adaptiveMfaMode: adaptiveModeOf(bucket),
			totals: projectTotals
		});
		nudges.push(...observationNudgesFor(bucket, projectTotals));
	}

	projects.sort(
		(a, b) => rowWeight(b) - rowWeight(a) || a.name.localeCompare(b.name)
	);

	let instanceAttacks: SecurityCounters | null = null;
	let foxtrust: FoxTrustLayerStatus | null = null;
	let callerAddressSource: string | null = null;
	if (admin.superAdmin) {
		instanceAttacks = zeroCounters();
		const byDay = await loadScopeBuckets(
			INSTANCE_SECURITY_SCOPE,
			daySet,
			nowSeconds
		);
		for (const [day, dayCounters] of byDay) {
			addCounters(instanceAttacks, dayCounters);
			addCounters(totals, dayCounters);
			const point = dailyByDay.get(day);
			if (point) addToDayPoint(point, dayCounters);
		}
		foxtrust = await foxTrustStatusOf(allBuckets, at);
		callerAddressSource = ApplicationConfig['clientAddress.source'];
		nudges.push(...instanceNudgesOf(foxtrust, callerAddressSource, totals));
	}

	return {
		days,
		from: dayList[0] ?? securityDayOf(at),
		to: dayList[dayList.length - 1] ?? securityDayOf(at),
		scope: admin.superAdmin ? 'instance' : 'teams',
		totals,
		instanceAttacks,
		daily: dayList.map((day) => dailyByDay.get(day) ?? zeroDayPoint(day)),
		projects,
		foxtrust,
		callerAddressSource,
		nudges
	};
}

export async function readProjectSecurity(
	bucket: UserBucket,
	days: SecurityWindow
): Promise<ProjectSecurityResponse> {
	await flushSecurityTallies();
	const at = now();
	const nowSeconds = epochTime();
	const dayList = windowDays(days, at);
	const daySet = new Set(dayList);
	const dailyByDay = new Map(dayList.map((day) => [day, zeroDayPoint(day)]));
	const byDay = await loadScopeBuckets(bucket._id, daySet, nowSeconds);
	const totals = zeroCounters();
	for (const [day, dayCounters] of byDay) {
		addCounters(totals, dayCounters);
		const point = dailyByDay.get(day);
		if (point) addToDayPoint(point, dayCounters);
	}
	return {
		projectId: bucket._id,
		name: bucket.name,
		days,
		from: dayList[0] ?? securityDayOf(at),
		to: dayList[dayList.length - 1] ?? securityDayOf(at),
		passwordGuessingMode: modeOf(bucket),
		adaptiveMfaMode: adaptiveModeOf(bucket),
		refuseAvailable: bucket._id !== ADMIN_BUCKET_ID,
		totals,
		daily: dayList.map((day) => dailyByDay.get(day) ?? zeroDayPoint(day)),
		nudges: observationNudgesFor(bucket, totals)
	};
}
