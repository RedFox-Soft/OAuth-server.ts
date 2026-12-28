import type { BucketCan } from './can.js';
import { bucketHref, type PageKey, type Route } from './routes.js';

/*
 * The contextual project sidebar navigation model, kept pure (no React, no fetches) so the sidebar,
 * Layout, route-highlighting checks and unit tests share one declaration.
 *
 * Every key is strictly kebab-case (`[a-z-]+`) so `console-menu-<key>` matches the SSR menu check
 * in test/admin/console_frame.spec.ts.
 */
export type ProjectNavKey =
	| 'overview'
	| 'applications'
	| 'apis'
	| 'users'
	| 'groups'
	| 'sign-in'
	| 'identity-providers'
	| 'provisioning'
	| 'connected-services'
	| 'outside-servers'
	| 'activity'
	| 'keys'
	| 'settings'
	| 'guide';

export type ProjectNavGroupId = 'build' | 'people' | 'integrations' | 'project';

export interface ProjectNavItem {
	readonly key: ProjectNavKey;
	readonly segment?: string;
	readonly label: string;
}

export interface ProjectNavGroup {
	readonly id: ProjectNavGroupId;
	readonly label: string;
	readonly items: readonly ProjectNavItem[];
}

export const PROJECT_OVERVIEW_ITEM: ProjectNavItem = {
	key: 'overview',
	label: 'Overview'
};

export const PROJECT_GUIDE_ITEM: ProjectNavItem = {
	key: 'guide',
	segment: 'guide',
	label: 'What do you need?'
};

export const PROJECT_NAV_GROUPS: readonly ProjectNavGroup[] = [
	{
		id: 'build',
		label: 'Build',
		items: [
			{ key: 'applications', segment: 'applications', label: 'Applications' },
			{ key: 'apis', segment: 'apis', label: 'APIs' }
		]
	},
	{
		id: 'people',
		label: 'People & Sign-in',
		items: [
			{ key: 'users', segment: 'users', label: 'Users' },
			{ key: 'groups', segment: 'groups', label: 'Groups' },
			{ key: 'sign-in', segment: 'sign-in', label: 'Sign-in' }
		]
	},
	{
		id: 'integrations',
		label: 'Integrations',
		items: [
			{
				key: 'identity-providers',
				segment: 'identity-providers',
				label: 'Identity providers'
			},
			{ key: 'provisioning', segment: 'provisioning', label: 'Provisioning' },
			{
				key: 'connected-services',
				segment: 'connected-services',
				label: 'Connected services'
			},
			{
				key: 'outside-servers',
				segment: 'outside-servers',
				label: 'Outside servers'
			}
		]
	},
	{
		id: 'project',
		label: 'Project',
		items: [
			{ key: 'activity', segment: 'activity', label: 'Activity' },
			{ key: 'keys', segment: 'keys', label: 'Signing keys' },
			{ key: 'settings', segment: 'settings', label: 'Settings' }
		]
	}
];

export const PROJECT_NAV_ITEMS: readonly ProjectNavItem[] = [
	PROJECT_OVERVIEW_ITEM,
	...PROJECT_NAV_GROUPS.flatMap((group) => group.items),
	PROJECT_GUIDE_ITEM
];

const SEGMENT_BY_KEY: Readonly<Record<ProjectNavKey, string | undefined>> =
	Object.fromEntries(
		PROJECT_NAV_ITEMS.map((item) => [item.key, item.segment])
	) as Record<ProjectNavKey, string | undefined>;

export function segmentForNavKey(key: ProjectNavKey): string | undefined {
	return SEGMENT_BY_KEY[key];
}

/*
 * Whether the caller may open a project area at all; matches BucketDetail's existing rights checks.
 */
export function projectAreaAllowed(
	key: ProjectNavKey,
	can: BucketCan
): boolean {
	if (
		key === 'overview' ||
		key === 'guide' ||
		key === 'settings' ||
		key === 'sign-in'
	) {
		return can.read;
	}
	if (key === 'applications' || key === 'apis' || key === 'outside-servers') {
		return can.manageUsers;
	}
	if (key === 'keys') return can.edit;
	if (key === 'activity') return can.readActivity;
	return true;
}

const ROUTE_TO_NAV_KEY: Partial<Record<PageKey, ProjectNavKey>> = {
	'bucket.overview': 'overview',
	'bucket.guide': 'guide',
	'bucket.applications': 'applications',
	'bucket.application': 'applications',
	'bucket.application.settings': 'applications',
	'bucket.behindProxy': 'applications',
	'bucket.behindProxy.access': 'applications',
	'bucket.behindProxy.settings': 'applications',
	'bucket.apis': 'apis',
	'bucket.api': 'apis',
	'bucket.api.access': 'apis',
	'bucket.api.settings': 'apis',
	'bucket.users': 'users',
	'bucket.user': 'users',
	'bucket.user.signIn': 'users',
	'bucket.user.groups': 'users',
	'bucket.user.activity': 'users',
	'bucket.user.changes': 'users',
	'bucket.userGroups': 'groups',
	'bucket.userGroup': 'groups',
	'bucket.signIn': 'sign-in',
	'bucket.providers': 'identity-providers',
	'bucket.provider': 'identity-providers',
	'bucket.provisioning': 'provisioning',
	'bucket.connection': 'provisioning',
	'bucket.connection.setup': 'provisioning',
	'bucket.connection.settings': 'provisioning',
	'bucket.connectedServices': 'connected-services',
	'bucket.outsideServers': 'outside-servers',
	'bucket.activity': 'activity',
	'bucket.keys': 'keys',
	'bucket.settings': 'settings',
	'bucket.migrations': 'settings'
};

export function projectNavKeyForRoute(key: PageKey): ProjectNavKey | null {
	return ROUTE_TO_NAV_KEY[key] ?? null;
}

/*
 * Top-level project areas that map straight onto another project when switching projects in the
 * sidebar. Entity sub-pages (one user, application, API, provider, connection, group) return to the
 * new project's Overview because that entity does not exist there.
 */
const TOP_LEVEL_SEGMENTS: Partial<Record<PageKey, string | undefined>> = {
	'bucket.overview': undefined,
	'bucket.guide': 'guide',
	'bucket.applications': 'applications',
	'bucket.apis': 'apis',
	'bucket.users': 'users',
	'bucket.userGroups': 'groups',
	'bucket.signIn': 'sign-in',
	'bucket.providers': 'identity-providers',
	'bucket.provisioning': 'provisioning',
	'bucket.outsideServers': 'outside-servers',
	'bucket.connectedServices': 'connected-services',
	'bucket.keys': 'keys',
	'bucket.activity': 'activity',
	'bucket.migrations': 'migrations',
	'bucket.settings': 'settings'
};

export function projectSwitchHref(
	targetProjectId: string,
	currentRouteKey: PageKey
): string {
	const segment = Object.prototype.hasOwnProperty.call(
		TOP_LEVEL_SEGMENTS,
		currentRouteKey
	)
		? TOP_LEVEL_SEGMENTS[currentRouteKey]
		: undefined;
	return bucketHref(targetProjectId, segment);
}

/*
 * The menu key highlighted in `#console-menu` for any console route: inside a project it is the
 * contextual project sidebar area; outside a project it is the global section.
 */
export function menuKeyForRoute(
	route: Pick<Route, 'key' | 'section'>
): string | undefined {
	if (route.section === 'projects') {
		return projectNavKeyForRoute(route.key) ?? route.section;
	}
	return route.section ?? undefined;
}
