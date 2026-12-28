import { describe, expect, it } from 'bun:test';
import {
	menuKeyForRoute,
	projectAreaAllowed,
	projectNavKeyForRoute,
	projectSwitchHref,
	segmentForNavKey
} from 'lib/admin/ui/frame/projectNav.ts';
import { ROUTES } from 'lib/admin/ui/frame/routes.ts';
import type { BucketCan } from 'lib/admin/ui/frame/can.ts';

function canWith(overrides: Partial<BucketCan>): BucketCan {
	return {
		read: true,
		edit: true,
		editSettings: true,
		manageUsers: true,
		readActivity: true,
		move: true,
		changeAddress: true,
		delete: true,
		setPlan: true,
		...overrides
	};
}

/**
 * @proves The contextual project sidebar covers every project route with a valid kebab-case key,
 * preserves top-level areas across project switches while resetting entity sub-pages to Overview,
 * keeps usage tombstones in the global Usage section, and enforces area access rights.
 */
describe('project navigation model', () => {
	it('maps every project route to a kebab-case sidebar key', () => {
		const projectRoutes = ROUTES.filter(
			(route) =>
				route.section === 'projects' && route.pattern.includes(':project')
		);
		expect(projectRoutes.length).toBeGreaterThan(0);

		for (const route of projectRoutes) {
			const navKey = projectNavKeyForRoute(route.key);
			expect(navKey).not.toBeNull();
			expect(navKey).toMatch(/^[a-z-]+$/);
			expect(menuKeyForRoute(route)).toBe(navKey ?? undefined);
		}
	});

	it('keeps usage.bucket in the global Usage section', () => {
		const usageBucket = ROUTES.find((route) => route.key === 'usage.bucket');
		expect(usageBucket).toBeDefined();
		if (!usageBucket) return;
		expect(projectNavKeyForRoute('usage.bucket')).toBeNull();
		expect(menuKeyForRoute(usageBucket)).toBe('usage');
	});

	it('maps migrations under settings in the project sidebar', () => {
		expect(projectNavKeyForRoute('bucket.migrations')).toBe('settings');
		expect(projectNavKeyForRoute('bucket.guide')).toBe('guide');
	});

	it('returns route segments for project sidebar keys', () => {
		expect(segmentForNavKey('overview')).toBeUndefined();
		expect(segmentForNavKey('applications')).toBe('applications');
		expect(segmentForNavKey('sign-in')).toBe('sign-in');
		expect(segmentForNavKey('guide')).toBe('guide');
		expect(segmentForNavKey('settings')).toBe('settings');
	});

	it('preserves top-level areas and resets entity sub-pages on project switch', () => {
		expect(projectSwitchHref('p2', 'bucket.overview')).toBe(
			'/admin/projects/p2'
		);
		expect(projectSwitchHref('p2', 'bucket.signIn')).toBe(
			'/admin/projects/p2/sign-in'
		);
		expect(projectSwitchHref('p2', 'bucket.applications')).toBe(
			'/admin/projects/p2/applications'
		);
		expect(projectSwitchHref('p2', 'bucket.userGroups')).toBe(
			'/admin/projects/p2/groups'
		);
		expect(projectSwitchHref('p2', 'bucket.guide')).toBe(
			'/admin/projects/p2/guide'
		);
		expect(projectSwitchHref('p2', 'bucket.migrations')).toBe(
			'/admin/projects/p2/migrations'
		);

		expect(projectSwitchHref('p2', 'bucket.user')).toBe('/admin/projects/p2');
		expect(projectSwitchHref('p2', 'bucket.user.activity')).toBe(
			'/admin/projects/p2'
		);
		expect(projectSwitchHref('p2', 'bucket.application')).toBe(
			'/admin/projects/p2'
		);
		expect(projectSwitchHref('p2', 'bucket.application.settings')).toBe(
			'/admin/projects/p2'
		);
		expect(projectSwitchHref('p2', 'bucket.behindProxy')).toBe(
			'/admin/projects/p2'
		);
		expect(projectSwitchHref('p2', 'bucket.api')).toBe('/admin/projects/p2');
		expect(projectSwitchHref('p2', 'bucket.provider')).toBe(
			'/admin/projects/p2'
		);
		expect(projectSwitchHref('p2', 'bucket.connection')).toBe(
			'/admin/projects/p2'
		);
		expect(projectSwitchHref('p2', 'bucket.userGroup')).toBe(
			'/admin/projects/p2'
		);
	});

	it('enforces the same rights predicates as BucketDetail', () => {
		expect(projectAreaAllowed('overview', canWith({ read: false }))).toBe(
			false
		);
		expect(projectAreaAllowed('guide', canWith({ read: false }))).toBe(false);
		expect(projectAreaAllowed('settings', canWith({ read: false }))).toBe(
			false
		);
		expect(projectAreaAllowed('sign-in', canWith({ read: false }))).toBe(false);

		expect(
			projectAreaAllowed('applications', canWith({ manageUsers: false }))
		).toBe(false);
		expect(projectAreaAllowed('apis', canWith({ manageUsers: false }))).toBe(
			false
		);
		expect(
			projectAreaAllowed('outside-servers', canWith({ manageUsers: false }))
		).toBe(false);

		expect(projectAreaAllowed('keys', canWith({ edit: false }))).toBe(false);
		expect(
			projectAreaAllowed('activity', canWith({ readActivity: false }))
		).toBe(false);

		expect(
			projectAreaAllowed(
				'users',
				canWith({ read: false, edit: false, manageUsers: false })
			)
		).toBe(true);
		expect(
			projectAreaAllowed(
				'provisioning',
				canWith({ read: false, edit: false, manageUsers: false })
			)
		).toBe(true);
	});
});
