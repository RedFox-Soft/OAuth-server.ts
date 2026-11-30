import { describe, it, expect } from 'bun:test';

import { elysia } from '../../lib/index.ts';
import {
	auditedAdminRoutes,
	excludedAdminRoutes,
	auditRouteFor,
	isExcludedAdminRoute,
	nonRouteAuditActions,
	AUDIT_ACTION_PATTERN
} from '../../lib/consts/admin_audit_routes.ts';

/*
 * The two-way drift guard for the audit trail's completeness. `audit_coverage.spec.ts` proves the 23
 * known operations record correctly; only this spec can catch operation number 24 being mounted with
 * no audit entry at all, which is the hole the constitution's "every state-changing admin action"
 * requirement exists to prevent.
 *
 * Same shape as test/feature_gate/route_classification.spec.ts, and for the same reason: forgetting is
 * the failure mode, so forgetting has to fail the suite.
 */
const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * @proves For every mounted state-changing admin route an audit classification exists or an
 * explicit exclusion names it, so no administrative mutation can reach production unrecorded.
 */
describe('admin audit route classification', () => {
	const mounted = elysia.routes
		.map((route) => ({ method: route.method, path: route.path }))
		.filter(
			(route) =>
				MUTATING.has(route.method) && route.path.startsWith('/admin/api')
		);

	const key = (r: { method: string; path: string }) => `${r.method} ${r.path}`;

	it('classifies every mounted state-changing admin route', () => {
		const unclassified = mounted
			.filter(
				(route) =>
					auditRouteFor(route.method, route.path) === undefined &&
					!isExcludedAdminRoute(route.method, route.path)
			)
			.map(key);

		expect(unclassified).toEqual([]);
	});

	it('declares no entry for a route the server does not serve', () => {
		const mountedKeys = new Set(mounted.map(key));

		const stale = [
			...auditedAdminRoutes.map(key),
			...excludedAdminRoutes.map(key)
		].filter((k) => !mountedKeys.has(k));

		expect(stale).toEqual([]);
	});

	it('audits every mutating admin route except the deliberate exclusions', () => {
		// Pinned exactly rather than merely checked for staleness: an operation quietly moved into the
		// exclusion list is indistinguishable from one that was never audited.
		expect(excludedAdminRoutes.map(key)).toEqual([
			'POST /admin/api/logout',
			'PUT /admin/api/scope',
			'POST /admin/api/me/verification',
			'POST /admin/api/me/passkeys/add-link',
			'POST /admin/api/me/passkeys/add/options',
			'PATCH /admin/api/me/passkeys/:passkeyId',
			'POST /admin/api/me/passkeys/:passkeyId/remove-link',
			'POST /admin/api/mcp/clients/inspect'
		]);

		/*
		 * Counted exactly, and the numbers grow with the table: 23 + the four federation rows (three provider
		 * operations and one identity severance) + the error-store purge + clearing an end-user's
		 * authenticator + the six group rows (three on the group
		 * itself, three on its membership) + the three invitation
		 * rows (issue, revoke, accept) + the three protected-resource rows (declare, amend, remove) + the
		 * three administrative-client-permission rows (permit, amend, withdraw) + clearing a project's
		 * assigned bucket + the three bucket-key rows (generate, promote, retire) + the root key promotion
		 * (the root's generate and retire were already counted in the 23) + the six bucket-group rows (create,
		 * rename, delete, member add, member remove, hand to a connection) + the two super-administrator rows
		 * (grant, withdraw) + moving a bucket or a project to another group + an end-user's address change and
		 * verification resend (specs/082) + signing an administrator out and resetting their authenticator
		 * (specs/083) + rotating and revoking a key, for a bucket and for the root (specs/087) + retiring a SCIM
		 * connection's previous credential, trying a sign-in through a provider and moving a provider in the sign-in
		 * order (specs/088) + restoring a bucket scheduled for deletion and destroying one at once (specs/090) +
		 * an end-user's invitation, verification mark, sign-out of one application and four bulk acts (specs/089) −
		 * clearing a project's bucket, removed when every project came to name one (specs/098) − the five
		 * project rows that remained (create, amend, delete, assign a bucket, move to another group), removed
		 * with projects when the bucket became the only container (specs/099) + adding, changing and removing a
		 * plan and moving a project to another plan (specs/102) + sending a test message from the mail
		 * settings + registering, changing, rotating and deleting an application of the administrators' project
		 * (specs/109) + generating a keyring, confirming its backup in the console and confirming it at first-run
		 * setup (specs/116) + creating, changing and removing an app behind a proxy (specs/122) + issuing and
		 * withdrawing a project's proxy key (specs/124) + looking an address up in FoxTrust's network facts, which
		 * changes nothing and is recorded as the SMTP test is (specs/129) + reading who an app behind the proxy or an API
		 * refused, audited reads like a person's activity (specs/134) + reading one administrator's sign-ins and every
		 * administrator's at once, the same audited read over the administrators' project (specs/137) + revoking one of a
		 * person's passkeys and revoking all of them (specs/140) + an administrator adding/removing their own passkeys
		 * and a super administrator revoking a colleague's passkeys (specs/144). A count that drifted
		 * upward silently would let an audited route be swapped for an unaudited one without either
		 * total changing.
		 *
		 * `mounted` stays exactly seven ahead, and always the same seven: the deliberate exclusions named
		 * above (`logout`, `scope`, `me/verification`, and the four personal passkey preparation/rename routes),
		 * each of which touches only the caller's own standing or personal label and no managed entity. It filters to MUTATING methods, so no read appears in either
		 * total.
		 */
		expect(auditedAdminRoutes).toHaveLength(123);
		expect(mounted).toHaveLength(131);
	});

	it('declares each route pattern only once', () => {
		const declared = auditedAdminRoutes.map(key);

		expect(declared.length).toBe(new Set(declared).size);
	});

	it('gives every audited action a unique name following the convention', () => {
		const actions = [...auditedAdminRoutes, ...nonRouteAuditActions].map(
			(entry) => entry.action
		);

		expect(actions.length).toBe(new Set(actions).size);
		expect(actions.filter((a) => !AUDIT_ACTION_PATTERN.test(a))).toEqual([]);
	});

	it('resolves a target type for every declared action', () => {
		const missing = auditedAdminRoutes.filter(
			(route) => !route.targetType.trim()
		);

		expect(missing).toEqual([]);
	});
});
