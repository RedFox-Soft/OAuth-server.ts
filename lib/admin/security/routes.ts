import { Elysia } from 'elysia';

import {
	AdminError,
	adminErrorBody,
	assertAuth,
	resolveAdmin
} from '../auth/rbac.js';
import { loadBucketForSettings } from '../buckets/access.js';
import {
	readProjectSecurity,
	readSecurityOverview,
	type SecurityWindow
} from '../../security_tally/read.js';
import {
	ProjectSecurityResponseSchema,
	SecurityOverviewResponseSchema
} from './schema.js';

const ALLOWED_PARAMS = new Set(['days']);

function parseSecurityWindow(url: string): SecurityWindow {
	const params = new URL(url).searchParams;
	const unknown = [...params.keys()].filter(
		(name) => !ALLOWED_PARAMS.has(name)
	);
	if (unknown.length > 0) {
		throw new AdminError(
			422,
			`unknown query parameter: ${unknown.sort().join(', ')}`
		);
	}
	const raw = params.get('days');
	if (raw === null || raw === '' || raw === '7') return 7;
	if (raw === '30') return 30;
	throw new AdminError(422, 'days must be 7 or 30');
}

/*
 * Unaudited read-only security and FoxTrust threat dashboards (specs/154): returns strictly aggregated numeric
 * counts with zero personal data or network addresses. Super administrators see instance-wide data; everyone else
 * sees strictly the projects their teams own.
 */
export const securityRoutes = new Elysia({ name: 'admin-security' })
	.use(resolveAdmin)
	.onError(({ error, set }) => {
		if (error instanceof AdminError) {
			set.status = error.status;
			return adminErrorBody(error);
		}
	})
	.get(
		'/admin/api/security/overview',
		async ({ admin, request }) => {
			const ctx = assertAuth(admin);
			const days = parseSecurityWindow(request.url);
			return readSecurityOverview(ctx, days);
		},
		{ response: { 200: SecurityOverviewResponseSchema } }
	)
	.get(
		'/admin/api/projects/:id/security',
		async ({ admin, params, request }) => {
			const ctx = assertAuth(admin);
			const days = parseSecurityWindow(request.url);
			const bucket = await loadBucketForSettings(ctx, params.id, 'read');
			return readProjectSecurity(bucket, days);
		},
		{ response: { 200: ProjectSecurityResponseSchema } }
	);
