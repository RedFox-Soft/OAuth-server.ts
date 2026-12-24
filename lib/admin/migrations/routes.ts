import { Elysia } from 'elysia';

import { recordAdminAudit } from '../audit/record.js';
import {
	AdminError,
	adminErrorBody,
	assertAuth,
	resolveAdmin,
	type AdminContext
} from '../auth/rbac.js';
import { loadBucketForEdit } from '../buckets/access.js';
import { scheduledBucketGuard } from '../buckets/scheduled_guard.js';
import { ADMIN_BUCKET_ID } from '../consts.js';
import {
	AcknowledgeStepsBody,
	ApplyMigrationJobBody,
	ConfigureLazyPasswordBody,
	CreateMigrationJobBody,
	FinalizeLazyPasswordBody,
	MigrationJobListQuery,
	ToggleLazyPasswordBody
} from './schema.js';
import {
	assertCanFinalizeLazyMigration,
	configureLazyMigration,
	deleteLazyMigration,
	finalizeLazyMigration,
	getLazyMigrationStatus,
	toggleLazyMigration
} from '../../migration/lazy/service.js';
import {
	acknowledgeMigrationSteps,
	applyMigrationJob,
	createMigrationJob,
	deleteMigrationJob,
	getMigrationJob,
	listMigrationJobs,
	verifyMigrationJob
} from './service.js';

async function loadMigratableBucket(admin: AdminContext, bucketId: string) {
	const bucket = await loadBucketForEdit(admin, bucketId);
	if (bucket._id === ADMIN_BUCKET_ID) {
		throw new AdminError(
			403,
			"the administrators' project does not support migrations"
		);
	}
	return bucket;
}

/*
 * Project-scoped migration job management API (specs/152). Mounted by both the admin console and
 * the MCP dispatcher so human operators and AI agents share identical validation, authorization,
 * atomic run locking, audit-first recording, and single-delivery rotated secret handling.
 */
export const migrationAdminRoutes = new Elysia({ name: 'admin-migrations' })
	.onError(({ error, set }) => {
		if (error instanceof AdminError) {
			set.status = error.status;
			return adminErrorBody(error);
		}
	})
	.use(resolveAdmin)
	.use(scheduledBucketGuard)
	.get(
		'/admin/api/projects/:id/migrations',
		async ({ admin, params, query }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			const jobs = await listMigrationJobs(bucket, query.limit);
			return { jobs };
		},
		{ query: MigrationJobListQuery }
	)
	.post(
		'/admin/api/projects/:id/migrations',
		async ({ admin, params, body, set }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			await recordAdminAudit(actor, 'migration.job.create', bucket._id, {
				targetScope: bucket._id,
				bucketId: bucket._id,
				ownerGroupId: bucket.ownerGroupId,
				attributes: ['bundle', 'usersNdjson']
			});
			const job = await createMigrationJob(bucket, body, actor.userId);
			set.status = 201;
			return { job };
		},
		{ body: CreateMigrationJobBody }
	)
	.get(
		'/admin/api/projects/:id/migrations/:jobId',
		async ({ admin, params }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			const job = await getMigrationJob(bucket, params.jobId);
			return { job };
		}
	)
	.patch(
		'/admin/api/projects/:id/migrations/:jobId/acknowledgements',
		async ({ admin, params, body }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			await recordAdminAudit(actor, 'migration.job.acknowledge', params.jobId, {
				targetScope: bucket._id,
				bucketId: bucket._id,
				ownerGroupId: bucket.ownerGroupId,
				attributes: ['acknowledgedSteps']
			});
			const job = await acknowledgeMigrationSteps(
				bucket,
				params.jobId,
				body.acknowledgedSteps
			);
			return { job };
		},
		{ body: AcknowledgeStepsBody }
	)
	.post(
		'/admin/api/projects/:id/migrations/:jobId/apply',
		async ({ admin, params, body }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			await recordAdminAudit(actor, 'migration.job.apply', params.jobId, {
				targetScope: bucket._id,
				bucketId: bucket._id,
				ownerGroupId: bucket.ownerGroupId,
				attributes:
					body.resume === true
						? ['confirmPlanHash', 'resume']
						: ['confirmPlanHash']
			});
			return applyMigrationJob(bucket, params.jobId, body);
		},
		{ body: ApplyMigrationJobBody }
	)
	.get(
		'/admin/api/projects/:id/migrations/:jobId/verify',
		async ({ admin, params }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			const report = await verifyMigrationJob(bucket, params.jobId);
			return { report };
		}
	)
	.delete(
		'/admin/api/projects/:id/migrations/:jobId',
		async ({ admin, params, set }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			await recordAdminAudit(actor, 'migration.job.delete', params.jobId, {
				targetScope: bucket._id,
				bucketId: bucket._id,
				ownerGroupId: bucket.ownerGroupId
			});
			await deleteMigrationJob(bucket, params.jobId);
			set.status = 204;
			return;
		}
	)
	.get(
		'/admin/api/projects/:id/migrations/lazy-password',
		async ({ admin, params }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			return getLazyMigrationStatus(bucket);
		}
	)
	.put(
		'/admin/api/projects/:id/migrations/lazy-password',
		async ({ admin, params, body }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			const nonSecretFields = Object.keys(body).filter(
				(k) => k !== 'connectorSecret'
			);
			await recordAdminAudit(actor, 'migration.lazy.configure', bucket._id, {
				targetScope: bucket._id,
				bucketId: bucket._id,
				ownerGroupId: bucket.ownerGroupId,
				attributes: nonSecretFields
			});
			return configureLazyMigration(bucket, body);
		},
		{ body: ConfigureLazyPasswordBody }
	)
	.patch(
		'/admin/api/projects/:id/migrations/lazy-password/state',
		async ({ admin, params, body }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			await recordAdminAudit(actor, 'migration.lazy.toggle', bucket._id, {
				targetScope: bucket._id,
				bucketId: bucket._id,
				ownerGroupId: bucket.ownerGroupId,
				attributes: ['enabled']
			});
			return toggleLazyMigration(bucket, body.enabled);
		},
		{ body: ToggleLazyPasswordBody }
	)
	.delete(
		'/admin/api/projects/:id/migrations/lazy-password',
		async ({ admin, params, set }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			await recordAdminAudit(actor, 'migration.lazy.delete', bucket._id, {
				targetScope: bucket._id,
				bucketId: bucket._id,
				ownerGroupId: bucket.ownerGroupId
			});
			await deleteLazyMigration(bucket);
			set.status = 204;
			return;
		}
	)
	.post(
		'/admin/api/projects/:id/migrations/lazy-password/finalize',
		async ({ admin, params, body }) => {
			const actor = assertAuth(admin);
			const bucket = await loadMigratableBucket(actor, params.id);
			await assertCanFinalizeLazyMigration(bucket, body);
			await recordAdminAudit(actor, 'migration.lazy.finalize', bucket._id, {
				targetScope: bucket._id,
				bucketId: bucket._id,
				ownerGroupId: bucket.ownerGroupId,
				attributes:
					body.sendResetEmails === true
						? ['sendResetEmails', 'maxEmails']
						: ['sendResetEmails']
			});
			const report = await finalizeLazyMigration(bucket, body);
			return { report };
		},
		{ body: FinalizeLazyPasswordBody }
	);
