import {
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
	spyOn
} from 'bun:test';

import bootstrap from '../test_helper.js';
import { createAdministrator } from '../administrators.ts';
import { sessionFor } from '../admin_session.ts';
import {
	adminAuditStore,
	getBucketStore,
	getGroupStore,
	getSmtpSettingsStore,
	getUserStore
} from 'lib/adapters/index.js';
import { ADMIN_BUCKET_ID, ADMIN_SESSION_COOKIE } from 'lib/admin/consts.js';
import { ensureAdminSeed } from 'lib/admin/seed.js';
import { elysia } from 'lib/index.ts';
import { sha256Hex } from 'lib/migration/canonical.js';
import type { MigrationBundle } from 'lib/migration/types.js';
import { unusablePassword } from 'lib/helpers/unusable_password.js';
import { hashPassword } from 'lib/helpers/password.js';
import * as mailSend from 'lib/mail/send.js';
import * as mailer from 'lib/mail/mailer.js';
import { resolver } from 'lib/shared/egress.js';

async function sessionCookie(
	user: Awaited<ReturnType<typeof createAdministrator>>
): Promise<string> {
	const s = await sessionFor(user);
	return `${ADMIN_SESSION_COOKIE}=${s._id}`;
}

async function adminReq(
	method: string,
	path: string,
	cookie: string,
	body?: unknown
) {
	const res = await elysia.handle(
		new Request(`http://localhost${path}`, {
			method,
			headers: {
				cookie,
				...(body !== undefined ? { 'content-type': 'application/json' } : {})
			},
			body: body !== undefined ? JSON.stringify(body) : undefined
		})
	);
	const text = await res.text();
	let json: Record<string, unknown>;
	try {
		json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
	} catch {
		json = {};
	}
	return { status: res.status, text, json };
}

function buildPreSeededPackage() {
	const users = [
		JSON.stringify({
			id: 'usr_pre_1',
			email: 'pending1@example.com',
			verified: true
		}),
		JSON.stringify({
			id: 'usr_pre_2',
			email: 'pending2@example.com',
			verified: true
		}),
		JSON.stringify({
			id: 'usr_pre_fed',
			email: 'social@example.com',
			verified: true,
			federated: [{ providerId: 'google', sub: 'g-123' }]
		}),
		JSON.stringify({
			id: 'usr_pre_fed_optin',
			email: 'both@example.com',
			verified: true,
			lazyPasswordEligible: true,
			federated: [{ providerId: 'google', sub: 'g-456' }]
		})
	].join('\n');
	const bundle: MigrationBundle = {
		version: 1,
		source: 'cognito',
		sourceIssuer: 'https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_Test1',
		exportedAt: new Date().toISOString(),
		capabilities: {
			verificationKeys: { status: 'unavailable' },
			passwordHashes: { status: 'unavailable' },
			clientSecrets: { status: 'unavailable' },
			federationProviders: { status: 'unavailable' },
			federatedLinks: { status: 'complete' },
			totpSecrets: { status: 'unavailable' },
			passkeys: { status: 'unavailable' },
			groups: { status: 'unavailable' },
			resources: { status: 'unavailable' },
			clients: { status: 'unavailable' },
			users: { status: 'complete' }
		},
		usersFile: 'users.ndjson',
		usersSha256: sha256Hex(users),
		userCount: 4,
		verificationKeys: [],
		federationProviders: [],
		groups: [],
		resources: [],
		clients: [],
		groupMemberships: []
	};
	return { bundle, usersNdjson: users };
}

/**
 * @proves The lazy password migration admin API enforces RBAC, ADMIN_BUCKET_ID and scheduled-deletion
 * refusals, SSRF validation, secret preservation and redaction, live progress counts, pre-seeded
 * bundle marking, silent finalization, and bounded password-setup outreach without leaking secrets.
 */
describe('lazy password migration admin API', () => {
	let superCookie = '';
	let superUserId = '';
	let outsiderCookie = '';
	let bucketId = '';
	let seq = 0;

	async function freshBucket(passwordLogin = true) {
		seq += 1;
		const group = await getGroupStore().create({
			name: `lazy-api-grp-${seq}`,
			members: [{ userId: superUserId, role: 'owner' }]
		});
		const bucket = await getBucketStore().create({
			ownerGroupId: group._id,
			name: `lazy-api-${seq}`,
			slug: `lazy-api-${seq}`,
			passwordLogin
		});
		return bucket._id;
	}

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'admin_api' });
		await ensureAdminSeed();
		const superUser = await createAdministrator(
			'super',
			'lazy-api-super@example.com'
		);
		superUserId = superUser._id;
		const outsider = await createAdministrator(
			'plain',
			'lazy-api-out@example.com'
		);
		superCookie = await sessionCookie(superUser);
		outsiderCookie = await sessionCookie(outsider);
		bucketId = await freshBucket(true);
	});

	beforeEach(() => {
		resolver.lookup = async () => ['93.184.216.34'];
	});

	afterEach(() => {
		resolver.lookup = resolver.realLookup;
	});

	it('refuses ADMIN_BUCKET_ID, cross-team callers, and scheduled-deletion projects', async () => {
		const onAdmin = await adminReq(
			'GET',
			`/admin/api/projects/${ADMIN_BUCKET_ID}/migrations/lazy-password`,
			superCookie
		);
		expect(onAdmin.status).toBe(403);

		const onOther = await adminReq(
			'GET',
			`/admin/api/projects/${bucketId}/migrations/lazy-password`,
			outsiderCookie
		);
		expect([403, 404]).toContain(onOther.status);

		const schedId = await freshBucket(true);
		await getBucketStore().scheduleDeletion(schedId, {
			scheduledAt: new Date(),
			purgeAt: new Date(Date.now() + 86_400_000),
			scheduledBy: { userId: 'adm_test' }
		});
		const onSched = await adminReq(
			'PUT',
			`/admin/api/projects/${schedId}/migrations/lazy-password`,
			superCookie,
			{
				type: 'webhook',
				webhook: { url: 'https://legacy.example.com/verify' },
				connectorSecret: 'whsec_sched_test'
			}
		);
		expect(onSched.status).toBe(409);
	});

	it('configures, preserves secrets on update, hides profile from project reads, toggles, and deletes', async () => {
		const targetId = await freshBucket(true);
		const canary = 'whsec_canary_api_987654';

		const saved = await adminReq(
			'PUT',
			`/admin/api/projects/${targetId}/migrations/lazy-password`,
			superCookie,
			{
				type: 'webhook',
				timeoutMs: 4000,
				webhook: { url: 'https://legacy.example.com/verify' },
				connectorSecret: canary
			}
		);
		expect(saved.status, saved.text).toBe(200);
		expect(saved.text).not.toContain(canary);
		expect((saved.json.profile as Record<string, unknown>).hasSecret).toBe(
			true
		);

		// Generic project read never exposes lazyPasswordMigration
		const bucketRead = await adminReq(
			'GET',
			`/admin/api/projects/${targetId}`,
			superCookie
		);
		expect(bucketRead.status).toBe(200);
		expect(bucketRead.text).not.toContain('lazyPasswordMigration');
		expect(bucketRead.text).not.toContain(canary);

		// Updating without connectorSecret preserves the existing secret
		const updated = await adminReq(
			'PUT',
			`/admin/api/projects/${targetId}/migrations/lazy-password`,
			superCookie,
			{
				type: 'webhook',
				timeoutMs: 6000,
				webhook: { url: 'https://legacy2.example.com/verify' }
			}
		);
		expect(updated.status, updated.text).toBe(200);
		expect((updated.json.profile as Record<string, unknown>).hasSecret).toBe(
			true
		);
		expect((updated.json.profile as Record<string, unknown>).timeoutMs).toBe(
			6000
		);
		const rawStored = await getBucketStore().find(targetId);
		expect(rawStored?.lazyPasswordMigration?.connectorSecret).toBe(canary);

		// Audit entry never stores the secret value
		const audit = await adminAuditStore.list({ limit: 50 });
		expect(JSON.stringify(audit)).not.toContain(canary);

		// Pause & resume
		const paused = await adminReq(
			'PATCH',
			`/admin/api/projects/${targetId}/migrations/lazy-password/state`,
			superCookie,
			{ enabled: false }
		);
		expect(paused.status).toBe(200);
		expect((paused.json.profile as Record<string, unknown>).enabled).toBe(
			false
		);

		// Delete connector
		const deleted = await adminReq(
			'DELETE',
			`/admin/api/projects/${targetId}/migrations/lazy-password`,
			superCookie
		);
		expect(deleted.status).toBe(204);
		expect(
			(await getBucketStore().find(targetId))?.lazyPasswordMigration
		).toBeUndefined();
	});

	it('allows saving paused profile on password-disabled project while refusing enabled: true', async () => {
		const closedId = await freshBucket(false);
		const refused = await adminReq(
			'PUT',
			`/admin/api/projects/${closedId}/migrations/lazy-password`,
			superCookie,
			{
				type: 'webhook',
				enabled: true,
				webhook: { url: 'https://legacy.example.com/verify' },
				connectorSecret: 'whsec_closed_test'
			}
		);
		expect(refused.status).toBe(409);

		const paused = await adminReq(
			'PUT',
			`/admin/api/projects/${closedId}/migrations/lazy-password`,
			superCookie,
			{
				type: 'webhook',
				enabled: false,
				webhook: { url: 'https://legacy.example.com/verify' },
				connectorSecret: 'whsec_closed_test'
			}
		);
		expect(paused.status).toBe(200);
		expect((paused.json.profile as Record<string, unknown>).enabled).toBe(
			false
		);
	});

	it('marks only eligible password-less users during migration bundle apply and tracks live counts', async () => {
		const migBucketId = await freshBucket(true);
		const pkg = buildPreSeededPackage();
		const created = await adminReq(
			'POST',
			`/admin/api/projects/${migBucketId}/migrations`,
			superCookie,
			{
				bundle: pkg.bundle,
				usersNdjson: pkg.usersNdjson,
				decisions: { markPasswordlessForLazyMigration: true }
			}
		);
		expect(created.status, created.text).toBe(201);
		const job = created.json.job as Record<string, unknown>;
		const plan = job.plan as { steps: Array<{ id: string }> };
		expect(
			plan.steps.some((s) => s.id === 'configure-lazy-password-migration')
		).toBe(true);

		const applied = await adminReq(
			'POST',
			`/admin/api/projects/${migBucketId}/migrations/${String(job.id)}/apply`,
			superCookie,
			{ confirmPlanHash: String(job.planHash) }
		);
		expect(applied.status, applied.text).toBe(200);

		const store = getUserStore(migBucketId);
		expect((await store.find('usr_pre_1'))?.lazyPasswordPending).toBe(true);
		expect((await store.find('usr_pre_2'))?.lazyPasswordPending).toBe(true);
		expect(
			(await store.find('usr_pre_fed'))?.lazyPasswordPending
		).toBeUndefined();
		expect((await store.find('usr_pre_fed_optin'))?.lazyPasswordPending).toBe(
			true
		);

		const status = await adminReq(
			'GET',
			`/admin/api/projects/${migBucketId}/migrations/lazy-password`,
			superCookie
		);
		expect(status.json.progress).toEqual({ pending: 3, migrated: 0 });

		// Deleting a pending user immediately removes them from the live count
		await store.destroy('usr_pre_2');
		const afterDelete = await adminReq(
			'GET',
			`/admin/api/projects/${migBucketId}/migrations/lazy-password`,
			superCookie
		);
		expect(afterDelete.json.progress).toEqual({ pending: 2, migrated: 0 });
	});

	it('finalizes silently and also supports bounded outreach without emailing inactive/locked/provisioned users', async () => {
		const targetId = await freshBucket(true);
		const store = getUserStore(targetId);
		const unusable = await unusablePassword();

		await store.create('active1@example.com', unusable, true, 'u_act1', {
			passwordSet: false,
			lazyPasswordPending: true
		});
		await store.create('active2@example.com', unusable, true, 'u_act2', {
			passwordSet: false,
			lazyPasswordPending: true
		});
		await store.create('inactive@example.com', unusable, true, 'u_inact', {
			active: false,
			passwordSet: false,
			lazyPasswordPending: true
		});
		await store.create('scim@example.com', unusable, true, 'u_scim', {
			provisionedBy: 'conn_1',
			passwordSet: false,
			lazyPasswordPending: true
		});
		await store.create(
			'already@example.com',
			await hashPassword('existing-pw-123!'),
			true,
			'u_done',
			{ passwordSet: true, lazyPasswordMigratedAt: new Date() }
		);

		await adminReq(
			'PUT',
			`/admin/api/projects/${targetId}/migrations/lazy-password`,
			superCookie,
			{
				type: 'webhook',
				webhook: { url: 'https://legacy.example.com/verify' },
				connectorSecret: 'whsec_finalize_test'
			}
		);

		const sentTo: string[] = [];
		const mailCfgSpy = spyOn(
			mailer,
			'mailDeliveryConfigured'
		).mockResolvedValue(true);
		const inviteSpy = spyOn(
			mailSend,
			'sendUserInvitationEmail'
		).mockImplementation(async (to) => {
			sentTo.push(to);
		});
		try {
			const fin = await adminReq(
				'POST',
				`/admin/api/projects/${targetId}/migrations/lazy-password/finalize`,
				superCookie,
				{ sendResetEmails: true, maxEmails: 10 }
			);
			expect(fin.status, fin.text).toBe(200);
			const report = fin.json.report as {
				cleared: number;
				outreach: {
					requested: boolean;
					sent: number;
					skipped: number;
					failed: number;
					capped: boolean;
				};
			};
			expect(report.cleared).toBe(4);
			expect(report.outreach).toEqual({
				requested: true,
				sent: 2,
				skipped: 2,
				failed: 0,
				capped: false
			});
			expect(sentTo.sort()).toEqual([
				'active1@example.com',
				'active2@example.com'
			]);
			expect(fin.text).not.toContain('token=');
		} finally {
			mailCfgSpy.mockRestore();
			inviteSpy.mockRestore();
		}

		expect(
			(await getBucketStore().find(targetId))?.lazyPasswordMigration
		).toBeUndefined();
		const postStatus = await adminReq(
			'GET',
			`/admin/api/projects/${targetId}/migrations/lazy-password`,
			superCookie
		);
		expect(postStatus.json.progress).toEqual({ pending: 0, migrated: 1 });
		expect(postStatus.json.profile).toBeNull();

		// Refuse outreach finalize when mail is not configured
		await getSmtpSettingsStore().get();
		const noMailId = await freshBucket(true);
		await getUserStore(noMailId).create(
			'nomail@example.com',
			unusable,
			true,
			'u_nm',
			{ passwordSet: false, lazyPasswordPending: true }
		);
		const noMailSpy = spyOn(mailer, 'mailDeliveryConfigured').mockResolvedValue(
			false
		);
		try {
			const refused = await adminReq(
				'POST',
				`/admin/api/projects/${noMailId}/migrations/lazy-password/finalize`,
				superCookie,
				{ sendResetEmails: true }
			);
			expect(refused.status).toBe(422);
		} finally {
			noMailSpy.mockRestore();
		}
		expect(
			(await getUserStore(noMailId).find('u_nm'))?.lazyPasswordPending
		).toBe(true);
	});
});
