import { describe, it, expect, beforeEach } from 'bun:test';
import { Elysia } from 'elysia';
import { treaty } from '@elysiajs/eden';
import { resolveAdmin } from 'lib/admin/auth/rbac.ts';
import { groupRoutes } from 'lib/admin/groups/routes.ts';
import { invitationAcceptRoutes } from 'lib/admin/groups/accept.ts';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import { getUserStore, getGroupStore } from 'lib/adapters/index.ts';
import { ADMIN_BUCKET_ID, ADMIN_SESSION_COOKIE } from 'lib/admin/consts.ts';
import { sessionFor, personalGroupId } from '../admin_session.ts';
import { answered } from './answered.ts';
import {
	resetSentEmails,
	emailsTo,
	extractInvitationToken
} from '../mail_capture.ts';
import { present } from 'test/shape.js';
import { isSuperAdmin } from 'lib/admin/super_admins.ts';
import { createAdministrator, type AdminKind } from '../administrators.ts';

const app = new Elysia()
	.use(resolveAdmin)
	.use(groupRoutes)
	.use(invitationAcceptRoutes);
const client = treaty(app);

const unique = () => Math.random().toString(36).slice(2);

async function admin(kind: AdminKind = 'plain') {
	const email = `inv-${unique()}@x.io`;
	const user = await createAdministrator(kind, email);
	const session = await sessionFor(user);
	return {
		userId: user._id,
		email,
		cookie: `${ADMIN_SESSION_COOKIE}=${session._id}`
	};
}

async function groupOwnedBy(cookie: string, name = 'Acme') {
	const res = await client.admin.api.teams.post(
		{ name },
		{ headers: { cookie } }
	);
	return answered(res.data);
}

async function invite(
	cookie: string,
	groupId: string,
	email: string,
	role: 'member' | 'owner' = 'member'
) {
	return client.admin.api
		.teams({ id: groupId })
		.invitations.post({ email, role }, { headers: { cookie } });
}

function tokenFor(email: string): string {
	const mail = emailsTo(email).at(0);
	const token = mail && extractInvitationToken(mail);
	if (!token) throw new Error(`no invitation mailed to ${email}`);
	return token;
}

/**
 * @proves An owner invites somebody into their own group by email, the invitation works exactly
 * once, and it stops working when the group or the inviter no longer qualifies.
 */
describe('group invitations', () => {
	beforeEach(async () => {
		await ensureAdminSeed();
		resetSentEmails();
	});

	it('creates an account and a personal group for a new email', async () => {
		const owner = await admin();
		const group = await groupOwnedBy(owner.cookie);
		const invitee = `new-${unique()}@x.io`;

		const sent = await invite(owner.cookie, group._id, invitee);
		expect(sent.status).toBe(201);
		// The token is mailed and never returned: a caller who can read the API response must not come
		// away holding the secret.
		expect(JSON.stringify(sent.data)).not.toContain('tokenHash');

		const accepted = await client.admin.api.invitations.accept.post({
			token: tokenFor(invitee),
			password: 'a-long-enough-password'
		});
		expect(accepted.status).toBe(200);

		const account = await getUserStore(ADMIN_BUCKET_ID).findByEmail(invitee);
		expect(account).not.toBeNull();
		// Never a super administrator.
		expect(await isSuperAdmin(present(account, 'account')._id)).toBe(false);

		const joined = await getGroupStore().find(group._id);
		expect(present(joined, 'joined').members.map((m) => m.userId)).toContain(
			present(account, 'account')._id
		);
		// Their own scope exists too, so they land somewhere usable on first sign-in.
		expect(await personalGroupId(present(account, 'account')._id)).toBeString();
	});

	/*
	 * The accept page cannot know whether the invitee already has an account, so a new one can submit
	 * without a password. That refusal used to spend the invitation, and the retry with a password was
	 * then refused as not valid.
	 */
	it('still accepts a new invitee who first submitted without a password', async () => {
		const owner = await admin();
		const group = await groupOwnedBy(owner.cookie);
		const invitee = `new-${unique()}@x.io`;
		await invite(owner.cookie, group._id, invitee);
		const token = tokenFor(invitee);

		const withoutPassword = await client.admin.api.invitations.accept.post({
			token
		});
		expect(withoutPassword.status).toBe(400);

		const withPassword = await client.admin.api.invitations.accept.post({
			token,
			password: 'a-long-enough-password'
		});
		expect(withPassword.status).toBe(200);
	});

	it('adds an existing administrator without creating a second account', async () => {
		const owner = await admin();
		const existing = await admin();
		const group = await groupOwnedBy(owner.cookie);

		await invite(owner.cookie, group._id, existing.email);
		const accepted = await client.admin.api.invitations.accept.post({
			token: tokenFor(existing.email)
		});
		expect(accepted.status).toBe(200);

		const joined = await getGroupStore().find(group._id);
		expect(present(joined, 'joined').members.map((m) => m.userId)).toContain(
			existing.userId
		);
		// The same account, not a second one wearing the same address.
		const account = await getUserStore(ADMIN_BUCKET_ID).findByEmail(
			existing.email
		);
		expect(present(account, 'account')._id).toBe(existing.userId);
	});

	/*
	 * Once under concurrency too. Acceptance read the invitation, checked it unaccepted and marked it
	 * accepted last, so two submissions arriving together both went through — one of them writing the
	 * group's membership from a copy read before the other's change.
	 */
	it('accepts once when two acceptances arrive at the same time', async () => {
		const owner = await admin();
		const existing = await admin();
		const group = await groupOwnedBy(owner.cookie);
		await invite(owner.cookie, group._id, existing.email);
		const token = tokenFor(existing.email);

		const results = await Promise.all([
			client.admin.api.invitations.accept.post({ token }),
			client.admin.api.invitations.accept.post({ token })
		]);

		expect(results.map((r) => r.status).sort()).toEqual([200, 400]);
	});

	it('accepts once and no more', async () => {
		const owner = await admin();
		const group = await groupOwnedBy(owner.cookie);
		const invitee = `once-${unique()}@x.io`;
		await invite(owner.cookie, group._id, invitee);
		const token = tokenFor(invitee);

		expect(
			(
				await client.admin.api.invitations.accept.post({
					token,
					password: 'a-long-enough-password'
				})
			).status
		).toBe(200);
		expect(
			(
				await client.admin.api.invitations.accept.post({
					token,
					password: 'a-long-enough-password'
				})
			).status
		).toBe(400);
	});

	it('refuses an unknown token exactly as it refuses a spent one', async () => {
		const res = await client.admin.api.invitations.accept.post({
			token: 'not-a-real-token',
			password: 'a-long-enough-password'
		});
		// Distinguishing "never existed" from "already used" would confirm a token was once real.
		expect(res.status).toBe(400);
	});

	it('refuses after the group is deleted', async () => {
		const owner = await admin();
		const group = await groupOwnedBy(owner.cookie);
		const invitee = `gone-${unique()}@x.io`;
		await invite(owner.cookie, group._id, invitee);
		const token = tokenFor(invitee);

		await client.admin.api
			.teams({ id: group._id })
			.delete(undefined, { headers: { cookie: owner.cookie } });

		const res = await client.admin.api.invitations.accept.post({
			token,
			password: 'a-long-enough-password'
		});
		expect(res.status).toBe(400);
	});

	/*
	 * An invitation issued by somebody who has since lost ownership is an authority that no longer
	 * exists. Honouring it would let a departed owner keep adding people to a group after the fact.
	 */
	it('refuses once the inviting owner is no longer an owner', async () => {
		const founder = await admin();
		const second = await admin();
		const group = await groupOwnedBy(founder.cookie);
		// Made a co-owner through their own accepted invitation, as an owner adds anybody (specs/103).
		await invite(founder.cookie, group._id, second.email, 'owner');
		await client.admin.api.invitations.accept.post({
			token: tokenFor(second.email)
		});

		const invitee = `stale-${unique()}@x.io`;
		await invite(second.cookie, group._id, invitee);
		const token = tokenFor(invitee);

		// The founder demotes the inviter, so their outstanding invitation stops working.
		await client.admin.api
			.teams({ id: group._id })
			.members({ userId: second.userId })
			.patch({ role: 'member' }, { headers: { cookie: founder.cookie } });

		const res = await client.admin.api.invitations.accept.post({
			token,
			password: 'a-long-enough-password'
		});
		expect(res.status).toBe(400);
	});

	it('lets only an owner invite, and only into their own group', async () => {
		const owner = await admin();
		const member = await admin();
		const outsider = await admin();
		const group = await groupOwnedBy(owner.cookie);
		await client.admin.api
			.teams({ id: group._id })
			.members.post(
				{ userId: member.userId, role: 'member' },
				{ headers: { cookie: owner.cookie } }
			);

		expect(
			(await invite(member.cookie, group._id, `x-${unique()}@x.io`)).status
		).toBe(403);
		expect(
			(await invite(outsider.cookie, group._id, `y-${unique()}@x.io`)).status
		).toBe(403);
	});

	it('withdraws a pending invitation before it is accepted', async () => {
		const owner = await admin();
		const group = await groupOwnedBy(owner.cookie);
		const invitee = `revoked-${unique()}@x.io`;
		const sent = await invite(owner.cookie, group._id, invitee);
		const token = tokenFor(invitee);
		const inviteId = answered(sent.data)._id;

		const revoked = await client.admin.api
			.teams({ id: group._id })
			.invitations({ inviteId })
			.delete(undefined, { headers: { cookie: owner.cookie } });
		expect(revoked.status).toBe(200);

		const res = await client.admin.api.invitations.accept.post({
			token,
			password: 'a-long-enough-password'
		});
		expect(res.status).toBe(400);
	});

	it('refuses an acceptance password outside the administrator length bounds without spending the invitation', async () => {
		const owner = await admin();
		const group = await groupOwnedBy(owner.cookie);
		const invitee = `bounds-${unique()}@x.io`;
		await invite(owner.cookie, group._id, invitee);
		const token = tokenFor(invitee);

		const tooShort = await client.admin.api.invitations.accept.post({
			token,
			password: 'x'.repeat(11)
		});
		expect(tooShort.status).toBe(422);

		const tooLong = await client.admin.api.invitations.accept.post({
			token,
			password: 'x'.repeat(201)
		});
		expect(tooLong.status).toBe(422);

		expect(await getUserStore(ADMIN_BUCKET_ID).findByEmail(invitee)).toBeNull();

		const valid = await client.admin.api.invitations.accept.post({
			token,
			password: 'x'.repeat(12)
		});
		expect(valid.status).toBe(200);
	});
});
