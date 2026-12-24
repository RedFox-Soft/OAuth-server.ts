export type AuditedMethod = 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface AuditedAdminRoute {
	readonly action: string;
	readonly method: AuditedMethod;
	readonly path: string;
	readonly targetType: string;
}

/*
 * Every state-changing route of the admin control plane, with the action name and target type its
 * audit entry carries. The constitution requires an immutable record of *every* such action, and an
 * enumeration is the only way a forgotten one becomes a test failure instead of a silent hole:
 * `test/admin/audit_route_classification.spec.ts` compares this table against the mounted route set
 * in both directions.
 *
 * The table is load-bearing, not documentation. `recordAdminAudit` takes an `AuditAction` (the union
 * of the `action` values below) and resolves `targetType` from here — so an action missing from this
 * table cannot compile at the call site, and a target type cannot be mistyped at all.
 *
 * Paths are written in Elysia's declaration form so they compare directly against `elysia.routes`.
 * Matching is exact on (method, path), never a prefix test: `POST /admin/api/projects` and
 * `POST /admin/api/projects/:id/users` are different operations on different entities.
 *
 * Deliberately imports nothing. Anything that transitively imports `lib/adapters/mongodb/db.ts`
 * connects at module scope and is therefore unloadable under test.
 */
const routes = [
	// Unauthenticated by design — first-run setup has no session, so its entry carries the bootstrap
	// actor below rather than an administrator.
	{
		action: 'setup.bootstrap',
		method: 'POST',
		path: '/admin/api/setup',
		targetType: 'AdminUser'
	},

	/*
	 * Declared protected resources. `targetId` is the canonical resource identifier and `targetScope`
	 * the namespace it is unique within — the bucket, or `@root` — so an entry names the audience itself
	 * rather than an opaque id nobody can resolve after the declaration is gone, and says whose it was
	 * now that two tenants may declare the same one.
	 */
	{
		action: 'resource.create',
		method: 'POST',
		path: '/admin/api/projects/:id/resources',
		targetType: 'ProtectedResource'
	},
	{
		action: 'resource.update',
		method: 'PATCH',
		path: '/admin/api/projects/:id/resources/:resourceId',
		targetType: 'ProtectedResource'
	},
	{
		action: 'resource.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/resources/:resourceId',
		targetType: 'ProtectedResource'
	},
	/* A read, audited, as an app's refusals above (specs/134 FR-022). */
	{
		action: 'resource.refusals.read',
		method: 'POST',
		path: '/admin/api/projects/:id/resources/:resourceId/refusals',
		targetType: 'ProtectedResource'
	},

	/*
	 * Which client identities may administer this instance. `targetId` is the permitted identifier URL
	 * or bare host — the identity itself, so an entry stays meaningful after the permission is gone.
	 */
	{
		action: 'mcp.client.permit',
		method: 'POST',
		path: '/admin/api/mcp/clients',
		targetType: 'McpClientPermission'
	},
	{
		action: 'mcp.client.update',
		method: 'PATCH',
		path: '/admin/api/mcp/clients/:entryId',
		targetType: 'McpClientPermission'
	},
	{
		action: 'mcp.client.withdraw',
		method: 'DELETE',
		path: '/admin/api/mcp/clients/:entryId',
		targetType: 'McpClientPermission'
	},

	{
		action: 'client.create',
		method: 'POST',
		path: '/admin/api/projects/:id/clients',
		targetType: 'Client'
	},
	{
		action: 'client.update',
		method: 'PATCH',
		path: '/admin/api/projects/:id/clients/:clientId',
		targetType: 'Client'
	},
	{
		action: 'client.secret.rotate',
		method: 'POST',
		path: '/admin/api/projects/:id/clients/:clientId/secret',
		targetType: 'Client'
	},
	{
		action: 'client.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/clients/:clientId',
		targetType: 'Client'
	},
	/*
	 * Applications in the administrators' project (specs/109): their own routes, so the agent surface can
	 * withhold the writes by name while the project application routes stay published.
	 */
	{
		action: 'admin.application.create',
		method: 'POST',
		path: '/admin/api/administrators/applications',
		targetType: 'Client'
	},
	{
		action: 'admin.application.update',
		method: 'PATCH',
		path: '/admin/api/administrators/applications/:clientId',
		targetType: 'Client'
	},
	{
		action: 'admin.application.secret.rotate',
		method: 'POST',
		path: '/admin/api/administrators/applications/:clientId/secret',
		targetType: 'Client'
	},
	{
		action: 'admin.application.delete',
		method: 'DELETE',
		path: '/admin/api/administrators/applications/:clientId',
		targetType: 'Client'
	},

	{
		action: 'admin.create',
		method: 'POST',
		path: '/admin/api/admins',
		targetType: 'AdminUser'
	},
	{
		action: 'admin.update',
		method: 'PATCH',
		path: '/admin/api/admins/:id',
		targetType: 'AdminUser'
	},
	/*
	 * `admin.deactivate`, not `admin.delete`: the handler sets `active: false` and keeps the row. A
	 * trail that says "delete" for a deactivation is a false statement an investigator would act on.
	 */
	{
		action: 'admin.deactivate',
		method: 'DELETE',
		path: '/admin/api/admins/:id',
		targetType: 'AdminUser'
	},
	/*
	 * The instance-wide privilege — membership of Super administrators — granted and withdrawn by operations
	 * of their own, so the trail and the agent surface give it its own weight rather than folding it into an
	 * ordinary account edit.
	 */
	{
		action: 'admin.superadmin.grant',
		method: 'POST',
		path: '/admin/api/admins/:id/super-admin',
		targetType: 'AdminUser'
	},
	{
		action: 'admin.superadmin.withdraw',
		method: 'DELETE',
		path: '/admin/api/admins/:id/super-admin',
		targetType: 'AdminUser'
	},
	/*
	 * Recovering a colleague (specs/083): ending their console sessions, and resetting their authenticator,
	 * which ends them too. Each its own action, so the trail says which was done to whom.
	 */
	{
		action: 'admin.signout',
		method: 'POST',
		path: '/admin/api/admins/:id/sign-out',
		targetType: 'AdminUser'
	},
	{
		action: 'admin.totp.clear',
		method: 'DELETE',
		path: '/admin/api/admins/:id/totp',
		targetType: 'AdminUser'
	},
	/*
	 * Administrator passkeys (specs/144): personal add/remove from the console header, and super-administrator
	 * revocation of a colleague's passkey(s). Renaming a passkey is not audited (it is the person's own label).
	 */
	{
		action: 'admin.passkey.add',
		method: 'POST',
		path: '/admin/api/me/passkeys/add',
		targetType: 'AdminUser'
	},
	{
		action: 'admin.passkey.remove',
		method: 'DELETE',
		path: '/admin/api/me/passkeys/:passkeyId',
		targetType: 'AdminUser'
	},
	{
		action: 'admin.passkey.revoke',
		method: 'DELETE',
		path: '/admin/api/admins/:id/passkeys/:passkeyId',
		targetType: 'AdminUser'
	},
	{
		action: 'admin.passkey.revoke.all',
		method: 'DELETE',
		path: '/admin/api/admins/:id/passkeys',
		targetType: 'AdminUser'
	},
	{
		action: 'admin.passkey.link.send',
		method: 'POST',
		path: '/admin/api/admins/:id/passkey-link',
		targetType: 'AdminUser'
	},
	/*
	 * A read, audited (specs/137): an administrator's sign-ins hold their network addresses, so which super
	 * administrator read them is kept, once per reader, administrator and day, never what was read.
	 */
	{
		action: 'admin.activity.read',
		method: 'POST',
		path: '/admin/api/admins/:id/activity',
		targetType: 'AdminUser'
	},
	/* The same read over every administrator at once (specs/137): the target is the administrators' project. */
	{
		action: 'admins.activity.read',
		method: 'POST',
		path: '/admin/api/admins/activity',
		targetType: 'UserBucket'
	},

	/*
	 * Groups: the owner of every bucket, and therefore the thing that decides who may reach
	 * one. Membership changes are audited as carefully as container changes, because adding somebody to
	 * a group grants them everything it owns in a single call.
	 */
	{
		action: 'group.create',
		method: 'POST',
		path: '/admin/api/teams',
		targetType: 'Group'
	},
	{
		action: 'group.update',
		method: 'PATCH',
		path: '/admin/api/teams/:id',
		targetType: 'Group'
	},
	{
		action: 'group.delete',
		method: 'DELETE',
		path: '/admin/api/teams/:id',
		targetType: 'Group'
	},
	{
		action: 'group.member.add',
		method: 'POST',
		path: '/admin/api/teams/:id/members',
		targetType: 'Group'
	},
	{
		action: 'group.member.update',
		method: 'PATCH',
		path: '/admin/api/teams/:id/members/:userId',
		targetType: 'Group'
	},
	{
		action: 'group.member.remove',
		method: 'DELETE',
		path: '/admin/api/teams/:id/members/:userId',
		targetType: 'Group'
	},
	/*
	 * Invitations. `invitation.accept` is the only audited action whose actor is not an administrator
	 * acting on the plane: the invitee is not signed in when they accept, so the entry names the account
	 * that has just come into existence.
	 */
	{
		action: 'invitation.create',
		method: 'POST',
		path: '/admin/api/teams/:id/invitations',
		targetType: 'Group'
	},
	{
		action: 'invitation.revoke',
		method: 'DELETE',
		path: '/admin/api/teams/:id/invitations/:inviteId',
		targetType: 'Group'
	},
	{
		action: 'invitation.accept',
		method: 'POST',
		path: '/admin/api/invitations/accept',
		targetType: 'Group'
	},

	{
		action: 'bucket.create',
		method: 'POST',
		path: '/admin/api/projects',
		targetType: 'UserBucket'
	},
	/*
	 * Replaces the former `bucket.settings.update`, which was written only when a registration or
	 * verification field was present — so a rename or a manager reassignment left no trace. One entry
	 * for the whole update, with `attributes` naming what the request set. Historical entries keep the
	 * old action name and stay filterable, because the action filter matches recorded values.
	 */
	{
		action: 'bucket.update',
		method: 'PATCH',
		path: '/admin/api/projects/:id',
		targetType: 'UserBucket'
	},
	/*
	 * Moving a bucket to a different address. Its own action rather than part of `bucket.update`,
	 * because it changes the bucket's issuer identifier and every client integrated with it stops
	 * validating tokens — a consequence that must be filterable on its own, and must not share an
	 * `ordinary` classification with a label rename on the agent surface.
	 */
	{
		action: 'bucket.address.change',
		method: 'POST',
		path: '/admin/api/projects/:id/address',
		targetType: 'UserBucket'
	},
	/*
	 * Moving a bucket, with everything it holds, to another administrator group (specs/075, specs/099). The
	 * entry carries both groups — `ownerGroupId` the one it joined, `formerOwnerGroupId` the one it left —
	 * so each reads it.
	 */
	{
		action: 'bucket.owner.change',
		method: 'PUT',
		path: '/admin/api/projects/:id/owner',
		targetType: 'UserBucket'
	},
	/*
	 * A project moved to another plan (specs/102). Its own action: what a plan allows is what the project's team may
	 * create, and the entry carries the former plan and the new one (`from`, `to`).
	 */
	{
		action: 'bucket.plan',
		method: 'PUT',
		path: '/admin/api/projects/:id/plan',
		targetType: 'UserBucket'
	},
	/*
	 * Since specs/090 a deletion schedules the bucket's destruction thirty days out rather than destroying
	 * it; the action keeps its name, so the trail reads one deletion whichever version wrote it. The
	 * destruction itself is `bucket.purge` — by an administrator's Delete now, or by the server when the
	 * thirty days are up — and a cancelled schedule is `bucket.restore`.
	 */
	{
		action: 'bucket.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id',
		targetType: 'UserBucket'
	},
	{
		action: 'bucket.restore',
		method: 'POST',
		path: '/admin/api/projects/:id/restore',
		targetType: 'UserBucket'
	},
	{
		action: 'bucket.purge',
		method: 'POST',
		path: '/admin/api/projects/:id/purge',
		targetType: 'UserBucket'
	},

	/*
	 * These end-user rows also record `targetScope` (the bucket): their users live in per-bucket storage, so
	 * a bare user id cannot be resolved to an account — not even to an email — without knowing which bucket
	 * to look in. `federation.identity.delete` below is another row of this kind.
	 */
	{
		action: 'enduser.create',
		method: 'POST',
		path: '/admin/api/projects/:id/users',
		targetType: 'EndUser'
	},
	{
		action: 'enduser.update',
		method: 'PATCH',
		path: '/admin/api/projects/:id/users/:uid',
		targetType: 'EndUser'
	},
	{
		action: 'enduser.password.reset',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/password',
		targetType: 'EndUser'
	},
	/* A new login address. `attributes` names the field, never the addresses (specs/082). */
	{
		action: 'enduser.email.change',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/email',
		targetType: 'EndUser'
	},
	/* A verification message an administrator asked to be mailed; its link or code never reaches the trail. */
	{
		action: 'enduser.verification.send',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/verification',
		targetType: 'EndUser'
	},
	{
		action: 'enduser.lock',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/lock',
		targetType: 'EndUser'
	},
	{
		action: 'enduser.unlock',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/unlock',
		targetType: 'EndUser'
	},
	/*
	 * Ending a user's access without changing the account. An upstream identity provider's global token
	 * revocation records the same action under the `upstream:` actor (specs/072), because it does the same.
	 */
	{
		action: 'enduser.signout',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/sign-out',
		targetType: 'EndUser'
	},
	{
		action: 'enduser.totp.clear',
		method: 'DELETE',
		path: '/admin/api/projects/:id/users/:uid/totp',
		targetType: 'EndUser'
	},
	/*
	 * An administrator revokes one of a person's passkeys, or every one (specs/140); either signs the person out
	 * everywhere. The entry counts the passkeys, never names them.
	 */
	{
		action: 'enduser.passkey.revoke',
		method: 'DELETE',
		path: '/admin/api/projects/:id/users/:uid/passkeys/:passkeyId',
		targetType: 'EndUser'
	},
	{
		action: 'enduser.passkey.revoke.all',
		method: 'DELETE',
		path: '/admin/api/projects/:id/users/:uid/passkeys',
		targetType: 'EndUser'
	},
	{
		action: 'enduser.passkey.link.send',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/passkey-link',
		targetType: 'EndUser'
	},
	/*
	 * A link for the person to choose their own password (specs/089). Its link never reaches the trail, and its
	 * acceptance is the person's act, recorded nowhere, as a password reset's is.
	 */
	{
		action: 'enduser.invitation.send',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/invitation',
		targetType: 'EndUser'
	},
	/*
	 * A read, audited (specs/133 FR-025): a person's activity holds their network addresses, so who read it is kept,
	 * once per reader, person and day. Not a change, so the person's Changes tab leaves it out (`AUDITED_READS`).
	 */
	{
		action: 'enduser.activity.read',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/activity',
		targetType: 'EndUser'
	},
	/* An administrator's statement that the person controls their address. */
	{
		action: 'enduser.verified.mark',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/verified',
		targetType: 'EndUser'
	},
	/* Signing the person out of one application, named in the entry's `clientId`. */
	{
		action: 'enduser.application.signout',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/sessions/:clientId/sign-out',
		targetType: 'EndUser'
	},
	/*
	 * The bulk acts (specs/089). One entry per person, never one for the request: each person's history has to
	 * be findable by their own id, and a request's entry would name nobody.
	 */
	{
		action: 'enduser.bulk.deactivate',
		method: 'POST',
		path: '/admin/api/projects/:id/users/bulk/deactivate',
		targetType: 'EndUser'
	},
	{
		action: 'enduser.bulk.activate',
		method: 'POST',
		path: '/admin/api/projects/:id/users/bulk/activate',
		targetType: 'EndUser'
	},
	{
		action: 'enduser.bulk.signout',
		method: 'POST',
		path: '/admin/api/projects/:id/users/bulk/sign-out',
		targetType: 'EndUser'
	},
	{
		action: 'enduser.bulk.delete',
		method: 'POST',
		path: '/admin/api/projects/:id/users/bulk/delete',
		targetType: 'EndUser'
	},
	{
		action: 'enduser.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/users/:uid',
		targetType: 'EndUser'
	},
	/*
	 * Handing a local user to a provisioning connection — from then on the user is read-only to every
	 * administrator, so the act is recorded against the user, with the connection named in `attributes`.
	 */
	{
		action: 'enduser.connection.assign',
		method: 'POST',
		path: '/admin/api/projects/:id/users/:uid/connection',
		targetType: 'EndUser'
	},

	/*
	 * A bucket's groups of end users. Membership is recorded with the member ids, so the trail answers "when
	 * did this person gain or lose this group" — which is what a group means to every relying party reading
	 * the `groups` claim. A SCIM change records the same actions under the connection.
	 */
	{
		action: 'bucketgroup.create',
		method: 'POST',
		path: '/admin/api/projects/:id/groups',
		targetType: 'BucketGroup'
	},
	{
		action: 'bucketgroup.update',
		method: 'PATCH',
		path: '/admin/api/projects/:id/groups/:gid',
		targetType: 'BucketGroup'
	},
	{
		action: 'bucketgroup.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/groups/:gid',
		targetType: 'BucketGroup'
	},
	{
		action: 'bucketgroup.member.add',
		method: 'POST',
		path: '/admin/api/projects/:id/groups/:gid/members',
		targetType: 'BucketGroup'
	},
	{
		action: 'bucketgroup.member.remove',
		method: 'DELETE',
		path: '/admin/api/projects/:id/groups/:gid/members/:uid',
		targetType: 'BucketGroup'
	},
	/* From then on the group is the connection's and read-only to every administrator. */
	{
		action: 'bucketgroup.connection.assign',
		method: 'POST',
		path: '/admin/api/projects/:id/groups/:gid/connection',
		targetType: 'BucketGroup'
	},

	/*
	 * SCIM provisioning connections. The create entry names the provider it binds (the connection's id is
	 * allocated by the store); the rest name the connection. A credential's kind is recorded, its value never
	 * — the issue response is the only place a secret or static token ever appears.
	 */
	{
		action: 'provisioning.connection.create',
		method: 'POST',
		path: '/admin/api/projects/:id/provisioning-connections',
		targetType: 'ProvisioningConnection'
	},
	{
		action: 'provisioning.connection.update',
		method: 'PATCH',
		path: '/admin/api/projects/:id/provisioning-connections/:connectionId',
		targetType: 'ProvisioningConnection'
	},
	{
		action: 'provisioning.connection.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/provisioning-connections/:connectionId',
		targetType: 'ProvisioningConnection'
	},
	/*
	 * Ending a mass-deprovisioning hold (specs/072). The hold itself has no route: the connection records it
	 * under `provisioning.connection.update` with the attribute `hold`, because its record is what changed.
	 */
	{
		action: 'provisioning.connection.release',
		method: 'POST',
		path: '/admin/api/projects/:id/provisioning-connections/:connectionId/release',
		targetType: 'ProvisioningConnection'
	},
	{
		action: 'provisioning.credential.issue',
		method: 'POST',
		path: '/admin/api/projects/:id/provisioning-connections/:connectionId/credentials',
		targetType: 'ProvisioningConnection'
	},
	{
		action: 'provisioning.credential.revoke',
		method: 'DELETE',
		path: '/admin/api/projects/:id/provisioning-connections/:connectionId/credentials/:kind',
		targetType: 'ProvisioningConnection'
	},
	/*
	 * Ending an overlapping previous secret or static token at once (specs/088). An end by itself is not an
	 * act and is not recorded; this one is, before it takes effect.
	 */
	{
		action: 'provisioning.credential.retire',
		method: 'DELETE',
		path: '/admin/api/projects/:id/provisioning-connections/:connectionId/credentials/:kind/previous',
		targetType: 'ProvisioningConnection'
	},

	/*
	 * The outside authorization servers a project vouches for its people to with ID-JAGs (specs/108). The
	 * entries name the connection, the project travels as the scope — as for provisioning connections.
	 */
	{
		action: 'outside.server.create',
		method: 'POST',
		path: '/admin/api/projects/:id/outside-authorization-servers',
		targetType: 'OutsideAuthorizationServer'
	},
	{
		action: 'outside.server.update',
		method: 'PATCH',
		path: '/admin/api/projects/:id/outside-authorization-servers/:serverId',
		targetType: 'OutsideAuthorizationServer'
	},
	{
		action: 'outside.server.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/outside-authorization-servers/:serverId',
		targetType: 'OutsideAuthorizationServer'
	},

	/*
	 * The web apps a project puts sign-in in front of through the operator's own proxy (specs/122). The entries
	 * name the app, the project travels as the scope. `behindproxy` is the word people read in the trail, with no
	 * hyphen and no stored segment it is a prefix of.
	 */
	{
		action: 'behindproxy.create',
		method: 'POST',
		path: '/admin/api/projects/:id/behind-proxy',
		targetType: 'BehindProxyApp'
	},
	{
		action: 'behindproxy.update',
		method: 'PATCH',
		path: '/admin/api/projects/:id/behind-proxy/:appId',
		targetType: 'BehindProxyApp'
	},
	{
		action: 'behindproxy.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/behind-proxy/:appId',
		targetType: 'BehindProxyApp'
	},
	/*
	 * A read, audited (specs/134 FR-022): who an app refused names people, so who read it is kept, once per reader, app
	 * and day. Not a change (`AUDITED_READS`).
	 */
	{
		action: 'behindproxy.refusals.read',
		method: 'POST',
		path: '/admin/api/projects/:id/behind-proxy/:appId/refusals',
		targetType: 'BehindProxyApp'
	},

	/*
	 * Upstream federation providers. `targetType` is the bucket, because a provider has no identity outside
	 * the bucket it belongs to — it is an element of that bucket's document, and an entry naming only
	 * `acme-sso` would not say whose.
	 *
	 * Not gated by `federation.enabled`, unlike the end-user legs: a deployment that switched federation off
	 * must still be able to delete a provider it no longer trusts, and that deletion must still be recorded.
	 */
	{
		action: 'federation.provider.create',
		method: 'POST',
		path: '/admin/api/projects/:id/federation',
		targetType: 'UserBucket'
	},
	{
		action: 'federation.provider.update',
		method: 'PATCH',
		path: '/admin/api/projects/:id/federation/:providerId',
		targetType: 'UserBucket'
	},
	{
		action: 'federation.provider.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/federation/:providerId',
		targetType: 'UserBucket'
	},
	/*
	 * Starting a try of a provider (specs/088): it changes nothing, but it sends somebody's browser to an
	 * upstream with this bucket's credentials, so the start is recorded. Its result is not.
	 */
	{
		action: 'federation.provider.try',
		method: 'POST',
		path: '/admin/api/projects/:id/federation/:providerId/try',
		targetType: 'UserBucket'
	},
	/* One place up or down in the sign-in order; the entry's `from`/`to` are the order before and after. */
	{
		action: 'federation.provider.move',
		method: 'POST',
		path: '/admin/api/projects/:id/federation/:providerId/move',
		targetType: 'UserBucket'
	},
	/*
	 * An addressable bucket's own signing keys. The target is the bucket, the issuer whose keys changed;
	 * which key is a property of the change rather than a managed entity of its own.
	 */
	{
		action: 'bucket.key.generate',
		method: 'POST',
		path: '/admin/api/projects/:id/keys',
		targetType: 'UserBucket'
	},
	{
		action: 'bucket.key.promote',
		method: 'POST',
		path: '/admin/api/projects/:id/keys/:kid/promote',
		targetType: 'UserBucket'
	},
	{
		action: 'bucket.key.retire',
		method: 'DELETE',
		path: '/admin/api/projects/:id/keys/:kid',
		targetType: 'UserBucket'
	},
	/* One entry per act however many keys it touched; the entry's `keys` names each by its role (specs/087). */
	{
		action: 'bucket.key.rotate',
		method: 'POST',
		path: '/admin/api/projects/:id/keys/rotate',
		targetType: 'UserBucket'
	},
	{
		action: 'bucket.key.revoke',
		method: 'POST',
		path: '/admin/api/projects/:id/keys/:kid/revoke',
		targetType: 'UserBucket'
	},
	/*
	 * A project's proxy keys (specs/124): the target is the project, as for its signing keys; the key's id rides
	 * beside it. The key itself is never in the trail.
	 */
	{
		action: 'bucket.proxykey.issue',
		method: 'POST',
		path: '/admin/api/projects/:id/proxy-keys',
		targetType: 'UserBucket'
	},
	{
		action: 'bucket.proxykey.withdraw',
		method: 'DELETE',
		path: '/admin/api/projects/:id/proxy-keys/:keyId',
		targetType: 'UserBucket'
	},
	/*
	 * Severing one account's upstream identity. An end-user target, so it carries `targetScope` — the fifth
	 * row to do so, for the same reason as the other four: these users live in per-bucket storage, and a bare
	 * user id resolves to nobody, not even to an email, without knowing which bucket to look in.
	 */
	{
		action: 'federation.identity.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/users/:uid/identities/:providerId',
		targetType: 'EndUser'
	},

	/*
	 * Connected services (specs/117): a project's own registrations at other providers, then one person's account
	 * at one of them. The account row is an end-user target and carries `targetScope`, as the rows above do. The
	 * person's own connect and disconnect are recorded too, through the end-user audit with this same action.
	 */
	{
		action: 'connected.service.create',
		method: 'POST',
		path: '/admin/api/projects/:id/connected-services',
		targetType: 'UserBucket'
	},
	{
		action: 'connected.service.update',
		method: 'PATCH',
		path: '/admin/api/projects/:id/connected-services/:serviceId',
		targetType: 'UserBucket'
	},
	{
		action: 'connected.service.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/connected-services/:serviceId',
		targetType: 'UserBucket'
	},
	{
		action: 'connected.account.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/users/:uid/connected-accounts/:accountId',
		targetType: 'EndUser'
	},

	{
		action: 'jwks.generate',
		method: 'POST',
		path: '/admin/api/jwks',
		targetType: 'jwks'
	},

	/*
	 * Encryption at rest (specs/116). The target is the instance's one keyring; no entry carries key material.
	 * The setup confirmation is unauthenticated like setup and records the bootstrap actor.
	 */
	{
		action: 'keyring.generate',
		method: 'POST',
		path: '/admin/api/keyring',
		targetType: 'Keyring'
	},
	{
		action: 'keyring.backup.confirm',
		method: 'POST',
		path: '/admin/api/keyring/backup-confirmation',
		targetType: 'Keyring'
	},
	{
		action: 'setup.keyring.confirm',
		method: 'POST',
		path: '/admin/api/setup/keyring-confirmation',
		targetType: 'Keyring'
	},
	{
		action: 'jwks.promote',
		method: 'POST',
		path: '/admin/api/jwks/:kid/promote',
		targetType: 'jwks'
	},
	{
		action: 'jwks.retire',
		method: 'DELETE',
		path: '/admin/api/jwks/:kid',
		targetType: 'jwks'
	},
	{
		action: 'jwks.rotate',
		method: 'POST',
		path: '/admin/api/jwks/rotate',
		targetType: 'jwks'
	},
	{
		action: 'jwks.revoke',
		method: 'POST',
		path: '/admin/api/jwks/:kid/revoke',
		targetType: 'jwks'
	},

	/* The plan catalogue (specs/102), instance-wide: these entries belong to no team. */
	{
		action: 'plan.create',
		method: 'POST',
		path: '/admin/api/plans',
		targetType: 'Plan'
	},
	{
		action: 'plan.update',
		method: 'PATCH',
		path: '/admin/api/plans/:id',
		targetType: 'Plan'
	},
	{
		action: 'plan.delete',
		method: 'DELETE',
		path: '/admin/api/plans/:id',
		targetType: 'Plan'
	},
	{
		action: 'settings.update',
		method: 'PUT',
		path: '/admin/api/settings',
		targetType: 'ApplicationConfig'
	},
	{
		action: 'smtp.settings.update',
		method: 'PUT',
		path: '/admin/api/settings/smtp',
		targetType: 'SmtpSettings'
	},
	/*
	 * Changes nothing, and is recorded all the same: it makes this server send mail, and which administrator
	 * did, and when, is the question the trail answers about every outbound act.
	 */
	{
		action: 'smtp.settings.test',
		method: 'POST',
		path: '/admin/api/settings/smtp/test',
		targetType: 'SmtpSettings'
	},
	/*
	 * Changes nothing, and is recorded all the same, as the SMTP test is (specs/129 research R11): an administrator
	 * looked up what FoxTrust's snapshot says about an address. The record says who and when, never the address.
	 */
	{
		action: 'networkfacts.lookup',
		method: 'POST',
		path: '/admin/api/network-facts/lookup',
		targetType: 'NetworkFacts'
	},
	{
		action: 'sentry.settings.update',
		method: 'PUT',
		path: '/admin/api/settings/sentry',
		targetType: 'ApplicationConfig'
	},

	/*
	 * Purging recorded faults. Audited even though what it destroys is diagnostic rather than
	 * operational: it is an irreversible deletion an administrator chose, and the trail is the only place
	 * that survives it. The count of what went is recorded separately — the trail has no update path, so
	 * the entry written before the purge can only ever state an intention.
	 */
	{
		action: 'error.purge',
		method: 'DELETE',
		path: '/admin/api/errors',
		targetType: 'ErrorRecord'
	},
	{
		action: 'migration.job.create',
		method: 'POST',
		path: '/admin/api/projects/:id/migrations',
		targetType: 'MigrationJob'
	},
	{
		action: 'migration.job.acknowledge',
		method: 'PATCH',
		path: '/admin/api/projects/:id/migrations/:jobId/acknowledgements',
		targetType: 'MigrationJob'
	},
	{
		action: 'migration.job.apply',
		method: 'POST',
		path: '/admin/api/projects/:id/migrations/:jobId/apply',
		targetType: 'MigrationJob'
	},
	{
		action: 'migration.job.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/migrations/:jobId',
		targetType: 'MigrationJob'
	},
	{
		action: 'migration.lazy.configure',
		method: 'PUT',
		path: '/admin/api/projects/:id/migrations/lazy-password',
		targetType: 'UserBucket'
	},
	{
		action: 'migration.lazy.toggle',
		method: 'PATCH',
		path: '/admin/api/projects/:id/migrations/lazy-password/state',
		targetType: 'UserBucket'
	},
	{
		action: 'migration.lazy.delete',
		method: 'DELETE',
		path: '/admin/api/projects/:id/migrations/lazy-password',
		targetType: 'UserBucket'
	},
	{
		action: 'migration.lazy.finalize',
		method: 'POST',
		path: '/admin/api/projects/:id/migrations/lazy-password/finalize',
		targetType: 'UserBucket'
	}
] as const satisfies readonly AuditedAdminRoute[];

export const auditedAdminRoutes: readonly AuditedAdminRoute[] = routes;

/*
 * Audited actions that no admin route performs. Registering an administrator account happens at the
 * public registration page, not under /admin/api, yet it creates an account that can sign in to the
 * console — exactly the kind of change the trail exists for. Declared here rather than bolted onto the
 * route table so the drift guard, which compares the table against mounted admin routes, keeps meaning
 * what it says.
 *
 * Turning password sign-in to the console back on from the server is the other (specs/080): the way back in
 * when every identity provider of the administrators' bucket fails while passwords are off, run by an operator
 * with server access, with no administrator signed in to attribute it to.
 */
const nonRouteActions = [
	{ action: 'admin.register', targetType: 'AdminUser' },
	{ action: 'admin.passwordsignin.restore', targetType: 'UserBucket' },
	/* Importing a verification-only public key for a migration window (specs/148); no HTTP route yet. */
	{ action: 'bucket.key.import', targetType: 'UserBucket' },
	/* A person connecting their own account from the account page (specs/117); no admin route does this. */
	{ action: 'connected.account.connect', targetType: 'EndUser' },
	/* A person letting an application use one of their accounts, or withdrawing it (specs/118); the account page only. */
	{ action: 'connected.account.consent', targetType: 'EndUser' },
	/*
	 * A person's own two-step verification (specs/126), from the account page or the "This wasn't me" link; no admin
	 * route does these. An administrator's removal stays `enduser.totp.clear`.
	 */
	{ action: 'enduser.totp.enrol', targetType: 'EndUser' },
	{ action: 'enduser.totp.replace', targetType: 'EndUser' },
	{ action: 'enduser.totp.remove', targetType: 'EndUser' },
	{ action: 'enduser.totp.disown', targetType: 'EndUser' },
	/*
	 * A person's own passkeys (specs/139), from the account page or the "This wasn't me" link; no admin route does these.
	 * An administrator's revocation is `enduser.passkey.revoke` or `.revoke.all`. Renaming one is not audited: it is the
	 * person's own label.
	 */
	{ action: 'enduser.passkey.add', targetType: 'EndUser' },
	{ action: 'enduser.passkey.remove', targetType: 'EndUser' },
	{ action: 'enduser.passkey.disown', targetType: 'EndUser' },
	/* Confirming a passkey made after a password alone (specs/141), by its mailed link or after a strong sign-in. */
	{ action: 'enduser.passkey.confirm', targetType: 'EndUser' },
	/* An administrator disowning a passkey via the "This wasn't me" email link (specs/144); public endpoint. */
	{ action: 'admin.passkey.disown', targetType: 'AdminUser' }
] as const satisfies readonly { action: string; targetType: string }[];

export const nonRouteAuditActions: readonly {
	readonly action: string;
	readonly targetType: string;
}[] = nonRouteActions;

export type AuditAction =
	| (typeof routes)[number]['action']
	| (typeof nonRouteActions)[number]['action'];

/*
 * Audited actions that change nothing: reads whose reader is kept because what they read is sensitive (an address
 * looked up, a person's activity). A list of what was changed — a person's Changes tab — leaves them out
 * (`changesOnly` on the audit list); the audit page shows them with everything else.
 */
export const AUDITED_READS: readonly AuditAction[] = [
	'networkfacts.lookup',
	'enduser.activity.read',
	'admin.activity.read',
	'admins.activity.read',
	'behindproxy.refusals.read',
	'resource.refusals.read'
];
export type AuditTargetType =
	| (typeof routes)[number]['targetType']
	| (typeof nonRouteActions)[number]['targetType'];

/*
 * Mutating admin routes that deliberately write no audit entry. Enumerated rather than defaulted, so
 * excluding one is a reviewable edit and the drift guard can pin the set exactly.
 *
 * Each touches only the caller's own standing and nothing else, which is the shared reason: the trail is
 * a record of changes to managed entities, and an entry for something that changed none of them is a
 * row an investigator has to read past. No exclusion is surfaced to a caller, so the reason lives here
 * rather than as a field.
 *
 * `POST /admin/api/logout` ends the caller's own session: session lifecycle, not a change to a managed
 * entity. Authentication-event logging would be its own feature.
 *
 * `PUT /admin/api/scope` points the console at one of the groups the caller already belongs to. It
 * grants nothing — a member can only switch to a group they are in, and a super administrator reaches
 * every container without switching — so there is no access event to record. The question an entry
 * would have answered, which scope a change was made from, is already answered by `ownerGroupId` on
 * that change's own entry, recorded at the time and never re-derived.
 *
 * `POST /admin/api/me/verification` mails the caller a verification message for their own address. It
 * changes nothing; the account becomes verified at the public verification endpoint, where whoever holds
 * the mailbox completes it, so there is no administrative change here to attribute.
 *
 * Personal passkey ceremony preparation, email confirmation links, and label renames (specs/144): preparing
 * WebAuthn options or mailing a confirmation link changes no credential; renaming one's own passkey is a
 * personal label, matching end-user passkey renames. Actual additions and removals ARE audited above.
 */
export const excludedAdminRoutes: readonly {
	readonly method: AuditedMethod;
	readonly path: string;
}[] = [
	{ method: 'POST', path: '/admin/api/logout' },
	{ method: 'PUT', path: '/admin/api/scope' },
	{ method: 'POST', path: '/admin/api/me/verification' },
	{ method: 'POST', path: '/admin/api/me/passkeys/add-link' },
	{ method: 'POST', path: '/admin/api/me/passkeys/add/options' },
	{ method: 'PATCH', path: '/admin/api/me/passkeys/:passkeyId' },
	{ method: 'POST', path: '/admin/api/me/passkeys/:passkeyId/remove-link' },
	/* Read-only pre-submit inspection of a candidate MCP client identity; mutates nothing (specs/146). */
	{ method: 'POST', path: '/admin/api/mcp/clients/inspect' }
];

/*
 * Actor recorded for first-run setup, which has no session to attribute. Distinguishable from every
 * real actor without a lookup: a real actorEmail always contains '@', a real actorId is a UUID or
 * nanoid, and neither ever contains ':'.
 */
export const BOOTSTRAP_ACTOR = 'system:bootstrap';

/*
 * Actor recorded for a change a schema migration made (`bun run db:migrate`), which has no session either.
 * The bootstrap's convention — a ':' and no '@' — so it is told apart from an administrator without a
 * lookup.
 */
export const MIGRATION_ACTOR = 'system:migration';

/*
 * Actor recorded when the server destroys a bucket whose thirty days of scheduled deletion ran out
 * (specs/090) — nobody asked at that moment, so nobody is named. The bootstrap's convention.
 */
export const RETENTION_ACTOR = 'system:retention';

/*
 * Actor recorded when `bun run admin:replace-root-keys` replaces root keys the keyring cannot open (specs/116):
 * the console sign-in needs those keys, so no administrator can be signed in to do it. The bootstrap's
 * convention.
 */
export const KEYRING_RECOVERY_ACTOR = 'system:keyring-recovery';

/*
 * Prefix of the actor recorded for a change a SCIM provisioning connection made: `connection:<id>`. The
 * bootstrap's convention, so it too is told apart from a person without a lookup.
 */
export const CONNECTION_ACTOR_PREFIX = 'connection:';

/*
 * Prefix of the actor recorded when a bucket's upstream identity provider asked for a user's access to
 * end: `upstream:<bucketId>:<providerId>` (specs/072).
 */
export const UPSTREAM_ACTOR_PREFIX = 'upstream:';

/*
 * Prefix of the actor recorded when an end user removed an application's access from their own
 * connected-applications page: `enduser:<bucketId>:<accountId>` (specs/095). The bucket is named because an
 * account id is unique only within its bucket.
 */
export const ENDUSER_ACTOR_PREFIX = 'enduser:';

/* Target ids of the singleton configuration documents, which have no entity id of their own. */
export const SETTINGS_TARGET_ID = 'settings';
export const SMTP_TARGET_ID = 'smtp';
export const SENTRY_TARGET_ID = 'sentry';
export const NETWORK_FACTS_TARGET_ID = 'network-facts';

/*
 * `<entity>[.<aspect>].<verb>`, lowercase. Pinned by the drift guard so the trail can be filtered by
 * action without knowing which subsystem wrote the entry.
 */
export const AUDIT_ACTION_PATTERN = /^[a-z]+(?:\.[a-z]+)+$/;

const targetTypeByAction = new Map<string, string>(
	[...routes, ...nonRouteActions].map((entry) => [
		entry.action,
		entry.targetType
	])
);

// The only source of an entry's targetType. Callers pass the action; they cannot pass a target type.
export function auditTargetTypeFor(action: AuditAction): string {
	const targetType = targetTypeByAction.get(action);
	if (!targetType) {
		// Unreachable while AuditAction is derived from these tables; kept so a future non-literal
		// caller fails loudly instead of writing an entry with an empty target type.
		throw new Error(`no audited admin route declares the action: ${action}`);
	}
	return targetType;
}

export function auditRouteFor(
	method: string,
	path: string
): AuditedAdminRoute | undefined {
	return routes.find((route) => route.method === method && route.path === path);
}

export function isExcludedAdminRoute(method: string, path: string): boolean {
	return excludedAdminRoutes.some(
		(route) => route.method === method && route.path === path
	);
}
