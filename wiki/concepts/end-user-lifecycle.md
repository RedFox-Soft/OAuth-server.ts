---
type: concept
title: 'End-user lifecycle: ending access, the local lock, provisioned users'
tags: [architecture, contract, gotcha, oidc]
sources: [oauth-server-codebase]
created: 2026-10-06
updated: 2026-11-19
graph:
  node_type: concept
  relationships:
    - predicate: depends_on
      object: concept:deletion-and-revocation
    - predicate: depends_on
      object: concept:account-resolution
---

# End-user lifecycle: ending access, the local lock, provisioned users

Spec 069 — part 1 of 4 of SCIM provisioning. It added no protocol surface; it made deactivation actually
end access, gave the user record a provisioned identity, and moved every rule about changing an end user
into one service so the admin API today and provisioning tomorrow obey the same ones.

## Deactivation used to revoke nothing

Before 069, `active: false` was enforced only lazily, at the next account resolution
([[account-resolution]]): sign-in, refresh, device and CIBA were refused, but every session stayed alive,
an opaque access token answered `active: true` at introspection until it expired, and no relying party was
told. An administrator responding to a compromised account had no way to end access *now*.

Now deactivation, the local lock and deletion all run `revokeAccountAccess`
(`lib/end_users/revoke_access.ts:51`) — and, since spec 072, so does **"sign out everywhere"**
(`revokeEndUserAccess`, `lib/end_users/service.ts:318`), which ends access without writing any flag, for an
administrator and for a project's upstream provider through [[global-token-revocation]], and since spec 135 for the
person themselves from Recent sign-ins (`signOutOwnAccount`, recorded as `enduser.signout` with
`viaSurface: 'self-service'`, [[connected-apps-page]]) — in this order:

1. The caller has already written the flag, so account resolution refuses the user from that moment.
2. **Back-channel logout for every session** (`notifyRelyingParties`, `revoke_access.ts:17`). Sessions are
   read *before* the sweep because a logout token carries the session's `sid`, and the session record is
   the only place that holds it. Reading needed a new adapter method, `findByOwner` — until then the only
   way to enumerate a principal's records was to destroy them (`destroyByOwner`). Delivery failures never
   stop the operation; they surface as `backchannel.error`, as on a full sign-out.
3. **Sweep every account-owned area** (`sweepAccountOwned`, `lib/helpers/cascade.ts:134`), derived from
   the inventory's owner declarations, so an area added later is included by construction — the same
   engine as [[deletion-and-revocation]]. Email-addressed areas (login and reset throttles) are *not*
   swept: they are rate limits, not access, and clearing a login throttle on an account under attack
   would reset the brute-force counter mid-incident. Nor are a person's **connected accounts** (spec 117):
   that store is declared unowned on purpose so a lock keeps them, and only deleting the person, the service
   or the project removes them ([[connected-services]]). Nor are a person's **passkeys** (spec 139): unowned for
   the same reason, kept through a lock, a deactivation, a sign-out everywhere and a confirmed reset, and removed by
   hand only by deleting the person, destroying the project, an unconfirmed account's completed reset and an
   invitation reclaim ([[passkeys]]). A **conditional** passkey (spec 141, made at the offer after a password alone)
   also goes with any completed reset, a password an administrator sets, and "This wasn't me".

Introspection needed no change: it already answers `active: false` once the grant behind a token is gone
(`lib/actions/introspection.ts:134`).

**Reactivation restores nothing.** Grants are swept, so consents go with them; the user signs in and
consents afresh. IPSIE requires "all access mechanisms and authorizations" to be deactivated.

**The one thing this cannot reach** is a JWT access token a resource server validates locally — it lives to
its own expiry: the declared resource's `accessTokenTTL`, which a declaration that names none stores as 900 s
(`lib/adapters/mongodb/protectedResourceStore.ts:66`, the same in the other two stores) and an administrator may
raise to a day (`lib/admin/resources/schema.ts:23`). IPSIE SL2 allows 15 minutes for tokens not bound to a key, so
the default meets it and a raised value does not. (Corrected 2026-10-08: this said "1 h by default", which is
`ttl.AccessToken`'s fallback in `lib/configs/liveTime.ts:47` for a token with no declared resource — and such a
token is opaque, so it never reaches a resource server to be validated locally.)

### A partial sweep answers 500, not an audit detail

The obvious design — put the sweep report in the audit entry — is impossible: the entry is written
*before* the change ([[admin-audit-trail]]) and the trail is append-only. So a deactivation or lock whose
sweep left an area answers `500` with `failedAreas`, exactly as clearing an authenticator and deleting a
user already did. The user is unable to sign in either way, and deactivating again sweeps again — which is
why re-deactivating an inactive user is allowed rather than a no-op.

## One predicate decides whether a user may sign in

`canSignIn` (`lib/end_users/can_sign_in.ts:11`) — `active && !lockedLocally` — is used by account
resolution (`lib/addon/account.ts:61`), the password door (`lib/interactions/index.ts:824`), the federated
door (`:1202`), federation linking and provisioning, and both password-reset steps. Two copies of "is this
user allowed" drift, and the drifted one is the door a locked user walks through.

## The lock is not `active`

`active` belongs to whoever manages the user — an administrator for a local user, the provisioning
connection for a provisioned one. A local deactivation of a provisioned user would be undone by that
connection's next sync (`active: true`), so it cannot be the emergency control. `lockedLocally` is a
separate field that only the admin routes (and MCP through them) set or clear
(`lib/end_users/service.ts:306`, `:381`); nothing a connection sends reaches it.

This is a **deliberate departure from IPSIE AL2**, which forbids local changes to identity-service-managed
users. It touches sign-in only, never the profile, and exists because an incident response must not wait
on an external system. `project_user_unlock` is `high` in the MCP catalogue — it re-admits an account an
administrator judged compromised — while `project_user_lock` is `ordinary`, like deactivation.

## Provisioned users are read-only here

A user with `provisionedBy` set belongs to that connection. An administrator's update, password reset or
delete is refused with 409 naming the connection, before the audit write, so a refusal leaves no entry
(`assertActorMayChange`, `service.ts`). A connection reaches only its own users; another connection's, or
a local one, answers 404 to it. Clearing an authenticator stays allowed — it is account recovery, not a
profile edit — and since 2026-11-10 it is a service operation too (`clearEndUserAuthenticator`), so an
account that does not exist is refused before the audit write. Revoking a person's passkeys (spec 140,
`revokePasskey` / `revokeAllPasskeys`) is allowed on the same ground: a passkey is a credential of this server that no
connection sends. Unlike clearing an authenticator, a revocation signs the person out everywhere through
`revokeAccountAccess`, since whoever holds the passkey may be signed in with it ([[passkeys]]).

**Why `provisionedBy` and not `managedBy`.** `managedBy` is the name of a retired ownership field (the
manager list that team ownership replaced). A new field with the old name would have read as that field
come back. (Until 2026-10-06 a guard, `test/admin/retired_migration.spec.ts`, failed on the identifier
anywhere in code; it was removed under Principle V — it tested that removed code stayed removed, which no
audience depends on.)

## Uniqueness rides on derived scalar keys

`userName` is unique per project **case-insensitively**; `externalId` is unique **per connection**
(RFC 7643 §3.1 scopes it to the provisioning domain). Both are stored exactly as sent, and beside them
the store keeps a derived key (`lib/adapters/end_user_keys.ts`) that the unique indexes hold
(`lib/consts/storage_inventory.ts:287-288`):

## Migration import and password hash upgrades (spec 148)

`importEndUser` (`lib/end_users/import.ts`) creates an account atomically with its preserved `sub` (`_id`),
`federated` links, and sealed `totp` secret in a single `UserStore.create` insert (widened `EndUserCreateFields`),
rejecting duplicate explicit ids as `DuplicateEndUserError('id')` and refusing `ADMIN_BUCKET_ID` or
scheduled-deletion projects. `verified` defaults to `false` unless explicitly `true`, and accounts imported
without a `passwordHash` are marked `passwordSet: false`. `verifyPassword` (`lib/helpers/password.ts`) verifies
five modern hash families (`argon2`, `bcrypt`, `pbkdf2-sha256/512`, `scrypt`, `firebase-scrypt`) with canonical
lowercase PHC strings and DoS cost bounds, rejecting weak legacy hashes (`md5`, `sha1`, raw `sha256`/`sha512`).
On first valid password sign-in, non-native hashes transparently upgrade to native Argon2id via
`UserStoreInstance.compareAndSwapPassword` so a concurrent reset is never overwritten and a transient write
failure never fails the sign-in.

- `userNameKey` — NFC-normalised lowercase. A collation would behave differently on MongoDB and PostgreSQL
  and need a divergence entry; a stored key is plain equality on both.
- `externalIdKey` — `` `${provisionedBy}:${externalId}` ``. The obvious compound `{ provisionedBy,
  externalId }` index cannot be made correct with `sparse`: MongoDB indexes a compound sparse index for
  any document holding *either* field, so two users of one connection without an identifier collide on
  `(connection, null)`. That needs a `partialFilterExpression`, which `IndexSpec` deliberately does not
  model — the same trade-off the federated-identity index records. A single scalar needs only `sparse`.

The keys never leave the server (`presentUser` strips them) and are never accepted from a caller; the store
recomputes them on every write that touches an identity field. `database/verify_end_user_identity.ts`
proves the indexes against real MongoDB and PostgreSQL, including the race for one external identifier.

## An address change, and what a verification message proves (spec 082)

An administrator changes a local person's login address through its own route,
`POST /admin/api/projects/:id/users/:uid/email` (`lib/admin/users-end/routes.ts:442`), rather than through the
PATCH beside it: it is `high` for agents (`project_user_email_change`), because the address is where password
reset and verification mail go. The service refuses an address another account in the project holds **before**
the audit write, with `field: 'email'` (`lib/end_users/service.ts:198`) — the store's unique index still decides
a race, but the ordinary taken address is a refusal, not an audited change, and SCIM's address changes get the
same pre-check. A changed address is unverified whoever typed it, as it already was for SCIM. The entry names
the field (`attributes: ['email']`), never the addresses: they are personal data and the trail outlives the
account.

**Security fix found on the way.** `verifyLink` and `verifyCode` marked the account verified without comparing
the challenge's address with the account's current one, so a link mailed to an *old* address verified the
*new* one — for an administrator's, a connection's and now the console's changes alike. Both now refuse unless
the account still holds the address the challenge was sent to (`addressStillHeld`,
`lib/verification/challenge.ts:144`), and the refusal is the same `invalid` an unknown or spent token gets, so
it says nothing about whether the address changed. Proved by `test/email_verification/address_change.spec.ts`.

An administrator's **resend** (`POST …/users/:uid/verification`, `routes.ts:376`) mails a fresh message through
`sendOnDemand` with `reuseOutstanding: false` and answers 204 with no body — never the link or the code, since
proving the address is the mailbox holder's act. Every refusal that can be known first (already verified, mail
not configured, the cooldown via `sendRateRefused`, `challenge.ts:268`) is decided before the audit entry, so the
trail records sends that were attempted.

**`passwordSet`.** The unusable password a password-less account holds (`lib/helpers/unusable_password.ts`) cannot
be told from a real hash afterwards, so whether a password anyone chose opens an account is a stored marker
(`lib/adapters/types.ts:144`): `true` on a create with a password, on every administrator's set
(`service.ts:257`), on registration (`lib/interactions/index.ts:1466`) and on a completed reset
(`lib/password_reset/challenge.ts:274`); `false` on a password-less create — an administrator's or SCIM's
(`service.ts:158`) and a federated sign-in's just-in-time account (`lib/federation/resolve.ts:339`, in `applyDecision` since spec 088). Accounts
written before it carry none, and a reader says nothing rather than guess. Setting a password can also sign the
person out everywhere in the same request (`signOut`, `service.ts:244`), through the same `revokeAccountAccess`
the "sign out everywhere" route runs.

## Profile → claims is this server's own table

No specification maps SCIM attributes to OIDC claims. The table lives in `lib/consts/profile_claims.ts`
(`userName` → `preferred_username`, given/family/middle name, `nickName`, `locale`, `timezone` →
`zoneinfo`, primary phone → `phone_number`). Until spec 089 it was merged in `findAccount` *before* the stored
`claims`, so an administrator's claim won. Since spec 089 the stored claims go first and the claims the profile sets
win (`lib/addon/account.ts:113`), and a local user's profile is editable too ([[end-user-support]]).

**Gotcha found while planning:** the default claims setting mapped no `profile` or `phone` scope, so no
profile claim — including ones an administrator stored — reached a token on a default instance. The default
now carries the OIDC Core §5.4 lists; an instance that saved its claims setting keeps what it saved, because
the stored object replaces the default whole (the same trap [[amr-reporting]] records). The same fix missed
`email`: until 1.0.1 a default instance advertised no `email` scope, so no application received `email` or
`email_verified` (`lib/configs/application.ts:757`). Found on production after a fresh `db:setup`, because the
test configs all declare their own `email` scope and hid it.

## Related

- [[deletion-and-revocation]] — the cascade engine this reuses, and the three operations it distinguishes.
- [[account-resolution]] — where `canSignIn` is enforced on every token issuance.
- [[admin-audit-trail]] — why the sweep report cannot be in the entry.
- [[upstream-federation]] — the sign-in path provisioned users use, through the correlation step part 2 added.
- [[scim-provisioning]] — part 2 (spec 070): connections now exist, write through this service as the
  `connection` actor, and `createEndUser` writes the identity fields in one insert (it used a follow-up
  update, which left a half-made account behind whenever that update collided).

How the console presents these acts — the paged list, the person's page, one request per save — is
[[project-users-workspace]].
