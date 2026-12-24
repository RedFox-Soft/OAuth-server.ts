import { randomBytes } from 'node:crypto';

import {
	adapter,
	getBucketGroupStore,
	getPasskeyStore,
	getUserStore
} from '../adapters/index.js';
import {
	DuplicateEndUserError,
	type EndUserPatch,
	type EndUserProfile,
	type Passkey,
	type User,
	type UserBucket
} from '../adapters/types.js';
import { ApplicationConfig } from '../configs/application.js';
import {
	cascadeForAccount,
	endSessionsForAccount,
	type CascadeResult
} from '../helpers/cascade.js';
import { clearAttempts } from '../totp/verify.js';
import { emailScopedId } from '../helpers/email_scoped_id.js';
import epochTime from '../helpers/epoch_time.js';
import { RESERVED_CLAIMS } from '../consts/reserved_claims.js';
import { unusablePassword } from '../helpers/unusable_password.js';
import { mailDeliveryConfigured } from '../mail/mailer.js';
import {
	invite,
	inviteRetryAfter,
	type InviteOutcome
} from '../password_reset/challenge.js';
import { backchannelLogoutFor } from '../shared/destroy_session.js';
import { discardPending } from '../verification/challenge.js';
import { canSignIn } from './can_sign_in.js';
import { changedProfileFields, validateProfile } from './profile_validation.js';
import {
	endGrants,
	notifyRelyingParties,
	revokeAccountAccess
} from './revoke_access.js';
import { grantsIn, sessionsIn } from './sessions.js';
import { lookup, type Language } from '../i18n/languages.js';
import { storedLocaleRanges } from '../i18n/resolve.js';
import { destroyConnectedAccountsOf } from '../connected_services/accounts.js';
import { forgetNotMeLinksOf } from '../totp/not_me_links.js';
import { forgetPersonActivity } from '../person_activity/forget.js';

/*
 * Every change to an end user, whichever surface it arrives through — the admin API (and MCP, which
 * dispatches into it) today, provisioning tomorrow. The rules live here so they hold however a change
 * arrives; a surface only authenticates its caller, names it as an actor, and records the audit entry.
 *
 * Audit-first survives the move by inversion: each operation takes the surface's `record` and calls it
 * after every refusal and before the first write. So a refused change writes no entry, and no change is
 * written without one.
 */

export type EndUserActor =
	{ kind: 'admin' } | { kind: 'connection'; connectionId: string };

/* Called once, after every check has passed and before anything is written. */
export type RecordChange = () => Promise<unknown>;

/* What an update changed that its entry names: the profile fields an edit replaced, as `profile.<field>`. */
export interface UpdateRecordDetail {
	profileFields: string[];
}

export class EndUserError extends Error {
	readonly status: 403 | 404 | 409 | 422;
	/* The input field the refusal is about, when one field is the whole reason — so a form can mark it. */
	readonly field?: string;

	constructor(status: 403 | 404 | 409 | 422, message: string, field?: string) {
		super(message);
		this.name = 'EndUserError';
		this.status = status;
		if (field !== undefined) this.field = field;
	}
}

function assertClaimsAssignable(claims: Record<string, unknown> | undefined) {
	if (!claims) return;
	const reserved = Object.keys(claims).filter((name) =>
		RESERVED_CLAIMS.includes(name)
	);
	if (reserved.length) {
		throw new EndUserError(
			422,
			`claims the server derives cannot be set on an account: ${reserved.join(', ')}`
		);
	}
}

/*
 * An external identifier names something inside a provisioning domain (RFC 7643 §3.1); without the
 * connection that issued it, it names nothing and its uniqueness cannot be scoped.
 */
function assertExternalIdScoped(
	externalId: string | undefined,
	provisionedBy: string | undefined
) {
	if (externalId !== undefined && provisionedBy === undefined) {
		throw new EndUserError(
			422,
			'an external identifier needs the connection that manages the user'
		);
	}
}

/* The store's uniqueness refusal, in the words the admin API has always used for the email case. */
function duplicateAsError(error: unknown): never {
	if (error instanceof DuplicateEndUserError) {
		throw new EndUserError(409, `${error.field} already exists`, error.field);
	}
	throw error;
}

async function existing(bucketId: string, id: string): Promise<User> {
	const user = await getUserStore(bucketId).find(id);
	if (!user) throw new EndUserError(404, 'user not found');
	return user;
}

/*
 * Who may change this record. A provisioned user's source of truth is the connection that provisioned it, so an
 * administrator here is refused — a local edit would be overwritten on the connection's next sync, silently
 * (IPSIE AL2). A connection reaches only its own users; another connection's, or a local one, does not exist
 * as far as it can tell. The local lock is not a change of this kind and is not checked here.
 */
function assertActorMayChange(actor: EndUserActor, user: User): void {
	if (actor.kind === 'admin') {
		if (user.provisionedBy !== undefined) {
			throw new EndUserError(
				409,
				`user is managed by connection ${user.provisionedBy}`
			);
		}
		return;
	}
	if (user.provisionedBy !== actor.connectionId) {
		throw new EndUserError(404, 'user not found');
	}
}

export interface CreateEndUserInput {
	/* Allocated by the caller so the audit entry can name the account before it exists. */
	id: string;
	email: string;
	/* Absent ⇒ an account no password opens (sign-in through federation, or a reset later). */
	password?: string;
	verified?: boolean;
	claims?: Record<string, unknown>;
	userName?: string;
	externalId?: string;
	profile?: EndUserProfile;
	/* Absent ⇒ active. A new account holds no session or token, so creating it inactive ends nothing. */
	active?: boolean;
}

export async function createEndUser(
	bucket: UserBucket,
	actor: EndUserActor,
	input: CreateEndUserInput,
	record: RecordChange
): Promise<User> {
	assertClaimsAssignable(input.claims);
	const provisionedBy =
		actor.kind === 'connection' ? actor.connectionId : undefined;
	assertExternalIdScoped(input.externalId, provisionedBy);

	const store = getUserStore(bucket._id);
	if (await store.findByEmail(input.email)) {
		throw new EndUserError(409, 'email already exists', 'email');
	}
	const hash =
		input.password === undefined
			? await unusablePassword()
			: await Bun.password.hash(input.password);

	await record();
	/*
	 * One insert carrying every identity field, so the unique indexes decide a race for a username or an
	 * external identifier atomically. A follow-up update — what this used to do — left the account behind
	 * without the colliding field, and a provisioning client retrying the refused create then collided on the
	 * email of that half-made account for ever (specs/070 R13).
	 */
	return (
		store
			// Unproven unless the caller says otherwise (specs/104): a caller that forgets gets the honest answer.
			.create(input.email, hash, input.verified ?? false, input.id, {
				claims: input.claims,
				userName: input.userName,
				externalId: input.externalId,
				profile: input.profile,
				provisionedBy,
				active: input.active,
				passwordSet: input.password !== undefined
			})
			.catch(duplicateAsError)
	);
}

export interface UpdateEndUserInput {
	active?: boolean;
	claims?: Record<string, unknown>;
	email?: string;
	userName?: string;
	externalId?: string;
	profile?: EndUserProfile;
	/*
	 * Honoured for a connection only: whether its addresses are verified is the connection's email trust
	 * policy, and an administrator does not assert verification here.
	 */
	verified?: boolean;
}

/*
 * The record after an update, and — when the update took the user from able to sign in to unable — the report
 * of the access that ended with it.
 */
export interface UpdatedEndUser {
	user: User;
	revoked?: CascadeResult;
}

export async function updateEndUser(
	bucket: UserBucket,
	actor: EndUserActor,
	id: string,
	input: UpdateEndUserInput,
	record: (detail: UpdateRecordDetail) => Promise<unknown>
): Promise<UpdatedEndUser> {
	assertClaimsAssignable(input.claims);
	const user = await existing(bucket._id, id);
	assertActorMayChange(actor, user);
	assertExternalIdScoped(input.externalId, user.provisionedBy);
	/*
	 * An administrator writes a local person's profile through here (specs/089), and its values reach
	 * applications as standard claims, so they are held to what those claims allow. A connection's are not.
	 */
	if (actor.kind === 'admin' && input.profile !== undefined) {
		const refused = validateProfile(input.profile);
		if (refused) throw new EndUserError(422, refused.message, refused.field);
	}
	/*
	 * Refused before the record, so a taken address writes no entry: the store's unique index still decides a
	 * race, but the ordinary case of an address somebody already holds is a refusal, not an audited change.
	 */
	if (input.email !== undefined) {
		const holder = await getUserStore(bucket._id).findByEmail(input.email);
		if (holder && holder._id !== id) {
			throw new EndUserError(409, 'email already exists', 'email');
		}
	}

	const patch: EndUserPatch = { ...input };
	if (actor.kind !== 'connection') delete patch.verified;
	/*
	 * A new login address is not verified by having been typed. Left as it was, a changed address would
	 * inherit the old one's verification — and the password-reset door mails whatever address is on file.
	 */
	if (input.email !== undefined && input.email.toLowerCase() !== user.email) {
		patch.emailChangedAt = new Date();
		if (patch.verified === undefined) {
			patch.verified = false;
		}
	}

	await record({
		profileFields:
			input.profile === undefined
				? []
				: changedProfileFields(user.profile, input.profile)
	});
	const updated = await getUserStore(bucket._id)
		.update(id, patch)
		.catch(duplicateAsError);
	if (!updated) throw new EndUserError(404, 'user not found');

	/*
	 * Written first, swept second: from the write on, account resolution refuses the user, so a sweep that
	 * fails partway leaves residue nobody can use. Deactivating an already inactive user sweeps again, which is
	 * how an operator retries after a partial failure.
	 */
	if (input.active === false) {
		return { user: updated, revoked: await revokeAccountAccess(id) };
	}
	return { user: updated };
}

/*
 * Sets a password an administrator chose. With `signOut`, every session, grant and token the account holds
 * ends in the same request, after the write — what "I think someone else has this password" needs, and the
 * same sweep "sign out everywhere" runs, so the two cannot differ. Without it, existing sign-ins are kept.
 */
export async function resetEndUserPassword(
	bucket: UserBucket,
	actor: EndUserActor,
	id: string,
	password: string,
	/* Told how many conditional passkeys the new password removes (specs/141), so the entry written first names it. */
	record: (conditionalPasskeys: number) => Promise<unknown>,
	options: { signOut?: boolean } = {}
): Promise<{ revoked?: CascadeResult }> {
	const user = await existing(bucket._id, id);
	assertActorMayChange(actor, user);
	const hash = await Bun.password.hash(password);
	const conditional = await conditionalPasskeysOf(bucket._id, id);
	await record(conditional);
	await getUserStore(bucket._id).update(id, {
		password: hash,
		passwordSet: true,
		...(user.lazyPasswordPending === true
			? {
					lazyPasswordPending: undefined,
					lazyPasswordMigratedAt: new Date()
				}
			: {})
	});
	/*
	 * A passkey made after the old password alone rested on nothing but that password (specs/141 FR-013): a new one set
	 * by an administrator ends it, as a reset by mail does, and lets the offer be made again.
	 */
	if (conditional > 0) await removeConditionalPasskeys(bucket._id, id);
	await releaseOffers(bucket._id, id);
	return options.signOut === true
		? { revoked: await revokeAccountAccess(id) }
		: {};
}

/*
 * Audit, then destroy the principal, then cascade; a failed sweep is reported, never rolled back.
 *
 * The email-scoped id is computed before the row goes, because the areas it addresses (VerificationResend,
 * PasswordResetThrottle, LoginThrottle) record nothing else that would find them afterwards.
 */
export async function removeEndUser(
	bucket: UserBucket,
	actor: EndUserActor,
	id: string,
	record: RecordChange
): Promise<CascadeResult> {
	const user = await existing(bucket._id, id);
	assertActorMayChange(actor, user);
	const scopedId = user.email ? emailScopedId(bucket._id, user.email) : null;
	await record();
	/* Told while the sessions still exist; the cascade below destroys them, and their `sid` with them. */
	await notifyRelyingParties(id);
	/* Before the account, so no membership outlives it: a deleted user is in no group (specs/071 FR-004). */
	await getBucketGroupStore().removeUser(bucket._id, id);
	await getUserStore(bucket._id).destroy(id);
	/*
	 * Connected accounts are not account-owned in the inventory, so the sweep below never finds them: a lock keeps
	 * them (specs/117), and only this deletion, of the person themselves, removes them and asks each provider to
	 * revoke.
	 */
	await destroyConnectedAccountsOf(bucket, id);
	/* The same for their activity (specs/133): unowned so a lock keeps it, so only this deletion removes it. */
	await forgetPersonActivity(bucket._id, id);
	/*
	 * And their passkeys (specs/139): the `passkeys` area is unowned so a lock and a sign-out everywhere keep them, so
	 * the sweep below never reaches it either.
	 */
	await getPasskeyStore().removeAllOf(bucket._id, id);
	/* And the "This wasn't me" links mailed to them: unowned so a sign-out everywhere keeps them. */
	await forgetNotMeLinksOf(id);
	/* Clean up passkey link throttle records addressed by computed id (specs/145). */
	const passkeyThrottles = adapter('PasskeyLinkThrottle');
	await passkeyThrottles.destroy(`adm:${bucket._id}:${id}`);
	if (user.email) {
		const lower = user.email.toLowerCase();
		await passkeyThrottles.destroy(`reg:${bucket._id}:${lower}`);
		await passkeyThrottles.destroy(`rec:${bucket._id}:${lower}`);
	}
	return cascadeForAccount(id, scopedId);
}

/*
 * An administrator's emergency block. Allowed on any user, provisioned ones included — that is its reason to
 * exist: an incident response must not wait for an external system to act, and the provisioning connection
 * cannot undo it, because nothing a connection sends reaches this field (a deliberate departure from IPSIE AL2,
 * which otherwise forbids local changes to provisioned users; it touches sign-in only, never the profile).
 *
 * Locking an already locked user replaces the reason and sweeps again, which is how an operator retries after a
 * partial sweep.
 */
export async function lockEndUser(
	bucket: UserBucket,
	id: string,
	lock: { by: string; reason: string },
	record: RecordChange
): Promise<UpdatedEndUser> {
	await existing(bucket._id, id);
	await record();
	const locked = await getUserStore(bucket._id).update(id, {
		lockedLocally: { at: new Date(), by: lock.by, reason: lock.reason }
	});
	if (!locked) throw new EndUserError(404, 'user not found');
	return { user: locked, revoked: await revokeAccountAccess(id) };
}

/*
 * Ends a user's access everywhere without changing the account: no flag is written, so the user may sign in
 * again at once and consents afresh. What an administrator's "sign out everywhere" does, and what a bucket's
 * upstream identity provider asks for through global token revocation (specs/072) — one operation, so the two
 * cannot drift apart. Allowed on a provisioned user: it ends access, it edits nothing the connection owns.
 */
export async function revokeEndUserAccess(
	bucket: UserBucket,
	id: string,
	record: RecordChange
): Promise<UpdatedEndUser> {
	const user = await existing(bucket._id, id);
	await record();
	return { user, revoked: await revokeAccountAccess(id) };
}

/*
 * The person's own "Sign out everywhere" from their account page (specs/135 research R6): the same sweep an
 * administrator's sign-out makes, recorded first as the person's own act. It never locks, deactivates or touches the
 * authenticator: someone holding a session must not be able to lock the owner out with it.
 */
export async function signOutOwnAccount(
	bucket: UserBucket,
	id: string,
	record: RecordChange
): Promise<CascadeResult> {
	await existing(bucket._id, id);
	await record();
	return revokeAccountAccess(id);
}

/*
 * Hands a local user to a provisioning connection: the administrator's answer when the directory a bucket
 * now provisions from already has people in it (specs/070 FR-007a). Explicit and audited, never automatic —
 * a connection taking over an existing account by matching its email is the takeover the series refuses.
 *
 * The user keeps its id, sessions, grants and federated links; from here on it is read-only to
 * administrators and visible to that connection's SCIM requests. One update, so the unique indexes refuse a
 * colliding username or external identifier without leaving the user half-assigned.
 */
export async function assignEndUserToConnection(
	bucket: UserBucket,
	id: string,
	assignment: { connectionId: string; userName?: string; externalId?: string },
	record: RecordChange
): Promise<User> {
	const user = await existing(bucket._id, id);
	if (user.provisionedBy !== undefined) {
		throw new EndUserError(
			409,
			`user is managed by connection ${user.provisionedBy}`
		);
	}
	if (
		assignment.userName === undefined &&
		assignment.externalId === undefined
	) {
		throw new EndUserError(
			422,
			'name the user as the directory knows it: a userName, an externalId, or both'
		);
	}
	const patch: EndUserPatch = { provisionedBy: assignment.connectionId };
	if (assignment.userName !== undefined) patch.userName = assignment.userName;
	if (assignment.externalId !== undefined)
		patch.externalId = assignment.externalId;

	await record();
	const assigned = await getUserStore(bucket._id)
		.update(id, patch)
		.catch(duplicateAsError);
	if (!assigned) throw new EndUserError(404, 'user not found');
	return assigned;
}

/*
 * Recovery for a lost authenticator: the enrolment goes, and so do the sessions, because a session obtained with a
 * factor the account no longer holds must not outlive it. Grants and tokens stay — revoking a token is not
 * withdrawing consent (lib/helpers/cascade.ts states this boundary).
 *
 * Allowed on a provisioned user, as the local lock is: it is account recovery, not a profile edit, and nothing a
 * connection sends reaches the field. Clearing an account that holds no authenticator succeeds and still records,
 * so an operator need not know the current state to reach the one they want; an account that does not exist is
 * refused before the record.
 */
export async function clearEndUserAuthenticator(
	bucket: UserBucket,
	id: string,
	record: RecordChange
): Promise<CascadeResult> {
	await existing(bucket._id, id);
	await record();
	/*
	 * The removal mark (specs/126 research R8): the next factor, wherever it is set up, needs the mailed link. A removal
	 * someone talked support into must not hand the next factor to whoever knows the password.
	 */
	const cleared = await getUserStore(bucket._id).update(id, {
		totp: undefined,
		totpProofRequired: true
	});
	if (!cleared) throw new EndUserError(404, 'user not found');
	// So a new enrolment does not begin inside a lockout the lost device earned.
	await clearAttempts(bucket._id, id);
	return endSessionsForAccount(id);
}

/* When an enrolment's factor was set up; compared as instants because the stores may hand a date back as a string. */
export function enrolmentInstant(
	enrolledAt: Date | string | undefined
): number | undefined {
	if (enrolledAt === undefined) return undefined;
	const at = new Date(enrolledAt).getTime();
	return Number.isNaN(at) ? undefined : at;
}

export interface OwnEnrolment {
	secret: string;
	/* The step of the code that completed the enrolment, so that code cannot also sign in. */
	step: number;
	via: 'self' | 'sign-in';
	/* For a replacement: the factor being replaced, which must still be the one in place. */
	replacing?: number;
}

/*
 * A person's authenticator, set up by them (specs/126): on their own page, or at a sign-in that asked for one. The
 * enrolment was proved by a code from the new app, and on the page or after a removal also by a mailed link, which
 * proves the address too — so it is recorded confirmed. A replacement writes only while the factor it replaces is
 * still the one in place: an administrator who removed it meanwhile is not overruled.
 */
export async function enrolOwnAuthenticator(
	bucket: UserBucket,
	id: string,
	enrolment: OwnEnrolment,
	record: RecordChange,
	options: { addressProved: boolean }
): Promise<User> {
	const user = await existing(bucket._id, id);
	if (
		enrolment.replacing !== undefined &&
		enrolmentInstant(user.totp?.enrolledAt) !== enrolment.replacing
	) {
		throw new EndUserError(409, 'the authenticator changed meanwhile');
	}
	await record();
	const enrolled = await getUserStore(bucket._id).update(id, {
		totp: {
			secret: enrolment.secret,
			enrolledAt: new Date(),
			lastStep: enrolment.step,
			via: enrolment.via
		},
		totpProofRequired: undefined,
		...(options.addressProved ? { verified: true } : {})
	});
	if (!enrolled) throw new EndUserError(404, 'user not found');
	return enrolled;
}

/* The person turning their own factor off, on their page after entering a code from it (specs/126). */
export async function removeOwnAuthenticator(
	bucket: UserBucket,
	id: string,
	record: RecordChange
): Promise<void> {
	const user = await existing(bucket._id, id);
	if (!user.totp) return;
	await record();
	const removed = await getUserStore(bucket._id).update(id, {
		totp: undefined
	});
	if (!removed) throw new EndUserError(404, 'user not found');
	await clearAttempts(bucket._id, id);
}

/*
 * "This wasn't me" (specs/126 research R7): removes the factor the mail was about — only that one, still in place —
 * and ends every session and token, because whoever set it up may be signed in with it. Answers whether it removed
 * anything; a newer factor, or none, is left alone and recorded nowhere.
 */
export async function disownAuthenticator(
	bucket: UserBucket,
	id: string,
	enrolledAt: number,
	record: RecordChange
): Promise<boolean> {
	const user = await getUserStore(bucket._id).find(id);
	if (!user?.totp || enrolmentInstant(user.totp.enrolledAt) !== enrolledAt) {
		return false;
	}
	await record();
	const removed = await getUserStore(bucket._id).update(id, {
		totp: undefined
	});
	if (!removed) return false;
	await clearAttempts(bucket._id, id);
	await revokeAccountAccess(id);
	return true;
}

/*
 * "This wasn't me" about an added passkey (specs/139 research R16): removes that passkey and every one the person added
 * at or after it, since whoever added it may have added more, and ends every session and token, since they may be
 * signed in with one. The link was spent before this is called; answers how many passkeys went.
 */
export async function disownPasskeys(
	bucket: UserBucket,
	id: string,
	since: Date,
	record: RecordChange
): Promise<{ removed: number; swept: CascadeResult }> {
	await existing(bucket._id, id);
	await record();
	const removed = await getPasskeyStore().removeAddedSince(
		bucket._id,
		id,
		since
	);
	/*
	 * Every conditional passkey too, whenever it was made (specs/141 FR-013): each rested on the password alone, which
	 * whoever added this one knew. And no offer to this account until its password is reset (FR-014), or whoever knows
	 * the password would be offered a new one at the next sign-in.
	 */
	const conditional = await removeConditionalPasskeys(bucket._id, id);
	await holdOffers(bucket._id, id);
	return {
		removed: removed + conditional,
		swept: await revokeAccountAccess(id)
	};
}

/*
 * An administrator revokes one passkey of a person (specs/140 research R2–R4), because they believe someone else holds
 * it: it stops signing in, and the person is signed out everywhere, since whoever holds it may be signed in with it and
 * no session records which passkey opened it. The passkey must be the person's in this project; one already gone,
 * however it went, is a 404 that signs nobody out. Recorded before the removal, so a racing removal can leave an entry
 * of its own, as every audit-first act can.
 *
 * Allowed on a provisioned person, as clearing an authenticator is: a passkey is a credential of this server that no
 * connection sends, and revoking it is account recovery, not a profile edit.
 */
export async function revokePasskey(
	bucket: UserBucket,
	id: string,
	passkeyId: string,
	record: RecordChange
): Promise<{ user: User; passkey: Passkey; swept: CascadeResult }> {
	const user = await existing(bucket._id, id);
	const store = getPasskeyStore();
	const passkey = await store.find(bucket._id, passkeyId);
	if (passkey?.accountId !== id) {
		throw new EndUserError(404, 'passkey not found');
	}
	await record();
	if (!(await store.remove(bucket._id, id, passkeyId))) {
		throw new EndUserError(404, 'passkey not found');
	}
	return { user, passkey, swept: await revokeAccountAccess(id) };
}

/*
 * Every passkey of the person at once (specs/140 research R3), for a password manager account that was taken over:
 * one removal, one sign-out. A person holding none is a 404 that changes nothing.
 */
export async function revokeAllPasskeys(
	bucket: UserBucket,
	id: string,
	record: (count: number) => Promise<void>
): Promise<{ user: User; removed: number; swept: CascadeResult }> {
	const user = await existing(bucket._id, id);
	const store = getPasskeyStore();
	const held = await store.countOf(bucket._id, id);
	if (held === 0) throw new EndUserError(404, 'no passkeys');
	await record(held);
	const removed = await store.removeAllOf(bucket._id, id);
	if (removed === 0) throw new EndUserError(404, 'no passkeys');
	return { user, removed, swept: await revokeAccountAccess(id) };
}

/* Lifts the lock and restores nothing: the user signs in afresh, and only if also active. */
export async function unlockEndUser(
	bucket: UserBucket,
	id: string,
	record: RecordChange
): Promise<User> {
	await existing(bucket._id, id);
	await record();
	const unlocked = await getUserStore(bucket._id).update(id, {
		lockedLocally: undefined
	});
	if (!unlocked) throw new EndUserError(404, 'user not found');
	return unlocked;
}

/*
 * Why an invitation cannot be sent in this bucket at all, whoever it is for: a bucket without a password door
 * has nothing to set, and without mail there is no message. Asked before an account is created to invite, so
 * a refusal leaves nothing behind.
 */
export async function assertInvitationsPossible(
	bucket: UserBucket
): Promise<void> {
	if (!bucket.passwordLogin) {
		throw new EndUserError(
			409,
			'this project does not sign people in with a password'
		);
	}
	if (!(await mailDeliveryConfigured())) {
		throw new EndUserError(409, 'mail delivery is not configured');
	}
}

/*
 * Mails a person a link to set their own password (specs/089), so no administrator invents one and hands it
 * over. Refused for a directory's person — the directory owns their credentials and address — and for one who
 * cannot sign in, before the entry; a send the throttle would refuse is answered as such, also before it.
 */
export async function inviteEndUser(
	bucket: UserBucket,
	actor: EndUserActor,
	id: string,
	record: RecordChange
): Promise<InviteOutcome> {
	const user = await existing(bucket._id, id);
	assertActorMayChange(actor, user);
	await assertInvitationsPossible(bucket);
	if (!canSignIn(user)) {
		throw new EndUserError(409, 'this person cannot sign in');
	}
	const retryAfter = await inviteRetryAfter(user, bucket);
	if (retryAfter !== null) return { outcome: 'rate_limited', retryAfter };
	await record();
	return invite(user, bucket);
}

/*
 * An administrator's statement that the person controls their address, made after confirming it some other
 * way (specs/089). A named act rather than a field of the update: the update never lets an administrator
 * assert verification. Refused for a directory's person, whose address trust is the connection's setting, and
 * a no-op refusal when nothing would change, so the trail records only marks that moved something. A pending
 * verification message stops working with it.
 */
export async function markEndUserVerified(
	bucket: UserBucket,
	actor: EndUserActor,
	id: string,
	record: RecordChange
): Promise<User> {
	const user = await existing(bucket._id, id);
	assertActorMayChange(actor, user);
	if (user.verified) throw new EndUserError(409, 'already verified');
	await record();
	const marked = await getUserStore(bucket._id).update(id, { verified: true });
	if (!marked) throw new EndUserError(404, 'user not found');
	await discardPending(bucket._id, user);
	return marked;
}

/*
 * Signs a person out of one application and leaves the others alone (specs/089): what the end-session
 * endpoint's partial sign-out does for one session, done for every session of theirs in this bucket, and
 * further — the application's grants go with every token under them, offline ones included, because "sign
 * out of this app" that left a refresh token working would sign out nothing.
 *
 * Allowed on a directory's person, as signing out everywhere is: it ends access and edits nothing the
 * directory owns.
 */
export async function endApplicationAccess(
	bucket: UserBucket,
	id: string,
	clientId: string,
	record: RecordChange
): Promise<void> {
	await existing(bucket._id, id);
	const sessions = (await sessionsIn(bucket._id, id)).filter((session) =>
		Object.hasOwn(session.payload.authorizations ?? {}, clientId)
	);
	const grants = (await grantsIn(bucket._id, id)).filter(
		(grant) => grant.payload.clientId === clientId
	);
	if (sessions.length === 0 && grants.length === 0) {
		throw new EndUserError(
			404,
			'the person is not signed in to this application'
		);
	}
	await record();

	const grantIds = new Set(grants.map((grant) => grant.id));
	for (const session of sessions) {
		/* Told while the session still names the sign-in: the logout token carries its `sid`. */
		if (ApplicationConfig['backchannelLogout.enabled']) {
			await backchannelLogoutFor(session, [clientId]);
		}
		const authorizations = session.payload.authorizations ?? {};
		/* Present: only sessions holding this client's entry were kept above. */
		const { grantId } = authorizations[clientId];
		if (grantId !== undefined) grantIds.add(grantId);
		delete authorizations[clientId];
		/*
		 * Saved with what was left of its life. A save renews the full lifetime by default, so the person's
		 * other sign-ins would outlast what they signed in for because an administrator ended one of them.
		 */
		const remaining = (session.payload.exp ?? 0) - epochTime();
		if (remaining > 0) await session.save(remaining);
	}

	await endGrants(grantIds);
}

/*
 * The person's own choice of language, saved when they finish a sign-in after using the language switch
 * (specs/097), so the next email and the next sign-in come in it. The browser's language is never saved — only
 * this explicit choice is.
 *
 * Not an administrative change, so no audit record: nobody's access changes, and the trail is for what
 * administrators do. A directory-provisioned person is left alone, because the directory owns `locale` and its
 * next sync would put its own value back. A stored `ru-RU` that already means Russian is kept as it is.
 */
export async function recordOwnLanguage(
	bucketId: string,
	accountId: string,
	language: Language
): Promise<void> {
	const store = getUserStore(bucketId);
	const user = await store.find(accountId);
	if (!user || user.provisionedBy) return;
	if (lookup(storedLocaleRanges(user)) === language) return;
	await store.update(accountId, {
		profile: { ...user.profile, locale: language }
	});
}

/*
 * The person's passkey identity (specs/139 research R6): the user handle every passkey of this account carries, 32
 * random bytes in base64url, written once when their first add is prepared and never changed, so a passkey made
 * yesterday still names the account it was made for. Random per account, hence per project: two accounts of one
 * person never share it, and it is never the account id or the address (FR-009). The person's own act, so no audit
 * record. Two first adds racing may each write one; the last stands, and an add whose options carried the other is
 * refused at its end ("start again") rather than stored under a handle the account does not hold.
 */
export async function ensurePasskeyIdentity(
	bucketId: string,
	accountId: string
): Promise<string> {
	const store = getUserStore(bucketId);
	const user = await existing(bucketId, accountId);
	if (user.webauthnUserId !== undefined) return user.webauthnUserId;
	const webauthnUserId = randomBytes(32).toString('base64url');
	const written = await store.update(accountId, { webauthnUserId });
	if (!written) throw new EndUserError(404, 'user not found');
	return webauthnUserId;
}

export {
	conditionalPasskeysOf,
	declineOffers,
	holdOffers,
	noteOfferShown,
	releaseOffers,
	removeConditionalPasskeys
} from './passkey_offer.js';
import {
	conditionalPasskeysOf,
	holdOffers,
	releaseOffers,
	removeConditionalPasskeys
} from './passkey_offer.js';

const DECLINED_KEPT = 50;

/*
 * The person disconnected this upstream account themselves, so a sign-in through a linked provider must not connect
 * it again (specs/120 R9). Their own act, as `recordOwnLanguage`'s is, so no audit record. The newest 50 are kept,
 * trimmed here before the write: the schema's limit would refuse a 51st rather than drop the oldest.
 */
export async function recordConnectionDeclined(
	bucketId: string,
	accountId: string,
	declined: { serviceId: string; upstreamId: string }
): Promise<void> {
	const store = getUserStore(bucketId);
	const user = await store.find(accountId);
	if (!user) return;
	const others = (user.connectionsDeclined ?? []).filter(
		(entry) =>
			entry.serviceId !== declined.serviceId ||
			entry.upstreamId !== declined.upstreamId
	);
	await store.update(accountId, {
		connectionsDeclined: [...others, declined].slice(-DECLINED_KEPT)
	});
}

/* The person connected that account again themselves, so sign-ins may keep it once more. */
export async function clearConnectionDeclined(
	bucketId: string,
	accountId: string,
	declined: { serviceId: string; upstreamId: string }
): Promise<void> {
	const store = getUserStore(bucketId);
	const user = await store.find(accountId);
	const list = user?.connectionsDeclined;
	if (!list) return;
	const rest = list.filter(
		(entry) =>
			entry.serviceId !== declined.serviceId ||
			entry.upstreamId !== declined.upstreamId
	);
	if (rest.length !== list.length) {
		await store.update(accountId, { connectionsDeclined: rest });
	}
}
