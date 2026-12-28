import { StoredJWK, StoredPublicJWK } from 'lib/configs/verifyJWKs.ts';
import { Type as t, type Static } from '@sinclair/typebox';
import { FederatedIdentity, FederationProvider } from '../federation/types.js';
import {
	ConnectedService,
	type ConnectedAccount,
	type ConnectedAccountBreak
} from '../connected_services/types.js';
import type { PlanCatalogue } from '../consts/plans.js';
import type { SealKind, SealTarget } from '../consts/sealed_fields.js';

const ProfileString = t.String({ maxLength: 256 });
const ProfileContact = t.Object(
	{
		value: ProfileString,
		type: t.Optional(t.String({ maxLength: 64 })),
		primary: t.Optional(t.Boolean())
	},
	{ additionalProperties: false }
);

/*
 * What a provisioning system maintains about a person, in SCIM's own structure (RFC 7643 §4.1, and §4.3 for
 * `enterprise`), so a value round-trips exactly as it was sent. Closed rather than open on purpose: a
 * credential can never ride in here, and an attribute is added by changing this schema, not by whatever a
 * caller happens to send. Which of these reach a token is lib/consts/profile_claims.ts.
 */
export const EndUserProfile = t.Object(
	{
		name: t.Optional(
			t.Object(
				{
					formatted: t.Optional(t.String({ maxLength: 2048 })),
					familyName: t.Optional(ProfileString),
					givenName: t.Optional(ProfileString),
					middleName: t.Optional(ProfileString),
					honorificPrefix: t.Optional(ProfileString),
					honorificSuffix: t.Optional(ProfileString)
				},
				{ additionalProperties: false }
			)
		),
		displayName: t.Optional(ProfileString),
		nickName: t.Optional(ProfileString),
		title: t.Optional(ProfileString),
		preferredLanguage: t.Optional(ProfileString),
		locale: t.Optional(ProfileString),
		timezone: t.Optional(ProfileString),
		phoneNumbers: t.Optional(t.Array(ProfileContact, { maxItems: 10 })),
		emails: t.Optional(t.Array(ProfileContact, { maxItems: 10 })),
		enterprise: t.Optional(
			t.Object(
				{
					employeeNumber: t.Optional(ProfileString),
					costCenter: t.Optional(ProfileString),
					organization: t.Optional(ProfileString),
					division: t.Optional(ProfileString),
					department: t.Optional(ProfileString),
					manager: t.Optional(
						t.Object({ value: ProfileString }, { additionalProperties: false })
					)
				},
				{ additionalProperties: false }
			)
		)
	},
	{ additionalProperties: false }
);
export type EndUserProfile = Static<typeof EndUserProfile>;

export const User = t.Object({
	_id: t.String(),
	email: t.String(),
	verified: t.Boolean(),
	password: t.String(),
	active: t.Boolean(),
	createdAt: t.Date(),
	updatedAt: t.Date(),
	lastLoginAt: t.Union([t.Date(), t.Null()]),
	// Optional extra OIDC claims sourced with the account (e.g. profile claims
	// like given_name, or distributed/aggregated `_claim_names`/`_claim_sources`).
	// Merged into the account's claims() output; the provider masks by scope.
	claims: t.Optional(t.Record(t.String(), t.Unknown())),
	/*
	 * Upstream identities this account holds, at most one per (providerId, sub) within the bucket.
	 * Embedded rather than given an area of its own, which is what makes deletion integrity free: the
	 * account cascade destroys this row and bucket deletion destroys the whole area, so no cascade arm
	 * needs to know the field exists.
	 */
	federated: t.Optional(t.Array(FederatedIdentity)),
	/*
	 * This account's authenticator, when it has one. Present ⇔ enrolled: there is deliberately no
	 * separate `enrolled` boolean, because two fields claiming to say the same thing disagree after
	 * the first edit. A secret that has been offered but not yet proved lives in the TotpEnrollment
	 * area and never here.
	 *
	 * Embedded rather than given an area of its own, for exactly the reason `federated` is: the
	 * account cascade destroys this row and bucket deletion destroys the whole area, so no cascade
	 * arm needs to know the field exists.
	 *
	 * `secret` is recoverable by construction — TOTP verification is symmetric, so it cannot be
	 * hashed the way a password is. It is therefore barred from every read surface instead:
	 * `presentUser` in lib/admin/users-end/routes.ts removes it from every administrative read, and
	 * test/mcp/secrecy.spec.ts sweeps every published read to keep that true. Nothing outside
	 * lib/totp/ reads it.
	 */
	totp: t.Optional(
		t.Object({
			/* Base32, RFC 4648 §6. */
			secret: t.String(),
			enrolledAt: t.Date(),
			/*
			 * The time step of the code that completed the enrolment, so that code cannot sign in. Written once,
			 * at enrolment: every later code is spent in the TotpSpentStep area instead (lib/totp/verify.ts),
			 * because rewriting this object on each sign-in raced with clearing and replacing the factor.
			 */
			lastStep: t.Number(),
			/*
			 * How it was set up (specs/126): by the person on their own two-step verification page, or at a sign-in while
			 * the project required one. Absent on factors from before that release, which were all set up at sign-in.
			 * The person page reads it, because "did they set this up themselves?" is the first question support asks.
			 */
			via: t.Optional(t.Union([t.Literal('self'), t.Literal('sign-in')]))
		})
	),
	/*
	 * Set when an administrator removed this account's authenticator (specs/126 research R8), and cleared by the next
	 * enrolment. While it is set, setting up a new factor needs the mailed link even at sign-in in a project that
	 * requires one, so a help-desk removal cannot hand the next factor to whoever knows the password.
	 */
	totpProofRequired: t.Optional(t.Literal(true)),
	/*
	 * The identity a provisioning system knows this person by. `userName` and `externalId` are stored
	 * exactly as sent; the `*Key` fields beside them are derived by the store (lib/adapters/end_user_keys.ts),
	 * never accepted from a caller, and are what the unique indexes hold — see the per-bucket area in
	 * lib/consts/storage_inventory.ts for why uniqueness rides on derived scalars.
	 *
	 * `externalId` is scoped to the connection that issued it (RFC 7643 §3.1), which is why its key embeds
	 * `provisionedBy`. None of these ever becomes the `sub`: `_id` is this server's and stays so.
	 */
	userName: t.Optional(t.String()),
	userNameKey: t.Optional(t.String()),
	externalId: t.Optional(t.String()),
	externalIdKey: t.Optional(t.String()),
	/* The provisioning connection that owns this record. Absent ⇒ a local user an administrator manages. */
	provisionedBy: t.Optional(t.String()),
	profile: t.Optional(EndUserProfile),
	/*
	 * An administrator's emergency block, separate from `active` because `active` belongs to whoever
	 * manages the user — a provisioning system, for a managed one — and its next sync would undo a local
	 * deactivation. Nothing a connection sends can set or clear this.
	 */
	lockedLocally: t.Optional(
		t.Object({ at: t.Date(), by: t.String(), reason: t.String() })
	),
	/*
	 * Whether a password anyone chose opens this account: `true` once one is set at creation or later,
	 * `false` for an account created without one (an administrator's password-less create, or a federated
	 * sign-in's just-in-time account). Stored rather than derived because the unusable password such an
	 * account holds cannot be told from a real hash afterwards (lib/helpers/unusable_password.ts). Absent on
	 * accounts written before it existed, which a reader treats as "not known" rather than as either answer.
	 */
	passwordSet: t.Optional(t.Boolean()),
	/*
	 * Upstream accounts the person disconnected themselves, which a sign-in through a linked provider must not
	 * connect again until they do (specs/120 R9). Only `lib/end_users/service.ts` writes it and trims it to the
	 * newest 50 first; `maxItems` is the schema's backstop. Barred from administrative reads by `presentUser`.
	 */
	connectionsDeclined: t.Optional(
		t.Array(t.Object({ serviceId: t.String(), upstreamId: t.String() }), {
			maxItems: 50
		})
	),
	/*
	 * The user handle this account's passkeys are made for (specs/139 research R6): 32 random bytes, base64url,
	 * written by `lib/end_users/service.ts` when the first add is prepared and never changed afterwards. Never the
	 * account id or the address, which a device would otherwise hand to anyone who asks it (FR-009), and different per
	 * account, so two accounts of one person in two projects never share it. Barred from administrative reads by
	 * `presentUser`; never in a token, an event, a log line or an audit entry.
	 */
	webauthnUserId: t.Optional(t.String({ minLength: 43, maxLength: 43 })),
	/*
	 * The offer to create a passkey after a password sign-in (specs/141 research R4): how often it was shown, when last,
	 * whether the person said "Don't ask again" (`never`), and whether "This wasn't me" holds it back until the password
	 * is reset (`held`). On the person, so the pause holds in every app and browser of the project. Written only by
	 * `lib/end_users/passkey_offer.ts`; left out of administrative reads by `presentUser`.
	 */
	passkeyOffer: t.Optional(
		t.Object({
			shown: t.Integer({ minimum: 0 }),
			lastShownAt: t.Optional(t.Date()),
			never: t.Optional(t.Literal(true)),
			held: t.Optional(t.Literal(true))
		})
	),
	/*
	 * Progress in the project-wide "Ask everyone to create a passkey" campaign (specs/145): when first prompted and how
	 * many skips have been used within the 14-day window (max 3). Written only by `lib/end_users/passkey_offer.ts`;
	 * stripped from administrative reads by `presentUser`.
	 */
	passkeyPrompt: t.Optional(
		t.Object({
			firstShownAt: t.Date(),
			skips: t.Integer({ minimum: 0 })
		})
	),
	/*
	 * When this account's login email address was last changed (specs/145): blocks administrator-sent passkey enrollment
	 * links for seven days after a change so an email swap and passkey enrollment cannot happen in the same window.
	 * Stripped from administrative reads by `presentUser`.
	 */
	emailChangedAt: t.Optional(t.Date()),
	/* Present (literal true) only on pre-seeded accounts awaiting first legacy password verification (specs/153). */
	lazyPasswordPending: t.Optional(t.Literal(true)),
	/* Set when a pending account completes lazy sign-in or password reset; preserved on finalization (specs/153). */
	lazyPasswordMigratedAt: t.Optional(t.Date())
});
export type User = Static<typeof User>;

/*
 * A uniqueness violation in a bucket's user area, naming the field rather than leaving the caller to parse a
 * driver message. The email message is the one every adapter has always thrown, so a caller that matched on it
 * still does.
 */
export class DuplicateEndUserError extends Error {
	readonly field: 'id' | 'email' | 'userName' | 'externalId';

	constructor(field: 'id' | 'email' | 'userName' | 'externalId') {
		super(
			field === 'email'
				? 'User with this email already exists'
				: `User with this ${field} already exists`
		);
		this.name = 'DuplicateEndUserError';
		this.field = field;
	}
}

/*
 * Equality on fixed fields, ANDed. Deliberately not a query language: each store maps these members to
 * its own field names, so nothing a caller supplies is ever a field name. `userName` is compared
 * case-insensitively and `externalId` only together with the connection that issued it.
 */
export interface EndUserFilter {
	id?: string;
	userName?: string;
	email?: string;
	provisionedBy?: string;
	externalId?: string;
	/*
	 * The console's search box: the start of the email, the start of the username, or the exact id — any
	 * one of the three. Matched against the stored lower-case keys, so it is case-insensitive without a
	 * collation, and taken literally: no character in it is a wildcard on any backend.
	 */
	search?: string;
	active?: boolean;
	/* An administrator's local lock is present (true) or absent (false). */
	locked?: boolean;
	verified?: boolean;
	/* Holds an authenticator enrolment — the same test the tally's `withoutAuthenticator` counts. */
	totpEnrolled?: boolean;
	/* No provisioning connection manages the user (true), or one does (false). */
	local?: boolean;
	/* A member of this bucket group (specs/089): the search box over one group's members. */
	memberOf?: string;
	/*
	 * An attribute equal to one of `values` (specs/124 FR-014): `name` is one of the profile attributes a condition
	 * may name, or `claim:<key>`. Only a stored string matches.
	 */
	attribute?: { name: string; values: readonly string[] };
	/*
	 * Marked active (specs/134 research R5): a day mark within the last 7 or 30 days, or none in the last 30, or no
	 * month mark for any month overlapping the last 90 days.
	 */
	lastActive?: LastActiveFilter;
}

export type LastActiveFilter = { within: 7 | 30 } | { notWithin: 30 | 90 };

/*
 * The order a page is read in. `id` is the stable default SCIM pages by; `email` is what a person scanning
 * a list reads by. Both are total, because `email` is unique within a bucket.
 */
export type EndUserOrder = 'id' | 'email';

/* `startIndex` is 1-based, as SCIM's is; `count` is clamped to MAX_END_USER_PAGE. */
export interface EndUserPage {
	startIndex: number;
	count: number;
}

export const MAX_END_USER_PAGE = 1000;

export interface EndUserQueryResult {
	users: User[];
	totalResults: number;
}

/*
 * Identity and profile fields written in the same insert as the account, so the unique indexes decide a race
 * for one username or external identifier atomically. Writing them in a follow-up update — which is what
 * create() used to require — left an account behind without them whenever that update collided.
 */
export type EndUserCreateFields = Partial<
	Pick<
		User,
		| 'userName'
		| 'externalId'
		| 'provisionedBy'
		| 'profile'
		| 'claims'
		/* A directory may create a user already deactivated (RFC 7643 `active: false`). */
		| 'active'
		| 'passwordSet'
		/* Written atomically at passkey-only registration so the handle matches the stored passkey (specs/145). */
		| 'webauthnUserId'
		/* Written atomically during migration import so credentials never pass through a half-created state (specs/148). */
		| 'federated'
		| 'totp'
		/* Pre-seeded lazy password migration marker (specs/153). */
		| 'lazyPasswordPending'
		| 'lazyPasswordMigratedAt'
	>
>;

/* The fields an update may carry. The derived keys are not among them: the store computes those. */
export type EndUserPatch = Partial<
	Pick<
		User,
		| 'active'
		| 'password'
		| 'verified'
		| 'claims'
		| 'federated'
		/* Set when an enrolment is confirmed, and set back to undefined when an operator clears one. */
		| 'totp'
		/* Only `lib/end_users/service.ts` writes it: set by an administrator's removal, cleared by an enrolment. */
		| 'totpProofRequired'
		| 'email'
		| 'userName'
		| 'externalId'
		| 'provisionedBy'
		| 'profile'
		| 'lockedLocally'
		| 'passwordSet'
		/* Only `lib/end_users/service.ts` writes it, for the person's own disconnect and reconnect (specs/120). */
		| 'connectionsDeclined'
		/* Only `lib/end_users/service.ts` writes it, once, when a person's first passkey add is prepared (specs/139). */
		| 'webauthnUserId'
		/* Only `lib/end_users/passkey_offer.ts` writes it: the passkey offer's showings and the person's answers (specs/141). */
		| 'passkeyOffer'
		/* Only `lib/end_users/passkey_offer.ts` writes it: campaign first-shown timestamp and skip count (specs/145). */
		| 'passkeyPrompt'
		/* Recorded whenever the account's email address changes (specs/145). */
		| 'emailChangedAt'
		/* Pre-seeded lazy password migration state (specs/153). */
		| 'lazyPasswordPending'
		| 'lazyPasswordMigratedAt'
	>
>;

export interface ModelAdapter<TPayload = unknown> {
	upsert(id: string, payload: TPayload, expiresIn?: number): Promise<void>;
	find(id: string): Promise<TPayload | undefined>;
	findByUserCode(userCode: string): Promise<TPayload | undefined>;
	findByUid(uid: string): Promise<TPayload | undefined>;
	destroy(id: string): Promise<void>;
	revokeByGrantId(grantId: string): Promise<void>;
	/*
	 * Marks the record consumed, and answers whether *this* call did: `false` when it was already
	 * consumed or is not there. One conditional write, so of several callers racing for the same record
	 * exactly one is told `true` — which is what makes a code, a refresh token or a pushed request single
	 * use under concurrency rather than only in sequence. A caller decides on the answer, never on a
	 * `consumed` it read earlier.
	 */
	consume(id: string): Promise<boolean>;
	/*
	 * Stores the record only when no live one holds the id, and answers whether it did. A record past
	 * its expiry counts as free although the datastore may not have reaped it yet. The insert-if-absent
	 * that a lookup followed by `upsert` cannot be, because two callers can both look before either
	 * writes.
	 */
	create(id: string, payload: TPayload, expiresIn: number): Promise<boolean>;
	/*
	 * Adds one to a numeric payload field of an existing record and answers the new value, or
	 * `undefined` when there is no record. One atomic write, so racing callers each get a distinct value
	 * — which is what lets an attempt cap count a burst of parallel guesses as a burst. With `expiresIn`
	 * the same write moves the record's expiry (and its `exp`) to that many seconds from now.
	 *
	 * `field` always comes from code, never from a caller — the rule `destroyByOwner` states below.
	 */
	increment(
		id: string,
		field: string,
		expiresIn?: number
	): Promise<number | undefined>;
	/*
	 * Destroys every record in *this* area whose `field` equals `value`, returning how many went. The
	 * one way to reach a principal's records: nothing else can enumerate by owner, and a grant walk
	 * misses ClientCredentials (no grantId) and RegistrationAccessToken (no expiry) entirely.
	 *
	 * `field` always comes from lib/consts/storage_inventory.ts, never from a caller — which, with the
	 * identifier check the drift guard applies to the table, is what keeps a `$`-prefixed or dotted name
	 * from ever reaching a query. Field first in the signature so a value passed where a field belongs
	 * cannot silently work.
	 */
	destroyByOwner(field: string, value: string): Promise<number>;
	/*
	 * Reads every record in this area whose `field` equals `value` — as stored, like `find`, so judging
	 * expiry stays with the model reading it. The reading twin of
	 * `destroyByOwner`, under the same rule and for the same reason: `field` comes only from
	 * lib/consts/storage_inventory.ts. Exists because ending an account's access must tell the relying
	 * parties about each session before the sweep destroys it, and a session's `sid` is gone afterwards.
	 */
	findByOwner(field: string, value: string): Promise<TPayload[]>;
	/*
	 * Reads every record in this area whose `field` equals `value`, as stored. The listing twin of
	 * `findByOwner` for a field that names a container rather than a principal — a client's bucket
	 * (specs/099) — which is not an owner the deletion engine sweeps by. `field` must be a single-field
	 * index declared on the area in lib/consts/storage_inventory.ts, so a listing is never a scan and,
	 * as with the owner methods, no caller-chosen name reaches a query.
	 */
	findByIndexed(field: string, value: string): Promise<TPayload[]>;
	/*
	 * Destroys every record in this area whose `markerField` is set, whose `usedField` is absent, and
	 * whose `ageField` is older than `before`. Returns how many went.
	 *
	 * A second enumerating method rather than a reuse of `destroyByOwner`, because the question is a
	 * different one: not "which records belong to this principal" but "which records were never taken
	 * up". It exists because the alternative was worse in both directions — an expiry index on the
	 * whole `Client` area would silently delete administrator-created clients the moment a stale
	 * `expiresAt` survived an upsert (lib/consts/storage_inventory.ts says so at the `Client` entry),
	 * and a partial index is not something IndexSpec can express.
	 *
	 * Every field name comes from lib/consts/storage_inventory.ts, never from a caller — the same rule
	 * `destroyByOwner` states, and the same reason: it is what keeps a `$`-prefixed or dotted name out
	 * of a query.
	 */
	destroyUnusedSince(
		markerField: string,
		usedField: string,
		ageField: string,
		before: number
	): Promise<number>;
}

export interface ModelAdapterConstructor {
	new (name: string): ModelAdapter<Record<string, unknown>>;
}

export type {
	KnownModelName,
	ModelPayloadByName,
	PayloadForModel
} from './modelTypes.js';

export interface AdapterConfigStore {
	get(): Promise<Record<string, unknown> | null>;
	set(config: Record<string, unknown>): Promise<void>;
}

export const SmtpSettings = t.Object({
	host: t.String(),
	port: t.Number(),
	secure: t.Boolean(),
	username: t.String(),
	// Stored as provided; never returned to clients (masked) and never logged.
	password: t.String(),
	fromName: t.String(),
	fromEmail: t.String()
});
export type SmtpSettings = Static<typeof SmtpSettings>;

// Runtime, super-admin-editable SMTP transport config. Read live by the mailer on
// every send so changes take effect without reaching the settings object at all (kept out of it
// for that reason, and unaffected by a restart in either direction).
export interface SmtpSettingsStoreInstance {
	get(): Promise<SmtpSettings | null>;
	set(settings: SmtpSettings): Promise<void>;
}

export interface SmtpSettingsStoreConstructor {
	new (): SmtpSettingsStoreInstance;
}

/*
 * The plan catalogue (specs/102): one document, absent until a super administrator first edits it. `null` reads as
 * the built-in catalogue (lib/consts/plans.ts), so nothing is seeded and nothing an operator stored is overwritten.
 */
export interface PlanCatalogueStoreInstance {
	get(): Promise<PlanCatalogue | null>;
	set(catalogue: PlanCatalogue): Promise<void>;
}

export interface PlanCatalogueStoreConstructor {
	new (): PlanCatalogueStoreInstance;
}

/*
 * A singleton secret the server provisions for itself: one 32-byte value per deployment, generated at
 * startup and never supplied by an operator. Two documents use it — the DPoP nonce secret and the
 * pairwise identifier salt — told apart by the name each instance is constructed with, which is what
 * keeps them separate records inside the one `serviceConfig` area. Contracts:
 * specs/014-dpop-nonce-safety/contracts/nonce-secret-store.md and
 * specs/023-pairwise-identifier-salt/contracts/pairwise-salt-store.md.
 *
 * Two properties are load-bearing and neither is expressible in the signatures alone.
 *
 * `unknown` rather than `Buffer` is deliberate. This interface deliberately does NOT promise that a
 * value reads back in the shape it was written: a buffer written to a document store returns as the
 * driver's binary wrapper, and that mismatch — a value arriving in a shape the declared type calls
 * impossible — is the whole defect this feature closes. Promising fidelity the storage layer cannot
 * keep is how it arrived. Callers narrow with their own predicate — isUsableNonceSecret
 * (configs/nonceSecret.ts) or isUsablePairwiseSalt (configs/pairwiseSalt.ts).
 *
 * Both writes return the record AS READ BACK, not the candidate handed in. That is what makes the
 * round-trip check structural rather than a step a caller can forget, and what hands a losing writer
 * the winner's value from the very call that failed to take effect — so concurrent provisioning
 * converges with no second code path.
 *
 * `null` means absent. Nothing here expires or deletes the record: serviceConfig is declared
 * `reaped: null` in the storage inventory, pinned by test/storage_contract/inventory_expiry.spec.ts.
 */
export interface SecretStoreInstance {
	read(): Promise<unknown>;
	/* Writes only if no record exists. On conflict the write does not take effect. */
	create(secret: Buffer): Promise<unknown>;
	/*
	 * Writes only if the stored value is still `observed`. On mismatch the write does not take effect.
	 *
	 * Reachable from the nonce secret's resolver, which repairs an unusable value, and from nothing
	 * else: the pairwise salt has no repair path, because replacing a salt permanently breaks every
	 * relying party's account linkage.
	 */
	replace(observed: unknown, secret: Buffer): Promise<unknown>;
}

export interface SecretStoreConstructor {
	/* The document this instance owns inside the shared `serviceConfig` area. */
	new (documentName: string): SecretStoreInstance;
}

export interface EndUserTally {
	total: number;
	unverified: number;
	withoutAuthenticator: number;
	withoutLinkedIdentity: number;
	/*
	 * Accounts with no link to any provider in `enabledProviderIds` — who could not get in were passwords
	 * turned off (specs/083). Equal to `total` when no enabled provider is named.
	 */
	withoutEnabledLink: number;
	/*
	 * Accounts that would be asked to enrol an authenticator were one required: none enrolled, and a
	 * password not known to be absent. An account written before `passwordSet` existed counts — the
	 * conservative reading of an unknown.
	 */
	passwordWithoutAuthenticator: number;
}

export interface EndUserTallyOptions {
	/* The ids of the bucket's enabled identity providers; absent or empty, nobody has an enabled link. */
	enabledProviderIds?: readonly string[];
}

export interface UserStoreInstance {
	find(id: string): Promise<User | null>;
	findByEmail(email: string): Promise<User | null>;
	/*
	 * `id` lets the caller allocate the identifier before the record exists, which is what makes
	 * audit-first possible for a creation: the audit entry must name the real id and must be written
	 * before the account is created. Omitted, each adapter generates one as it always did.
	 */
	create(
		email: string,
		password: string,
		verified?: boolean,
		id?: string,
		fields?: EndUserCreateFields
	): Promise<User>;
	/*
	 * Resolve an account by the upstream identity it holds. A point read in MongoDB, served by the
	 * per-bucket area's `{ 'federated.providerId': 1, 'federated.sub': 1 }` index.
	 *
	 * Uniqueness of the pair is enforced in code at link time rather than by that index, deliberately: a
	 * unique multikey index would index every password-only account as {null, null} and collide on the
	 * second one, so it would need a partialFilterExpression, which IndexSpec does not model. The residual
	 * race yields a duplicate entry naming the *same* account, never two accounts sharing an identity —
	 * which is why this returns one account rather than an array.
	 */
	findByFederatedIdentity(
		providerId: string,
		sub: string
	): Promise<User | null>;
	/*
	 * The accounts linked to one provider of this bucket, at most `limit` of them when given. A link names
	 * the provider by id and the upstream subject, never the issuer, so whatever changes the upstream a
	 * provider id stands for has to know who is linked to it first.
	 */
	findLinkedTo(providerId: string, limit?: number): Promise<User[]>;
	/*
	 * How many accounts of this bucket are linked to one provider, counted by the datastore over the
	 * `federated.providerId` index rather than by reading them: what a provider's page states before an
	 * administrator disables or deletes it (specs/084 R1).
	 */
	countLinkedTo(providerId: string): Promise<number>;
	/*
	 * How many accounts the bucket holds, and how many of them are in each state a bucket's overview asks
	 * about, counted by the datastore rather than by reading every account (specs/081). An account is
	 * without an authenticator when it holds no TOTP enrolment, and without a linked identity when
	 * `federated` is absent or empty — the two are the same state on every backend, never a divergence.
	 */
	tally(options?: EndUserTallyOptions): Promise<EndUserTally>;
	list(): Promise<User[]>;
	/*
	 * A page of the users matching `filter`, in a total order (`_id` unless `email` is asked for) so pages do
	 * not shift between requests, with the total match count. `externalId` without `provisionedBy` is a
	 * programming error and throws.
	 */
	query(
		filter: EndUserFilter,
		page: EndUserPage,
		order?: EndUserOrder
	): Promise<EndUserQueryResult>;
	/* Up to MAX_END_USER_PAGE users by id, in no particular order; unknown ids are simply absent. */
	findMany(ids: string[]): Promise<User[]>;
	/*
	 * `claims` and `federated` are patchable because a just-in-time provisioned account is created and
	 * then completed: create() takes positional arguments and neither value is always present, so widening
	 * the patch beats a sixth and seventh parameter at every existing call site. The provisioned-identity
	 * fields ride the same way. A key present with an undefined value removes the field.
	 *
	 * Throws DuplicateEndUserError, writing nothing, when the patch would collide on email, username or
	 * external identifier.
	 */
	update(id: string, patch: EndUserPatch): Promise<User | null>;
	/*
	 * Atomically replaces `password` with `nextHash` only while the stored hash still equals `expectedHash`
	 * (specs/148), so a transparent hash upgrade on sign-in never overwrites a concurrent password reset.
	 */
	compareAndSwapPassword(
		id: string,
		expectedHash: string,
		nextHash: string
	): Promise<boolean>;
	/*
	 * Atomically promotes a pending user to a native password hash only while the stored hash still equals
	 * `expectedHash` AND `lazyPasswordPending === true` (specs/153), so a concurrent password reset is never
	 * overwritten by a stale legacy verification.
	 */
	completeLazyPasswordUpgrade(
		id: string,
		expectedHash: string,
		nextHash: string,
		migratedAt?: Date
	): Promise<boolean>;
	/* Live pending and migrated counts for this bucket (specs/153). */
	countLazyPasswordMigration(): Promise<{ pending: number; migrated: number }>;
	/* Up to `limit` accounts currently marked `lazyPasswordPending === true`, ordered by `_id` (specs/153). */
	listLazyPasswordPending(limit: number): Promise<User[]>;
	/* Clears `lazyPasswordPending` from all accounts in this bucket; returns the number modified (specs/153). */
	clearLazyPasswordPending(): Promise<number>;
	destroy(id: string): Promise<void>;
	/*
	 * Destroys the area itself, called when its bucket is deleted — the half of bucket deletion that was
	 * missing, which left a `user_<bucket>` collection behind for good. Only reached after the occupancy
	 * guard has passed, so it never destroys a non-empty area.
	 */
	destroyArea(): Promise<void>;
}

export interface UserStoreConstructor {
	new (name?: string): UserStoreInstance;
}

/*
 * One signing or encryption key of an issuer: an addressable bucket, which is its own issuer, or the root
 * issuer, whose keys are stored under the reserved owner `ROOT_KEY_OWNER` (lib/consts/key_owner.ts) and
 * which a bucket with no address signs with.
 *
 * `state` is what makes rotation safe across instances that each cache the set for a short while: a
 * key is `published` before it may sign, so every instance serves it before any signs with it, and a
 * `retired` key stays published until every token it could have signed has expired. A `revoked` key is
 * served by nobody from the moment each instance's cache next reloads.
 *
 * The private members are stored with the key and never leave the server: every surface projects a key
 * through `toPublicJwk`.
 */
export const BucketKey = t.Object({
	_id: t.String(),
	bucketId: t.String(),
	kid: t.String(),
	jwk: t.Union([StoredJWK, StoredPublicJWK]),
	alg: t.String(),
	use: t.Union([t.Literal('sig'), t.Literal('enc')]),
	state: t.Union([
		t.Literal('published'),
		t.Literal('signing'),
		t.Literal('retired'),
		/*
		 * Imported public key used solely to verify signatures from a former issuer during a migration window
		 * (specs/148). Never holds private material, never signs, and expires automatically at `expiresAt`.
		 */
		t.Literal('verify_only'),
		/*
		 * Revoked (specs/087): taken out of service at once because it may be compromised. Never published
		 * again — unlike a retired key, no window keeps what it signed verifying — and kept rather than
		 * deleted, so the audit trail's references resolve and a kid is never reused.
		 */
		t.Literal('revoked')
	]),
	createdAt: t.Date(),
	stateChangedAt: t.Date(),
	/* Required on `verify_only` keys (bounded 1–168 h from import, default 24 h); absent on native keys. */
	expiresAt: t.Optional(t.Date()),
	/* Optional informational label naming the former issuer for an imported `verify_only` key. */
	sourceIssuer: t.Optional(t.String())
});
export type BucketKey = Static<typeof BucketKey>;
export type BucketKeyState = BucketKey['state'];

export interface BucketKeysStoreInstance {
	listByBucket(bucketId: string): Promise<BucketKey[]>;
	find(bucketId: string, kid: string): Promise<BucketKey | null>;
	/*
	 * Insert-if-absent on `_id`: `true` when this call wrote the record, `false` when one was already
	 * there. What makes a bucket's first key exactly one key when two instances create it at once.
	 */
	createIfAbsent(key: BucketKey): Promise<boolean>;
	setState(
		bucketId: string,
		kid: string,
		state: BucketKeyState,
		at: Date
	): Promise<BucketKey | null>;
	destroy(bucketId: string, kid: string): Promise<void>;
	destroyByBucket(bucketId: string): Promise<number>;
}

export interface BucketKeysStoreConstructor {
	new (): BucketKeysStoreInstance;
}

/*
 * One applied schema migration, as the database records it. The `id` is the declared migration's id,
 * which is also the record's primary key — so "applied twice" is not a state the store can hold.
 *
 * `checksum` is of the declaration the migration was applied FROM, not of anything in the data. It
 * exists to catch the one case a present/absent record cannot: a released entry edited after the
 * fact, which is a different migration wearing an id that is already recorded. Without it the gate
 * would report such a database current.
 */
export const SchemaMigrationRecord = t.Object({
	id: t.String(),
	appliedAt: t.Date(),
	checksum: t.String()
});
export type SchemaMigrationRecord = Static<typeof SchemaMigrationRecord>;

export interface SchemaMigrationStoreInstance {
	/*
	 * Every applied record. Read whole rather than queried per id: the runner compares the recorded
	 * set against a declaration of the same small size, so one read beats N lookups, and the gate
	 * needs the complete set anyway to detect a record this release does not declare.
	 */
	all(): Promise<SchemaMigrationRecord[]>;
	/*
	 * Records a migration as applied. On PostgreSQL this participates in the transaction that carries
	 * the effect; on MongoDB it cannot, because a standalone `mongod` is supported and has no
	 * multi-document transaction — which is why every migration step must be safe to apply twice.
	 */
	record(entry: SchemaMigrationRecord): Promise<void>;
	/*
	 * Test- and verification-only. There is deliberately no way to alter a record's id or checksum:
	 * editing history is exactly what the checksum exists to detect, so the store must not offer it.
	 */
	reset(): Promise<void>;
}

/*
 * The migration run lease. Lives in the shared serviceConfig area beside the singleton secrets and
 * the SMTP settings, told apart by a derived id — the same arrangement, for the same reason: it is a
 * singleton whose identity is a name rather than a record.
 *
 * Not in `schemaMigrations`, where a row's id IS a declared migration id and a lease would have to
 * wear a fake one.
 */
export const MigrationLease = t.Object({
	holder: t.String(),
	expiresAt: t.Date()
});
export type MigrationLease = Static<typeof MigrationLease>;

/*
 * The usage-reporting state (specs/113): one singleton in serviceConfig, like the lease above, because it
 * belongs to the instance and to no principal.
 *
 * Times are ISO strings rather than dates so the document reads back identically from both backends: a
 * jsonb column hands back strings where MongoDB hands back dates. A day's counts are partial until both
 * kinds have been added to it, hence the optional members.
 */
export const TelemetryDayCounts = t.Object({
	tokens: t.Optional(t.Record(t.String(), t.Number())),
	serverErrors: t.Optional(t.Number())
});
export type TelemetryDayCounts = Static<typeof TelemetryDayCounts>;

export const RegistrationOutcome = t.Union([
	t.Literal('key'),
	t.Literal('not_yet'),
	t.Literal('muted'),
	t.Literal('key_mismatch'),
	t.Literal('invalid'),
	t.Literal('limited'),
	t.Literal('unavailable'),
	t.Literal('unreachable')
]);
export type RegistrationOutcome = Static<typeof RegistrationOutcome>;

export const Registration = t.Object({
	lastClaimedDay: t.Optional(t.String()),
	firstKeyReportAt: t.Optional(t.String()),
	notBefore: t.Optional(t.String()),
	lastIssuedAt: t.Optional(t.String()),
	lastAnswer: t.Optional(
		t.Object({
			at: t.String(),
			outcome: RegistrationOutcome,
			retryAfterDays: t.Optional(t.Integer({ minimum: 0 })),
			/* One of FoxTrust's six body field names; anything else it names is dropped before it is stored. */
			field: t.Optional(
				t.Union([
					t.Literal('format'),
					t.Literal('instanceId'),
					t.Literal('instanceKey'),
					t.Literal('issuedAt'),
					t.Literal('nonce'),
					t.Literal('signature')
				])
			)
		})
	),
	stopped: t.Optional(t.Union([t.Literal('muted'), t.Literal('key_mismatch')]))
});
export type Registration = Static<typeof Registration>;

export const LookupKey = t.Object({
	receivedAt: t.String(),
	dailyQuota: t.Integer({ minimum: 0 }),
	burst: t.Integer({ minimum: 0 }),
	droppedAt: t.Optional(t.String())
});
export type LookupKey = Static<typeof LookupKey>;

export const LookupFigures = t.Object({
	day: t.String(),
	limit: t.Optional(t.Integer({ minimum: 0 })),
	remaining: t.Optional(t.Integer({ minimum: 0 })),
	at: t.String(),
	exhaustedDay: t.Optional(t.String())
});
export type LookupFigures = Static<typeof LookupFigures>;

export const TelemetryState = t.Object({
	instanceId: t.String(),
	lastClaimedDay: t.Optional(t.String()),
	lastDeliveredAt: t.Optional(t.String()),
	/*
	 * The report as the JSON text that was sent, not as a document: a jsonb column reorders an object's
	 * keys, and the console promises the operator the report exactly as it left the server.
	 */
	lastReport: t.Optional(t.String()),
	counts: t.Optional(t.Record(t.String(), TelemetryDayCounts)),
	/*
	 * The last hourly attack report any process of this instance sent, and when one was last accepted
	 * (specs/114). Text for the reason `lastReport` is; it holds addresses, is overwritten by the next report
	 * and is read only by super administrators.
	 */
	lastAttackReport: t.Optional(t.String()),
	lastAttackDeliveredAt: t.Optional(t.String()),
	/*
	 * The `builtAt` of the last FoxTrust attacker list any process of this instance accepted (specs/125). Kept so
	 * an older signed list is refused after a restart too; only ever raised.
	 */
	attackerListBuiltAt: t.Optional(t.String()),
	/*
	 * The build time of the newest FoxTrust network facts any process of this instance accepted (specs/129 research
	 * R1): the later of the full file's and its update's. Kept so an older signed pair is refused after a restart
	 * too; only ever raised.
	 */
	networkFactsBuiltAt: t.Optional(t.String()),
	/*
	 * Getting a FoxTrust key without an account (specs/136 data-model §3): when this instance may next ask, what
	 * FoxTrust last answered, and the `issuedAt` of the last request, which only ever rises (SI-5).
	 */
	registration: t.Optional(Registration),
	/* The key in use, never the key itself: that is the sealed `foxtrustKey` secret beside this document. */
	lookupKey: t.Optional(LookupKey),
	/* The key's day as FoxTrust last reported it, shared by every process of this instance. */
	lookups: t.Optional(LookupFigures)
});
export type TelemetryState = Static<typeof TelemetryState>;

export interface TelemetryCountDeltas {
	tokens: Record<string, number>;
	serverErrors: number;
}

export interface TelemetryStateStoreInstance {
	/* Get or create. A lost creation race adopts the stored value, so one database has one identifier. */
	instanceId(): Promise<string>;
	/*
	 * Claims a report day. MUST be one atomic statement that succeeds only while the stored day is absent
	 * or earlier: a read-then-write would let two processes both send, which is what this exists to stop.
	 * Called after instanceId(), which guarantees the document exists.
	 */
	claimDay(day: string): Promise<boolean>;
	/* Atomic increments for `day`; every day not in `keepDays` is dropped. */
	addCounts(
		day: string,
		deltas: TelemetryCountDeltas,
		keepDays: readonly string[]
	): Promise<void>;
	/* Records the JSON text that was sent; the delivery time only when it was delivered. */
	recordSend(reportJson: string, deliveredAt: Date | null): Promise<void>;
	/* The same for an attack report; the usage report's fields are left as they are. */
	recordAttackSend(reportJson: string, deliveredAt: Date | null): Promise<void>;
	/*
	 * Sets `attackerListBuiltAt` only when it is absent or earlier, in one atomic statement, so a slow process
	 * can never lower it. Called after instanceId(), which guarantees the document exists.
	 */
	raiseAttackerListBuiltAt(builtAt: string): Promise<void>;
	/* The same for `networkFactsBuiltAt` (specs/129). */
	raiseNetworkFactsBuiltAt(builtAt: string): Promise<void>;
	/*
	 * Claims today's registration (specs/136). MUST be one atomic statement that succeeds only while the stored
	 * `registration.lastClaimedDay` is absent or earlier, for the reason `claimDay` gives.
	 */
	claimRegistrationDay(day: string): Promise<boolean>;
	/*
	 * Merges `changes` into `registration` after removing the members named in `clear`; a member in neither stays
	 * as it is. One statement, so a reader never sees the removal without the change.
	 */
	updateRegistration(
		changes: Partial<Registration>,
		clear?: readonly (keyof Registration)[]
	): Promise<void>;
	/* Replaces `lookupKey` with a new key, or, given only `droppedAt`, marks the stored one dropped. */
	setLookupKey(value: LookupKey | { droppedAt: string }): Promise<void>;
	/*
	 * Replaces `lookups`. When the stored figures are for the same day and carry `exhaustedDay`, that is kept unless
	 * the new figures carry their own: a used-up day never comes back within the day.
	 */
	recordLookups(figures: LookupFigures): Promise<void>;
	/* Sets `registration.firstKeyReportAt` only when it is absent, atomically: the first such report wins. */
	noteFirstKeyReport(at: string): Promise<void>;
	read(): Promise<TelemetryState | null>;
}

export interface TelemetryStateStoreConstructor {
	new (): TelemetryStateStoreInstance;
}

/*
 * The keyring's state as the database knows it (specs/116): one singleton in serviceConfig, like the usage
 * reporting state above and for the same reason. It holds no key material. Times are ISO strings so the
 * document reads back identically from both backends.
 *
 * `fingerprints` confirms, per key id ever used, that the keyring's key under that id is the same key; the
 * rest is what the encryption status shows.
 */
export const UnreadableSecret = t.Object({
	kind: t.String(),
	owner: t.Record(t.String(), t.String()),
	needsKid: t.Optional(t.String()),
	reason: t.Union([
		t.Literal('missing-key'),
		t.Literal('integrity'),
		t.Literal('binding')
	])
});
export type UnreadableSecret = Static<typeof UnreadableSecret>;

export const SealingPassReport = t.Object({
	at: t.String(),
	mode: t.Union([t.Literal('seal'), t.Literal('count')]),
	perKid: t.Record(t.String(), t.Number()),
	plaintext: t.Number(),
	unreadable: t.Array(UnreadableSecret),
	unreadableTotal: t.Number()
});
export type SealingPassReport = Static<typeof SealingPassReport>;

export const KeyringState = t.Object({
	fingerprints: t.Record(t.String(), t.String()),
	generated: t.Optional(
		t.Object({ at: t.String(), applied: t.Boolean(), by: t.String() })
	),
	setupToken: t.Optional(t.String()),
	backupConfirmed: t.Optional(t.Object({ at: t.String(), by: t.String() })),
	report: t.Optional(SealingPassReport),
	regenerated: t.Optional(t.Record(t.String(), t.String()))
});
export type KeyringState = Static<typeof KeyringState>;

/* The fields `patch` sets; `null` removes one. `fingerprints` is written only by `addFingerprintIfAbsent`. */
export type KeyringStatePatch = {
	[K in Exclude<keyof KeyringState, 'fingerprints'>]?: KeyringState[K] | null;
};

export interface KeyringStateStoreInstance {
	read(): Promise<KeyringState | null>;
	/*
	 * Records `fingerprint` for `kid` unless one is recorded already, and answers the one stored after the
	 * call. Two processes recording the same key agree; a process recording different material for a known id
	 * gets the stored one back, which is what lets the startup check refuse it.
	 */
	addFingerprintIfAbsent(kid: string, fingerprint: string): Promise<string>;
	patch(fields: KeyringStatePatch): Promise<void>;
}

export interface KeyringStateStoreConstructor {
	new (): KeyringStateStoreInstance;
}

/*
 * What the encryption pass reads and writes (specs/116 research R8), and nothing else does: every stored leaf
 * of one kind as it is stored, and a compare-and-set of one leaf. A field-level compare-and-set because the
 * ordinary writes rewrite whole records (a bucket's whole `federation`, a person's whole `totp`), and a pass
 * that wrote records back would undo an edit made between its read and its write.
 */
export interface SealedLeaf {
	target: SealTarget;
	value: string | Uint8Array;
	/* A revoked key's private members are never used again; the pass leaves them as they are. */
	revoked?: boolean;
}

export interface SealingStoreInstance {
	scan(kind: SealKind): Promise<SealedLeaf[]>;
	/* Writes `next` only while the leaf still equals `observed`; answers whether it wrote. */
	sealAt(
		target: SealTarget,
		observed: string | Uint8Array,
		next: string | Uint8Array
	): Promise<boolean>;
}

export interface MigrationLeaseStoreInstance {
	read(): Promise<MigrationLease | null>;
	/*
	 * Takes the lease only if none is held, the held one has expired, or it is already this holder's.
	 * Returns whether it won. MUST be one atomic statement: a read-then-write would let two runs both
	 * conclude the lease was free, which is the entire failure this exists to prevent.
	 */
	acquire(holder: string, expiresAt: Date): Promise<boolean>;
	/* Releases only a lease this holder owns, so a run that overran cannot free somebody else's. */
	release(holder: string): Promise<void>;
}

export interface MigrationLeaseStoreConstructor {
	new (): MigrationLeaseStoreInstance;
}

export interface SchemaMigrationStoreConstructor {
	new (): SchemaMigrationStoreInstance;
}

export const AdminAuditEntry = t.Object({
	_id: t.String(),
	actorId: t.String(),
	actorEmail: t.String(),
	action: t.String(),
	targetType: t.String(),
	targetId: t.String(),
	/*
	 * The container within which `targetId` resolves — in practice a bucket id, set only by the
	 * end-user operations. Kept separate from `targetId` rather than fused into it so exact-match
	 * retrieval on a bare target identifier keeps working. Absent where the target resolves alone.
	 *
	 * Written as a string or omitted; read back as a string or `null`, so a consumer never has to tell
	 * "absent" from "not applicable".
	 */
	targetScope: t.Optional(t.Union([t.String(), t.Null()])),
	/*
	 * The group this entry belongs to, and the only thing a group-scoped read selects on.
	 *
	 * Deliberately NOT folded into `targetScope`, which already means "the bucket within which
	 * `targetId` resolves". One field meaning two things depending on `targetType` is unreadable, and
	 * it would break the exact-match retrieval `targetScope` exists as a separate field to preserve.
	 *
	 * Absent for instance-wide actions — settings, keys, JWKS, administrator accounts, the error store,
	 * first-run setup — which belong to no group and stay super-administrator-only. Optional for the
	 * reason `attributes` is: the trail is append-only, so there is no backfill, only a read-side
	 * default.
	 *
	 * Written at the time of the action and never re-derived from `targetId`, so an entry outlives the
	 * container it describes: a group can still see what happened to something that is gone.
	 */
	ownerGroupId: t.Optional(t.Union([t.String(), t.Null()])),
	/*
	 * The group that owned the target before this action — set only when the action moved it to
	 * another group (specs/075), where `ownerGroupId` is the group it moved to.
	 *
	 * A move takes a container from one tenant and gives it to another, and both have a claim to the
	 * record: the group it left needs to see where it went, the group it joined where it came from. A
	 * second field rather than a second entry, because one action writes one entry, and audit-first
	 * could not write two atomically. The group-scoped read selects on either field.
	 */
	formerOwnerGroupId: t.Optional(t.Union([t.String(), t.Null()])),
	/*
	 * The bucket an entry belongs to, and the bucket something left (specs/085). Written today by client and
	 * resource actions (`bucketId`, specs/099); `formerBucketId` survives on the project bucket changes the
	 * trail recorded before projects were removed, which still belong to the history of both buckets.
	 *
	 * Neither is where the target resolves, which is what `targetScope` means. Two fields rather
	 * than an array because each needs an ordinary index to serve the bucket filter on every backend.
	 *
	 * Optional for the reason `attributes` is: no backfill, only absence on older entries.
	 */
	bucketId: t.Optional(t.Union([t.String(), t.Null()])),
	formerBucketId: t.Optional(t.Union([t.String(), t.Null()])),
	/*
	 * The signing key a key action acted on (`bucket.key.*`, `jwks.*`). A key id is public — it is in every
	 * token header the key signs — so it is a value the trail may carry, unlike a field's value.
	 */
	kid: t.Optional(t.Union([t.String(), t.Null()])),
	/*
	 * Every key a rotation or revocation acted on, by role (specs/087): `promoted`, `demoted`, `generated`,
	 * `revoked`, `signing`. One act touches up to three keys and writes one entry, so `kid` alone cannot
	 * name them all; `kid` stays the primary one. Key ids are public, so the map may carry them.
	 */
	keys: t.Optional(t.Union([t.Record(t.String(), t.String()), t.Null()])),
	/*
	 * The application an end user was signed out of (`enduser.application.signout`, specs/089). A client id is
	 * public — every authorization request carries it — so the entry may name it.
	 */
	clientId: t.Optional(t.Union([t.String(), t.Null()])),
	/* The connected service, and the connected account, an action changed (specs/117). Opaque ids, nothing personal. */
	serviceId: t.Optional(t.Union([t.String(), t.Null()])),
	connectedAccountId: t.Optional(t.Union([t.String(), t.Null()])),
	/*
	 * The sign-in provider a connected service is now linked to, null for none, and the service whose link went with
	 * a deleted provider (specs/120). Ids an administrator gave, naming nothing personal.
	 */
	signInProviderId: t.Optional(t.Union([t.String(), t.Null()])),
	unlinked: t.Optional(t.Union([t.String(), t.Null()])),
	/*
	 * An address change (`bucket.address.change`): the slug or hostname the bucket answered at, and the one it
	 * answers at now, null for none. Addresses are public, unlike field values. Entries written before these
	 * fields existed lack them: the route passed them, but nothing stored them.
	 */
	from: t.Optional(t.Union([t.String(), t.Null()])),
	to: t.Optional(t.Union([t.String(), t.Null()])),
	/*
	 * A bucket's scheduled destruction (specs/090): when it was scheduled — on a restore or a destruction, the
	 * schedule that ended — and the date it was due to be destroyed, on the deletion that set it.
	 */
	scheduledAt: t.Optional(t.Union([t.Date(), t.Null()])),
	purgeAt: t.Optional(t.Union([t.Date(), t.Null()])),
	/*
	 * Names of the fields the request set — never their values, so no secret can reach the trail
	 * through this field. Optional because entries written before it existed do not carry it, and the
	 * trail is immutable: there is no backfill, only a read-side default.
	 */
	attributes: t.Optional(t.Array(t.String())),
	/*
	 * What a deletion took with it, as kind → how many. Counts only: never an identifier, never an
	 * email, never a claim, so the secrecy property holds structurally here exactly as it does for
	 * `attributes` above rather than by a redaction rule somebody has to remember.
	 *
	 * A count is enough to reconstruct the deletion because a cascade is all-or-nothing over the
	 * container's contents — an account that was in that bucket went, one that was not did not — which
	 * is why a row per destroyed item would add volume without adding information, and why one
	 * deletion writes one entry however much it destroyed.
	 *
	 * Optional for the reason `attributes` is: the trail is append-only, so there is no backfill, only
	 * a read-side default. Absent on a deletion that destroyed only the container itself, because `{}`
	 * and absent would otherwise say the same thing in two ways.
	 *
	 * Two actions carry something other than a deletion's count here (specs/075), for the same reason a
	 * deletion does — one entry, however much went with it: a move between groups counts the applications
	 * and APIs that moved with the bucket, and the upgrade that made personal groups personal counts the members
	 * it removed. What happened to them is the action's, so a reader takes the verb from `action`.
	 */
	cascade: t.Optional(t.Union([t.Record(t.String(), t.Number()), t.Null()])),
	/*
	 * The agent that performed the action, and the surface it arrived on. Written together or not at
	 * all; absent means the console.
	 *
	 * Optional for the reason `attributes` above is optional and says so: the trail is append-only,
	 * there is no backfill, only a read-side default. A required field would invalidate every entry
	 * written before agents existed.
	 *
	 * The actor stays the administrator. These record *who else* was involved, never instead of them,
	 * which is what lets the constitution's "attributable to the agent and the authorizing principal"
	 * hold without redefining an existing field.
	 *
	 * `scim` is the one surface whose actor is not an administrator: a provisioning connection acting
	 * under its own credential, recorded as the sentinel `connection:<id>` in `actorId`. It carries no
	 * `viaClientId`, because the connection is the actor rather than an agent standing beside one.
	 *
	 * `upstream` is the other: a bucket's upstream identity provider asking for a user's access to end
	 * (specs/072), recorded as the sentinel `upstream:<bucketId>:<providerId>`.
	 *
	 * `self-service` is an end user acting on their own access from their connected-applications page
	 * (specs/095), recorded as the sentinel `enduser:<bucketId>:<accountId>`.
	 */
	viaClientId: t.Optional(t.Union([t.String(), t.Null()])),
	viaSurface: t.Optional(
		t.Union([
			t.Literal('mcp'),
			t.Literal('scim'),
			t.Literal('upstream'),
			t.Literal('self-service'),
			t.Null()
		])
	),
	timestamp: t.Date()
});
export type AdminAuditEntry = Static<typeof AdminAuditEntry>;

export interface AdminAuditQuery {
	// Matches actorId OR actorEmail: a reviewer reads emails, but a deleted admin's entries are
	// findable only by id, and the caller should not have to know which they are holding.
	actor?: string;
	action?: string;
	targetType?: string;
	targetId?: string;
	targetScope?: string;
	/*
	 * Restricts the read to entries belonging to these groups. Set by the handler from the caller's
	 * own memberships and NEVER parsed from the query string — it is the authorization boundary of the
	 * audit read, and a caller-supplied value would be a request to see another tenant's trail.
	 *
	 * An empty array selects nothing, which is the correct answer for an administrator who belongs to
	 * no group. `undefined` means unrestricted and is reachable only for a super administrator.
	 */
	ownerGroupIds?: string[];
	/*
	 * Which surface the action arrived on. `'mcp'` selects agent-initiated actions; `'console'` selects
	 * the rest, which store the field absent rather than set — so the filter translates rather than
	 * compares. `matchesAuditQuery` does that translation, once, for both adapters.
	 */
	viaSurface?: string;
	viaClientId?: string;
	/*
	 * Everything that happened to or in one bucket (specs/085): the bucket itself as the target, anything
	 * resolving within it (`targetScope`), and an entry carrying it (`bucketId`, or
	 * `formerBucketId` on a historical project move). A narrowing like every other filter — the group boundary above still applies.
	 */
	bucket?: string;
	/* What one provisioning connection did (its `connection:<id>` actor) and what was done to it. */
	connection?: string;
	/* Actions starting with this text, matched literally: `bucket.key.` is every key action of a bucket. */
	actionPrefix?: string;
	/* Actions left out: the audited reads, for a list of what was changed (specs/133 FR-025). */
	excludeActions?: readonly string[];
	/* Inclusive bounds on `timestamp`; either is valid alone. */
	from?: Date;
	to?: Date;
	limit?: number;
	offset?: number;
}

export interface AdminAuditPage {
	entries: AdminAuditEntry[];
	// Records matching the filters, independent of limit/offset — the reader needs a page count.
	total: number;
}

// Append-only by construction: there is intentionally no update or delete method, so an
// admin audit trail cannot be tampered with through the adapter (constitution: immutable
// audit log for every state-changing administrative action).
export interface AdminAuditStoreInstance {
	record(
		entry: Omit<AdminAuditEntry, '_id' | 'timestamp'>
	): Promise<AdminAuditEntry>;
	/*
	 * Newest first, ordered by (timestamp desc, _id desc). The `_id` tiebreaker makes the order total,
	 * which is what stops paging from dropping or repeating an entry when timestamps collide.
	 */
	list(query?: AdminAuditQuery): Promise<AdminAuditPage>;
}

export interface AdminAuditStoreConstructor {
	new (): AdminAuditStoreInstance;
}

/*
 * A described-but-not-yet-performed high-consequence MCP operation, and the operator's approval of it.
 *
 * Single-use and expiring, both enforced by this record's existence: redemption deletes it, so a token
 * cannot be spent twice, and the TTL index reaps what nobody confirmed. A self-contained signed token
 * would need no storage but could be neither revoked nor spent once.
 */
export const McpConfirmation = t.Object({
	_id: t.String(),
	/* The tool the token authorizes. A token for one tool never authorizes another. */
	tool: t.String(),
	/*
	 * Canonical target identity — the resolved path parameters, joined. Human-readable on purpose: it
	 * appears in the refusal when a confirmation is presented for the wrong target.
	 */
	targetKey: t.String(),
	/*
	 * SHA-256 over the canonicalised arguments. What makes "the parameters differ from what was
	 * described" checkable rather than aspirational.
	 */
	argumentsHash: t.String(),
	/* One operator's confirmation must not authorize another's call. */
	principalId: t.String(),
	/* Nor one agent's a different agent's. */
	viaClientId: t.String(),
	/* The description the operator was shown, retained so a redemption can be checked against it. */
	report: t.Record(t.String(), t.Unknown()),
	createdAt: t.Date(),
	expiresAt: t.Date()
});
export type McpConfirmation = Static<typeof McpConfirmation>;

export interface McpConfirmationStoreInstance {
	issue(
		data: Omit<McpConfirmation, '_id' | 'createdAt' | 'expiresAt'> & {
			ttlSeconds: number;
		}
	): Promise<McpConfirmation>;
	/*
	 * Deletes and returns the record in one step, so a concurrent second redemption of the same token
	 * finds nothing. Returns null when the token is unknown, already spent, or expired — the caller
	 * cannot tell those apart, and does not need to.
	 */
	redeem(id: string): Promise<McpConfirmation | null>;
	/* Test seam: the count of live confirmations. No product surface lists them. */
	count(): Promise<number>;
}

export interface McpConfirmationStoreConstructor {
	new (): McpConfirmationStoreInstance;
}

/* Which plane raised a fault. Drives the surface filter, and is captured, never inferred. */
export const ErrorSurface = t.Union([
	t.Literal('oauth'),
	t.Literal('admin'),
	t.Literal('mcp'),
	t.Literal('interaction'),
	t.Literal('scim')
]);
export type ErrorSurface = Static<typeof ErrorSurface>;

/* How much of the caller's address a record keeps. See errorStore.originCaptureLevel. */
export type OriginCaptureLevel = 'omitted' | 'anonymized' | 'full';

/*
 * Where in the server a fault arose. Parsed rather than stored as a raw stack: an interpolated error
 * message is the likeliest way a request value reaches this record by accident, so nothing keeps a
 * verbatim stack.
 */
export const ErrorOrigin = t.Object({
	file: t.String(),
	line: t.Union([t.Number(), t.Null()]),
	frame: t.String()
});
export type ErrorOrigin = Static<typeof ErrorOrigin>;

/*
 * One occurrence of a fault. Immutable once written — there is no path through any surface that edits
 * one, which is why the store interface below offers no update.
 */
export const ErrorRecord = t.Object({
	/* The opaque identifier handed to the caller, and the only thing they can report back. */
	reference: t.String(),
	at: t.Date(),
	/*
	 * `null` throughout means "not known" and is written explicitly rather than inferred — an
	 * unauthenticated malformed request genuinely has no client, and guessing one would make the record
	 * lie about who was involved.
	 */
	clientId: t.Union([t.String(), t.Null()]),
	actor: t.Union([t.Object({ id: t.String(), email: t.String() }), t.Null()]),
	scope: t.Union([t.String(), t.Null()]),
	requestId: t.Union([t.String(), t.Null()]),
	/*
	 * The caller's origin at the configured level. `'not-captured'` is distinct from `null`: the first
	 * says the operator chose not to look, the second that there was nothing to see. A reader must not
	 * have to tell those apart by consulting the configuration.
	 */
	origin: t.Union([t.String(), t.Null()]),
	userAgent: t.Union([t.String(), t.Null()]),
	/*
	 * Names of the fields the request carried — never their values, so no secret can reach the store
	 * through this field. Same rule, and the same reason, as AdminAuditEntry.attributes.
	 */
	submittedFields: t.Array(t.String())
});
export type ErrorRecord = Static<typeof ErrorRecord>;

/*
 * A distinct fault, and the unit both the caps and the reader work in. One row per fingerprint, so a
 * fault repeating a thousand times reads as one problem with a magnitude.
 */
export const ErrorGroup = t.Object({
	_id: t.String(),
	fingerprint: t.String(),
	errorCode: t.String(),
	status: t.Number(),
	surface: ErrorSurface,
	/*
	 * Elysia's declaration form (`/admin/api/clients/:id`), never the concrete URL — a concrete path
	 * would split one fault into one group per identifier.
	 */
	route: t.String(),
	method: t.String(),
	origin: ErrorOrigin,
	message: t.String(),
	/* Exact, always. The sample cap bounds retained detail, never the tally. */
	occurrences: t.Number(),
	firstSeenAt: t.Date(),
	lastSeenAt: t.Date(),
	/* Advanced on every occurrence, so a fault that is still happening does not age out mid-life. */
	expiresAt: t.Date(),
	samples: t.Array(ErrorRecord)
});
export type ErrorGroup = Static<typeof ErrorGroup>;

/* What the capture path hands the store: one occurrence, already redacted and fingerprinted. */
export const ErrorOccurrence = t.Object({
	fingerprint: t.String(),
	errorCode: t.String(),
	status: t.Number(),
	surface: ErrorSurface,
	route: t.String(),
	method: t.String(),
	origin: ErrorOrigin,
	message: t.String(),
	record: ErrorRecord
});
export type ErrorOccurrence = Static<typeof ErrorOccurrence>;

export interface ErrorStoreQuery {
	errorCode?: string;
	route?: string;
	surface?: string;
	status?: number;
	clientId?: string;
	/*
	 * Matches actor id OR actor email, like AdminAuditQuery.actor: a reviewer reads emails, but a
	 * deleted administrator's records are findable only by id, and the caller should not have to know
	 * which they are holding.
	 */
	actor?: string;
	reference?: string;
	/* Inclusive bounds on lastSeenAt; either is valid alone. */
	from?: Date;
	to?: Date;
	limit?: number;
	offset?: number;
}

export interface ErrorGroupPage {
	groups: ErrorGroup[];
	/* Groups matching the filters, independent of limit/offset — the reader needs a page count. */
	total: number;
	/*
	 * Failures the queue could not accept since this process started. Non-zero means the page below is
	 * missing faults that really happened, which is a caveat a diagnostic surface must state about
	 * itself rather than leave an operator to assume completeness.
	 */
	dropped: number;
}

export interface ErrorSummaryBucket {
	key: string;
	count: number;
}

export interface ErrorSummary {
	/* Occurrences, not group rows: one fault seen 900 times must outrank nine seen once. */
	total: number;
	byErrorCode: ErrorSummaryBucket[];
	byRoute: ErrorSummaryBucket[];
	dropped: number;
}

export interface ErrorPurgeEstimate {
	groups: number;
	occurrences: number;
}

/*
 * The diagnostic record of server faults. Deliberately offers no update and no per-record delete: an
 * occurrence is immutable, and only a purge removes, and only whole groups.
 *
 * `record()` never rejects to its caller — unlike AdminAuditStoreInstance, which does so that an
 * unaudited mutation is refused. The trade is the opposite here: a fault that cannot be stored must
 * not become a second fault the caller sees.
 */
/*
 * The bounds a write enforces, passed in rather than read by the store.
 *
 * An adapter cannot import ApplicationConfig — configs/application.ts imports the adapter registry, so
 * reading config here would close a cycle. Passing them per write also matches how featureGate reads
 * flags flat per request: a saved setting is applied to the running process, so a bound edited now
 * governs the next write rather than the next boot.
 */
export interface ErrorStoreBounds {
	retentionDays: number;
	maxGroups: number;
	samplesPerGroup: number;
}

export interface ErrorStoreInstance {
	record(
		occurrence: ErrorOccurrence,
		bounds: ErrorStoreBounds
	): Promise<ErrorGroup | undefined>;
	/* Newest first by (lastSeenAt desc, _id desc) — a total order, so paging cannot skip or repeat. */
	list(query?: ErrorStoreQuery): Promise<ErrorGroupPage>;
	get(id: string): Promise<ErrorGroup | undefined>;
	/*
	 * Returns undefined when no such reference exists, so the caller can say "no such record" rather
	 * than showing an empty page the operator has to interpret.
	 */
	findByReference(
		reference: string
	): Promise<{ group: ErrorGroup; sample: ErrorRecord } | undefined>;
	summarize(query?: ErrorStoreQuery): Promise<ErrorSummary>;
	previewPurge(query: ErrorStoreQuery): Promise<ErrorPurgeEstimate>;
	/* Returns how many groups went, which is what the audit trail records. */
	purge(query: ErrorStoreQuery): Promise<number>;
}

export interface ErrorStoreConstructor {
	new (): ErrorStoreInstance;
}

/*
 * How an administrator belongs to a group. `owner` decides who else is in it and whether the group may
 * be deleted; `member` is equal to an owner over everything the group owns and has no say over
 * membership. The distinction is a property of the membership, not a role on the account — the same
 * administrator is an owner of one group and a plain member of another — which is why it cannot live
 * on the user record.
 */
export const GroupMember = t.Object({
	userId: t.String(),
	role: t.Union([t.Literal('owner'), t.Literal('member')])
});
export type GroupMember = Static<typeof GroupMember>;

/*
 * The owner of every user bucket, and the only thing that grants access to one.
 *
 * Replaces the per-container `managedBy: string[]` it was built from. That arrangement could not
 * express a tenant: a container was reachable by the people named on it, so it died with the account
 * that made it, and a second person needed an operator to name them on every container individually.
 *
 * `kind` distinguishes three cases that differ only in their invariants, never in how access is
 * resolved — every access decision anywhere is "does the caller belong to the group that owns this".
 *   - `personal` is created with an account and presented by the console as "Personal". Undeletable,
 *     and its administrator is its one member (specs/075): nobody joins it. Work meant for several people
 *     lives in a regular group, and a bucket moves there from a personal one.
 *   - `regular` is a company or a team.
 *   - `system` is the reserved `unassigned` holding group, which has no members and is exempt from the
 *     at-least-one-owner rule.
 */
export const Group = t.Object({
	_id: t.String(),
	name: t.String(),
	kind: t.Union([
		t.Literal('personal'),
		t.Literal('regular'),
		t.Literal('system')
	]),
	members: t.Array(GroupMember),
	createdAt: t.Date(),
	updatedAt: t.Date()
});
export type Group = Static<typeof Group>;

export interface GroupStoreInstance {
	create(data: {
		_id?: string;
		name: string;
		kind?: Group['kind'];
		members?: GroupMember[];
	}): Promise<Group>;
	find(id: string): Promise<Group | null>;
	list(): Promise<Group[]>;
	/* Runs on every admin request, for both credential types. Indexed on `members.userId`. */
	listByMember(userId: string): Promise<Group[]>;
	/*
	 * The personal group this administrator *owns* — the one whose first member they are, which is the
	 * invariant `assertPersonalOwnerKept` holds — not any personal group they belong to. A personal
	 * group may be shared, and "one they are a member of" answered with somebody else's once they were.
	 */
	findPersonalFor(userId: string): Promise<Group | null>;
	update(
		id: string,
		patch: Partial<Pick<Group, 'name' | 'members'>>
	): Promise<Group | null>;
	destroy(id: string): Promise<void>;
}

export interface GroupStoreConstructor {
	new (): GroupStoreInstance;
}

/*
 * A pending offer of membership in a group.
 *
 * The token is mailed and never stored: only its hash is kept, the same shape
 * `lib/password_reset/challenge.ts` uses, so a database read cannot yield a usable invitation.
 */
export const GroupInvitation = t.Object({
	_id: t.String(),
	groupId: t.String(),
	email: t.String(),
	role: GroupMember.properties.role,
	invitedBy: t.String(),
	tokenHash: t.String(),
	expiresAt: t.Date(),
	acceptedAt: t.Union([t.Date(), t.Null()]),
	createdAt: t.Date()
});
export type GroupInvitation = Static<typeof GroupInvitation>;

export interface GroupInvitationStoreInstance {
	create(data: {
		_id?: string;
		groupId: string;
		email: string;
		role: GroupMember['role'];
		invitedBy: string;
		tokenHash: string;
		ttlSeconds: number;
	}): Promise<GroupInvitation>;
	find(id: string): Promise<GroupInvitation | null>;
	findByTokenHash(tokenHash: string): Promise<GroupInvitation | null>;
	listByGroup(groupId: string): Promise<GroupInvitation[]>;
	markAccepted(id: string): Promise<void>;
	destroy(id: string): Promise<void>;
	destroyByGroup(groupId: string): Promise<void>;
}

export interface GroupInvitationStoreConstructor {
	new (): GroupInvitationStoreInstance;
}

/*
 * An audience this server will mint tokens for, declared by an administrator rather than compiled in.
 *
 * Unique within its namespace — one per addressable bucket, one for everything served at the root —
 * and `_id` is the two joined (`lib/resources/namespace.ts`), so the uniqueness is still the primary key
 * rather than a rule somebody has to remember to check. The same identifier may be declared by two
 * tenants that each have an issuer of their own; resolution only ever reads the namespace of the
 * address a request arrived at. Ownership is not stored here: the resource names its bucket, the
 * bucket names its owning group, and every access decision resolves through that — one source of
 * ownership, as everywhere else.
 */
/*
 * One scope's description. The description is required because a kind alone says nothing a person can
 * read: an undescribed scope is listed as "not described" whatever its kind. `kind` absent means "act" —
 * a scope is shown as merely letting an app see something only when its administrator said so.
 */
export const ScopeDescription = t.Object({
	description: t.String({ minLength: 1, maxLength: 200 }),
	kind: t.Optional(t.Union([t.Literal('see'), t.Literal('act')]))
});
export type ScopeDescription = Static<typeof ScopeDescription>;

/*
 * A condition on an app's rule or an API's access (specs/124 data-model.md): "and only if", added to what the rule
 * or a valid token already allows. Every object is closed, so a release that does not know a kind refuses the record
 * rather than reading past it (research R3).
 */
const closed = { additionalProperties: false } as const;
export const TimeWindowSchema = t.Object(
	{
		days: t.Array(t.Integer({ minimum: 0, maximum: 6 }), {
			minItems: 1,
			maxItems: 7,
			uniqueItems: true
		}),
		start: t.Integer({ minimum: 0, maximum: 1425, multipleOf: 15 }),
		end: t.Integer({ minimum: 0, maximum: 1425, multipleOf: 15 })
	},
	closed
);
/*
 * The network facts part of "From where" (specs/129 data-model §7). Closed at every level: a release that predates a
 * field refuses the record rather than reading the ranges alone and letting everyone through.
 */
const NetworkFactsSchema = t.Object(
	{
		categories: t.Array(
			t.Union([t.Literal('tor'), t.Literal('vpn'), t.Literal('hosting')]),
			{ maxItems: 3, uniqueItems: true }
		),
		countries: t.Optional(
			t.Object(
				{
					mode: t.Union([t.Literal('only'), t.Literal('not')]),
					codes: t.Array(t.String({ pattern: '^[A-Z]{2}$' }), {
						minItems: 1,
						maxItems: 250,
						uniqueItems: true
					})
				},
				closed
			)
		),
		outcome: t.Union([
			t.Object({ kind: t.Literal('refuse') }, closed),
			t.Object(
				{
					kind: t.Literal('sign_in_again'),
					maxAgeMinutes: t.Integer({ minimum: 5, maximum: 1440 }),
					withCode: t.Optional(t.Literal(true)),
					withPasskey: t.Optional(t.Literal(true))
				},
				closed
			)
		])
	},
	closed
);
const NetworkConditionSchema = t.Object(
	{
		kind: t.Literal('network'),
		only: t.Array(t.String({ maxLength: 60 }), { maxItems: 100 }),
		not: t.Array(t.String({ maxLength: 60 }), { maxItems: 100 }),
		facts: t.Optional(NetworkFactsSchema)
	},
	closed
);
const TimeConditionSchema = t.Object(
	{
		kind: t.Literal('time'),
		windows: t.Array(TimeWindowSchema, { minItems: 1, maxItems: 7 })
	},
	closed
);
const AttributeConditionSchema = t.Object(
	{
		kind: t.Literal('attribute'),
		attribute: t.String({ minLength: 1, maxLength: 70 }),
		values: t.Array(t.String({ minLength: 1, maxLength: 200 }), {
			minItems: 1,
			maxItems: 50
		})
	},
	closed
);
const FreshConditionSchema = t.Object(
	{
		kind: t.Literal('fresh'),
		maxAgeMinutes: t.Integer({ minimum: 5, maximum: 1440 }),
		/* Only a sign-in with a code from an authenticator app meets it (specs/128); present only when on. */
		withCode: t.Optional(t.Literal(true)),
		/* Only a full passkey sign-in meets it (specs/143); present only when on, never beside `withCode`. */
		withPasskey: t.Optional(t.Literal(true))
	},
	closed
);
const GroupConditionSchema = t.Object(
	{
		kind: t.Literal('group'),
		groupIds: t.Array(t.String(), { minItems: 1, maxItems: 50 })
	},
	closed
);
/* What a rule of an app may carry: no group condition, because an app's groups live in its "who". */
export const AppConditionSchema = t.Union([
	NetworkConditionSchema,
	TimeConditionSchema,
	AttributeConditionSchema,
	FreshConditionSchema
]);
/* What an API's access may carry: no fresh sign-in, because an API has no session of its own. */
export const ApiConditionSchema = t.Union([
	GroupConditionSchema,
	AttributeConditionSchema,
	NetworkConditionSchema,
	TimeConditionSchema
]);
/*
 * Empty only to hold the zone the API's tool rows read their hours in (specs/131 research R2): one API, one clock,
 * whether or not the API has conditions of its own.
 */
export const ApiAccess = t.Object(
	{
		conditions: t.Array(ApiConditionSchema, { minItems: 0, maxItems: 4 }),
		timeZone: t.Optional(t.String({ maxLength: 64 }))
	},
	closed
);
export type ApiAccess = Static<typeof ApiAccess>;

/*
 * What one tool row may add to the API's own conditions (specs/131 research R1): who, from where, when. No attribute,
 * and no fresh sign-in, which on one tool needs a mark this server does not keep yet.
 */
export const RowConditionSchema = t.Union([
	GroupConditionSchema,
	NetworkConditionSchema,
	TimeConditionSchema
]);
export type RowCondition = Static<typeof RowConditionSchema>;

/*
 * An API's tools table (specs/123): each listed MCP tool needs every scope of its row, and every condition of its row
 * on top of the API's (specs/131); a tool the table does not list, and a client too old to say which method it calls,
 * are refused unless the administrator chose otherwise.
 */
export const ToolsTable = t.Object(
	{
		rows: t.Array(
			t.Object(
				{
					name: t.String(),
					scopes: t.Array(t.String()),
					conditions: t.Optional(
						t.Array(RowConditionSchema, { minItems: 1, maxItems: 4 })
					)
				},
				{ additionalProperties: false }
			)
		),
		otherTools: t.Union([t.Literal('refuse'), t.Literal('token')]),
		withoutMethod: t.Union([t.Literal('refuse'), t.Literal('token')]),
		/* Who may call the API at all (specs/124), decided before the table. */
		access: t.Optional(ApiAccess)
	},
	{ additionalProperties: false }
);
export type ToolsTable = Static<typeof ToolsTable>;

export const ProtectedResource = t.Object({
	_id: t.String(),
	namespace: t.String(),
	/* The canonical identifier: the token audience, and what the admin API addresses. */
	identifier: t.String(),
	/*
	 * The bucket it belongs to, for its whole life (specs/099). Not derivable from `namespace`: every bucket
	 * served at the root shares `@root`.
	 */
	bucketId: t.String(),
	name: t.String(),
	/*
	 * What the resource recognises. Held as an array and joined only at the `ResourceServer` seam,
	 * because a space-delimited string is the wire shape, not a storage shape.
	 */
	scopes: t.Array(t.String()),
	/*
	 * What each scope lets an app do, in the declaring administrator's words, for the consent page — keyed
	 * by scope, and only ever by one of `scopes` above. Optional because a resource is usable without it:
	 * an undescribed scope is shown to the end user as its technical name, under "not described".
	 */
	scopeDescriptions: t.Optional(t.Record(t.String(), ScopeDescription)),
	/*
	 * How the resource verifies a token. `jwt` by default: an independent MCP server can then check a
	 * signature against the published keys with no request back and no credentials of its own, which
	 * is the case this whole capability exists to serve.
	 */
	tokenFormat: t.Union([t.Literal('jwt'), t.Literal('opaque')]),
	accessTokenTTL: t.Number(),
	/*
	 * The application that exchanges the access tokens this API receives for a person's upstream tokens (specs/118
	 * R3): an MCP server calling GitHub for the agent that called it. One per API, as Auth0 links one client.
	 */
	exchangedBy: t.Optional(t.String()),
	/*
	 * Whether a trailing slash distinguishes this identifier from its sibling. Off for every resource
	 * that does not say otherwise, because the MCP specification asks for the slash-free form.
	 */
	trailingSlashSignificant: t.Boolean(),
	/*
	 * Who checks the tokens this API receives (specs/123): its own server, as spec 107 describes and as every API
	 * declared before did, or the operator's proxy, which then asks the project before passing a request on.
	 * Absent means the server.
	 */
	checkedBy: t.Optional(t.Union([t.Literal('server'), t.Literal('proxy')])),
	/* Which scopes each MCP tool needs when the proxy checks the tokens; absent or with no rows, none beyond a valid token. */
	tools: t.Optional(ToolsTable),
	/*
	 * How the person behind a token for this API must have signed in (specs/130 research R1): with a code from an
	 * authenticator app, and no longer ago than this many minutes. Absent means no requirement. Set only by the admin
	 * routes, and enforced by the authorization server at every grant for a person and at the proxy's check, so it
	 * holds whoever checks this API's tokens.
	 */
	requireCode: t.Optional(t.Literal(true)),
	requirePasskey: t.Optional(t.Literal(true)),
	signInEveryMinutes: t.Optional(
		t.Number({ minimum: 60, maximum: 20160, multipleOf: 60 })
	),
	/* As an app's `addressProvenAt` and `addressForgedAt` (specs/124 research R6). */
	proxyAddressProvenAt: t.Optional(t.Date()),
	proxyAddressForgedAt: t.Optional(t.Date()),
	/*
	 * When an administrator last changed who may get in (specs/134 research R6): set only by the paths that change it,
	 * never by a rename, so "Refused recently" can divide before from after.
	 */
	accessSavedAt: t.Optional(t.Date()),
	createdAt: t.Date(),
	updatedAt: t.Date()
});
export type ProtectedResource = Static<typeof ProtectedResource>;

export type ProtectedResourcePatch = Partial<
	Pick<
		ProtectedResource,
		| 'name'
		| 'scopes'
		| 'scopeDescriptions'
		| 'tokenFormat'
		| 'accessTokenTTL'
		| 'checkedBy'
		| 'tools'
		| 'accessSavedAt'
	>
> & {
	/* `null` removes the API's exchanging application (specs/118 R3). */
	exchangedBy?: string | null;
	/* `false` and `null` remove the requirement (specs/130, specs/143); never stored as such. */
	requireCode?: boolean;
	requirePasskey?: boolean;
	signInEveryMinutes?: number | null;
};

export interface ProtectedResourceStoreInstance {
	/* Throws `UniqueValueTaken` when the identifier is already declared in that namespace. */
	create(data: {
		namespace: string;
		identifier: string;
		bucketId: string;
		name: string;
		scopes: string[];
		scopeDescriptions?: Record<string, ScopeDescription>;
		tokenFormat?: 'jwt' | 'opaque';
		accessTokenTTL?: number;
		trailingSlashSignificant?: boolean;
		checkedBy?: 'server' | 'proxy';
		requireCode?: boolean;
		requirePasskey?: boolean;
		signInEveryMinutes?: number | null;
	}): Promise<ProtectedResource>;
	find(
		namespace: string,
		identifier: string
	): Promise<ProtectedResource | null>;
	listByBucket(bucketId: string): Promise<ProtectedResource[]>;
	list(): Promise<ProtectedResource[]>;
	update(
		namespace: string,
		identifier: string,
		patch: ProtectedResourcePatch
	): Promise<ProtectedResource | null>;
	destroy(namespace: string, identifier: string): Promise<void>;
	destroyByBucket(bucketId: string): Promise<number>;
	/*
	 * What the proxy's checks showed about the addresses they pass (specs/124 research R6). Sets only the dates given
	 * and leaves `updatedAt` alone: it is the check's observation, not an administrator's change.
	 */
	noteProxyAddress(
		namespace: string,
		identifier: string,
		fields: Partial<
			Pick<ProtectedResource, 'proxyAddressProvenAt' | 'proxyAddressForgedAt'>
		>
	): Promise<void>;
	/*
	 * Moves every declaration of a bucket from one namespace to another, all or nothing — what a bucket's
	 * first address of its own does to the declarations it made at the root. Answers the
	 * identifiers already taken in the target instead of moving any, including one taken by a
	 * concurrent declaration part-way through — the adapter contract has no multi-record transaction,
	 * so the moves already made are undone rather than left half-applied.
	 */
	moveBucketNamespace(
		bucketId: string,
		from: string,
		to: string
	): Promise<{ moved: number } | { conflicts: string[] }>;
}

export interface ProtectedResourceStoreConstructor {
	new (): ProtectedResourceStoreInstance;
}

/*
 * Which upstream ID-token claim names the same person as which SCIM attribute. The link between a SCIM
 * record and a federated sign-in is decided by this pair and never by an email address (specs/070 R14).
 */
export const ConnectionCorrelation = t.Object(
	{
		claim: t.String({ minLength: 1, maxLength: 64 }),
		attribute: t.Union([t.Literal('externalId'), t.Literal('userName')])
	},
	{ additionalProperties: false }
);
export type ConnectionCorrelation = Static<typeof ConnectionCorrelation>;

/* Public keys only; `lib/models/client/keystore.ts` refuses private and symmetric members on resolution. */
export const KeyCredential = t.Object({
	kind: t.Literal('key'),
	jwks: t.Optional(
		t.Object({ keys: t.Array(t.Record(t.String(), t.Unknown())) })
	),
	jwksUri: t.Optional(t.String()),
	signingAlg: t.Optional(t.String()),
	issuedAt: t.Date()
});
export type KeyCredential = Static<typeof KeyCredential>;

/* The secret itself is shown once at issue and never stored: only its SHA-256 digest is. */
export const SecretCredential = t.Object({
	kind: t.Literal('secret'),
	digest: t.String(),
	issuedAt: t.Date(),
	/*
	 * The first token obtained with this secret (specs/088 R3), written once. First rather than last use,
	 * because a directory uses the new value continuously: a rule keyed on its last use would never end the
	 * previous one.
	 */
	firstUsedAt: t.Optional(t.Date())
});
export type SecretCredential = Static<typeof SecretCredential>;

/*
 * The value a client secret or a static token held before it was replaced, kept working for a while so a
 * replacement is not an outage (specs/088). At most one per slot. Its end is decided by
 * lib/provisioning/overlap.ts and nowhere else; `lastUsedAt` is what that rule reads, written at most once
 * a minute.
 */
export const PreviousCredential = t.Object({
	digest: t.String({ pattern: '^[0-9a-f]{64}$' }),
	issuedAt: t.Date(),
	replacedAt: t.Date(),
	/* A static token's own expiry, carried over from when it was current. */
	expiresAt: t.Optional(t.Date()),
	lastUsedAt: t.Optional(t.Date())
});
export type PreviousCredential = Static<typeof PreviousCredential>;

/* Which directory a connection's console guidance speaks for. Presentation only: no runtime decision reads it. */
export const KnownDirectoryId = t.Union([
	t.Literal('entra'),
	t.Literal('okta'),
	t.Literal('generic')
]);
export type KnownDirectoryId = Static<typeof KnownDirectoryId>;

/*
 * The most deprovisionings a connection may make within a rolling window before it is held (specs/072
 * FR-017). Bounded so a slip cannot disable the guard by setting a window of a second or a count nobody reaches.
 */
export const DeprovisioningThreshold = t.Object(
	{
		count: t.Integer({ minimum: 1, maximum: 100000 }),
		windowSeconds: t.Integer({ minimum: 300, maximum: 604800 })
	},
	{ additionalProperties: false }
);
export type DeprovisioningThreshold = Static<typeof DeprovisioningThreshold>;

export const DeprovisioningHold = t.Object({
	since: t.Date(),
	count: t.Integer()
});
export type DeprovisioningHold = Static<typeof DeprovisioningHold>;

/*
 * One customer directory's right to provision one bucket over SCIM. Its `_id` is what an end user's
 * `provisionedBy` holds, and `scim-<_id>` is the OAuth client the key and secret credentials authenticate
 * as — synthesized from this record on resolution, never stored (specs/070 R2).
 *
 * `providerKey` is derived by the store from `bucketId` and `providerId` and never accepted from a caller,
 * so "one connection per provider" is a unique index rather than a rule a route has to remember.
 */
export const ProvisioningConnection = t.Object({
	_id: t.String(),
	bucketId: t.String(),
	displayName: t.String(),
	enabled: t.Boolean(),
	providerId: t.String(),
	providerKey: t.String(),
	correlation: ConnectionCorrelation,
	emailTrust: t.Union([t.Literal('trusted'), t.Literal('untrusted')]),
	oauthCredential: t.Union([KeyCredential, SecretCredential, t.Null()]),
	staticTokenDigest: t.Optional(t.String()),
	staticTokenIssuedAt: t.Optional(t.Date()),
	/* After it the static token is refused (RFC 7644 §7.4). Set on every issue, backfilled by a migration. */
	staticTokenExpiresAt: t.Optional(t.Date()),
	/* The first SCIM request accepted with the current static token, written once and cleared on issue. */
	staticTokenFirstUsedAt: t.Optional(t.Date()),
	/* The overlapping previous client secret and static token (specs/088), each absent when there is none. */
	previousSecret: t.Optional(PreviousCredential),
	previousStaticToken: t.Optional(PreviousCredential),
	directory: t.Optional(KnownDirectoryId),
	lastUsedAt: t.Optional(t.Date()),
	threshold: t.Optional(DeprovisioningThreshold),
	/*
	 * Which generation of the deprovisioning tally is counting (absent = 0). Moving it on is how a release
	 * or a threshold change starts the count afresh: the old generation's records are left to expire.
	 */
	tallyEpoch: t.Optional(t.Integer({ minimum: 0 })),
	/*
	 * Present while the connection is held. Not in the patch type below: only `holdIfFree` sets it and only
	 * `releaseHold` clears it, so no edit of the connection can end a hold as a side effect (specs/072 FR-023).
	 */
	hold: t.Optional(DeprovisioningHold),
	createdAt: t.Date(),
	updatedAt: t.Date()
});
export type ProvisioningConnection = Static<typeof ProvisioningConnection>;

/* A key present with an undefined value removes the field, as in the user store. */
export type ProvisioningConnectionPatch = Partial<
	Pick<
		ProvisioningConnection,
		| 'displayName'
		| 'enabled'
		| 'correlation'
		| 'emailTrust'
		| 'oauthCredential'
		| 'staticTokenDigest'
		| 'staticTokenIssuedAt'
		| 'staticTokenExpiresAt'
		| 'staticTokenFirstUsedAt'
		| 'previousSecret'
		| 'previousStaticToken'
		| 'directory'
		| 'threshold'
		| 'tallyEpoch'
	>
>;

/* A connection's two credential slots as the overlap rule names them. */
export type CredentialSlot = 'secret' | 'static_token';

/* One held connection, as the cross-bucket holds read lists it. */
export interface HeldConnection {
	_id: string;
	bucketId: string;
	displayName: string;
	hold: DeprovisioningHold;
	/* The tally generation the hold's refused removals are recorded under (absent = 0). */
	tallyEpoch?: number;
}

export type NewProvisioningConnection = Omit<
	ProvisioningConnection,
	'providerKey' | 'createdAt' | 'updatedAt'
>;

export interface ProvisioningConnectionStoreInstance {
	/* Throws `UniqueValueTaken` (field `provider` or `staticToken`) when a unique key is already held. */
	create(
		connection: NewProvisioningConnection
	): Promise<ProvisioningConnection>;
	find(id: string): Promise<ProvisioningConnection | null>;
	listByBucket(bucketId: string): Promise<ProvisioningConnection[]>;
	/*
	 * The buckets with at least one held connection, each once: what lets the bucket list mark every held
	 * bucket with one read rather than one per row.
	 */
	bucketsHolding(): Promise<string[]>;
	findByProvider(
		bucketId: string,
		providerId: string
	): Promise<ProvisioningConnection | null>;
	findByStaticTokenDigest(
		digest: string
	): Promise<ProvisioningConnection | null>;
	/* The connection whose overlapping previous static token has this digest, live or not: the caller judges. */
	findByPreviousStaticTokenDigest(
		digest: string
	): Promise<ProvisioningConnection | null>;
	update(
		id: string,
		patch: ProvisioningConnectionPatch
	): Promise<ProvisioningConnection | null>;
	/* Writes `lastUsedAt` only, so a request's bookkeeping never races an administrator's edit. */
	touch(id: string, at: Date): Promise<void>;
	/*
	 * A credential's use, written alone for the reason `touch` is. `current` sets the slot's first use only
	 * where none is recorded (one write per value); `previous` sets the previous value's last use, and the
	 * caller throttles it to once a minute. Writes nothing when the slot holds no such value.
	 */
	noteCredentialUse(
		id: string,
		slot: CredentialSlot,
		which: 'current' | 'previous',
		at: Date
	): Promise<void>;
	/*
	 * Removes the slot's previous value only while its digest is still `digest`, in one conditional write,
	 * and answers whether this call removed it — so two administrators ending it together act once.
	 */
	retirePrevious(
		id: string,
		slot: CredentialSlot,
		digest: string
	): Promise<boolean>;
	/* Every held connection on the instance, with the fields a cross-bucket count and link need. */
	listHeld(): Promise<HeldConnection[]>;
	/*
	 * Sets `hold` only where none is present, in one conditional write, and answers whether *this* call set
	 * it. Of many requests tripping the threshold together exactly one is told `true`, and only that one
	 * records the hold and alerts — a burst of refusals must not mail the administrators a hundred times.
	 */
	holdIfFree(id: string, hold: DeprovisioningHold): Promise<boolean>;
	/*
	 * Clears `hold` and moves `tallyEpoch` on, in one write, only where a hold is present; answers the
	 * released connection, or `null` when it was not held (or does not exist).
	 */
	releaseHold(id: string): Promise<ProvisioningConnection | null>;
	destroy(id: string): Promise<void>;
	/* Answers the ids removed, because the bucket-delete route revokes each connection's tokens after. */
	destroyByBucket(bucketId: string): Promise<string[]>;
}

export interface ProvisioningConnectionStoreConstructor {
	new (): ProvisioningConnectionStoreInstance;
}

/*
 * Who an outside authorization server connection's rule applies to: everyone in the project, or the members
 * of any of these bucket groups (specs/108). Groups are named by id, which a rename never changes; a group
 * deleted since matches nobody, because nothing points back to a group for a deletion to cascade along.
 */
export const OutsideServerAudience = t.Union([
	t.Literal('everyone'),
	t.Object({ groupIds: t.Array(t.String()) })
]);
export type OutsideServerAudience = Static<typeof OutsideServerAudience>;

export const OutsideServerRule = t.Object({
	appliesTo: OutsideServerAudience,
	resources: t.Array(
		t.Object({ identifier: t.String(), scopes: t.Array(t.String()) })
	)
});
export type OutsideServerRule = Static<typeof OutsideServerRule>;

/*
 * An outside authorization server a project vouches for its people to with ID-JAGs (specs/108): which of the
 * project's applications may ask, how each is known there, and who may get which MCP servers and scopes.
 * The `_id` is derived from the project and the issuer (lib/assertions/outside_server_id.ts), so one issuer
 * per project is the primary key rather than a rule a route has to remember.
 */
export const OutsideAuthorizationServer = t.Object({
	_id: t.String(),
	bucketId: t.String(),
	issuer: t.String(),
	displayName: t.String(),
	clients: t.Array(
		t.Object({
			clientId: t.String(),
			externalClientId: t.Optional(t.String())
		})
	),
	rules: t.Array(OutsideServerRule),
	/* The project application the outside server signs people in with, which decides the `sub` it knows them by. */
	signInClientId: t.Optional(t.String()),
	includeEmail: t.Boolean(),
	createdAt: t.Date(),
	updatedAt: t.Date()
});
export type OutsideAuthorizationServer = Static<
	typeof OutsideAuthorizationServer
>;

export interface OutsideAuthorizationServerStoreInstance {
	/* Throws `UniqueValueTaken` when the project already connects this issuer. */
	create(
		record: OutsideAuthorizationServer
	): Promise<OutsideAuthorizationServer>;
	find(id: string): Promise<OutsideAuthorizationServer | null>;
	listByBucket(bucketId: string): Promise<OutsideAuthorizationServer[]>;
	/*
	 * The whole record, written in place of the stored one. Whole rather than a patch so that removing an
	 * optional member means the same on every backend; the record is small and edited by one administrator.
	 */
	replace(record: OutsideAuthorizationServer): Promise<void>;
	destroy(id: string): Promise<void>;
	destroyByBucket(bucketId: string): Promise<number>;
}

export interface OutsideAuthorizationServerStoreConstructor {
	new (): OutsideAuthorizationServerStoreInstance;
}

/*
 * Who a path rule of an app behind a proxy admits (specs/122): members of any of these bucket groups, anyone
 * signed in to the project, anyone at all, or no one. Groups are named by id, as an outside server's rule names
 * them, so a rename changes nothing and a group deleted since matches nobody. `public` with `subtree: false`
 * covers its exact path only.
 */
export const BehindProxyWho = t.Union([
	t.Object({
		kind: t.Literal('groups'),
		groupIds: t.Array(t.String(), { minItems: 1, maxItems: 50 })
	}),
	t.Object({ kind: t.Literal('project') }),
	t.Object({ kind: t.Literal('public'), subtree: t.Boolean() }),
	t.Object({ kind: t.Literal('none') }),
	/*
	 * A rule with conditions (specs/124): the "who" it narrows and its own conditions, as a kind of its own so a
	 * release that predates conditions refuses the record instead of reading the inner "who" (research R3).
	 */
	t.Object(
		{
			kind: t.Literal('conditional'),
			who: t.Union([
				t.Object({
					kind: t.Literal('groups'),
					groupIds: t.Array(t.String(), { minItems: 1, maxItems: 50 })
				}),
				t.Object({ kind: t.Literal('project') })
			]),
			conditions: t.Array(AppConditionSchema, { minItems: 1, maxItems: 4 })
		},
		{ additionalProperties: false }
	)
]);
export type BehindProxyWho = Static<typeof BehindProxyWho>;

/* A path as entered (canonical, no trailing slash); exactly one rule of an app is for `/`. */
export const BehindProxyRule = t.Object({
	path: t.String({ maxLength: 512 }),
	who: BehindProxyWho
});
export type BehindProxyRule = Static<typeof BehindProxyRule>;

/*
 * A web app a project puts sign-in in front of through the operator's own proxy (specs/122). Belongs to its
 * bucket for life and goes with it. `address` is the canonical origin (lib/behind_proxy/address.ts) and is unique
 * per bucket — the datastore's unique index, not a route's lookup, is what makes that hold. The four dates are
 * the console's checklist: the first three are written once, `lastAskedAt` at most once a minute.
 */
export const BehindProxyApp = t.Object({
	_id: t.String(),
	bucketId: t.String(),
	name: t.String({ minLength: 1, maxLength: 100 }),
	address: t.String(),
	proxyKind: t.Union([
		t.Literal('caddy'),
		t.Literal('traefik'),
		t.Literal('nginx')
	]),
	rules: t.Array(BehindProxyRule, { maxItems: 50 }),
	/* The IANA zone the app's time conditions and refusal pages read the clock in (specs/124). */
	timeZone: t.Optional(t.String({ maxLength: 64 })),
	firstAskedAt: t.Optional(t.Date()),
	firstSignInAt: t.Optional(t.Date()),
	firstAllowedAt: t.Optional(t.Date()),
	lastAskedAt: t.Optional(t.Date()),
	/*
	 * When the proxy last proved it passes people's addresses, and when the console's probe address last reached the
	 * check — the proxy passing a browser's own value on (specs/124 research R6). Latest values, at most once a minute.
	 */
	addressProvenAt: t.Optional(t.Date()),
	addressForgedAt: t.Optional(t.Date()),
	/*
	 * When an administrator last changed who may get in (specs/134 research R6): set only by the paths that change it,
	 * never by a rename, so "Refused recently" can divide before from after.
	 */
	accessSavedAt: t.Optional(t.Date()),
	createdAt: t.Date(),
	updatedAt: t.Date()
});
export type BehindProxyApp = Static<typeof BehindProxyApp>;

/* What an administrator changes. `rules` is replaced as a whole; `updatedAt` is the store's to set. */
export type BehindProxyAppPatch = Partial<
	Pick<
		BehindProxyApp,
		'name' | 'address' | 'proxyKind' | 'rules' | 'accessSavedAt'
	>
> & {
	/* Null removes it. */
	timeZone?: string | null;
};

/*
 * The checklist's dates, as a check or a sign-in reports them. Each `first*` is written only where none is
 * recorded, so the first time stays the first; `lastAskedAt` is written as given. Throttling is the caller's.
 */
export type BehindProxyAppUsage = Partial<
	Pick<
		BehindProxyApp,
		| 'firstAskedAt'
		| 'firstSignInAt'
		| 'firstAllowedAt'
		| 'lastAskedAt'
		| 'addressProvenAt'
		| 'addressForgedAt'
	>
>;

export interface BehindProxyAppStoreInstance {
	listByBucket(bucketId: string): Promise<BehindProxyApp[]>;
	find(id: string): Promise<BehindProxyApp | null>;
	/* Throws `UniqueValueTaken` (field `address`) when the bucket already holds an app at this address. */
	create(record: BehindProxyApp): Promise<BehindProxyApp>;
	/*
	 * Answers the changed app, or `null` when there is none. Throws `UniqueValueTaken` (field `address`) when the
	 * new address is another app's of the same bucket.
	 */
	update(
		id: string,
		patch: BehindProxyAppPatch
	): Promise<BehindProxyApp | null>;
	delete(id: string): Promise<void>;
	/* Answers the ids removed, so the bucket-delete route can end each app's sessions after. */
	destroyByBucket(bucketId: string): Promise<string[]>;
	/* Writes the checklist's dates alone, so a request's bookkeeping never races an administrator's edit. */
	noteUsage(id: string, fields: BehindProxyAppUsage): Promise<void>;
}

export interface BehindProxyAppStoreConstructor {
	new (): BehindProxyAppStoreInstance;
}

/*
 * People's accounts at connected services (specs/117). Every read is scoped to a project, so an id that
 * belongs to another project reads as absent. The `destroyBy*` methods return the records they removed, so
 * the caller can ask each provider to revoke what it issued.
 */
export interface ConnectedAccountStoreInstance {
	/* Writes the record under its derived id: an insert, or a replace of the same upstream account. */
	put(record: ConnectedAccount): Promise<{ created: boolean }>;
	find(bucketId: string, id: string): Promise<ConnectedAccount | null>;
	listByAccount(
		bucketId: string,
		accountId: string
	): Promise<ConnectedAccount[]>;
	countByAccountAndService(
		bucketId: string,
		accountId: string,
		serviceId: string
	): Promise<number>;
	countByService(bucketId: string, serviceId: string): Promise<number>;
	destroy(bucketId: string, id: string): Promise<ConnectedAccount | null>;
	destroyByAccount(
		bucketId: string,
		accountId: string
	): Promise<ConnectedAccount[]>;
	destroyByService(
		bucketId: string,
		serviceId: string
	): Promise<ConnectedAccount[]>;
	destroyByBucket(bucketId: string): Promise<ConnectedAccount[]>;
	/*
	 * The refresh lease (specs/118 R9). Takes it only when none is held or the held one ran out, and answers with the
	 * record as stored at that moment, or `null` when another holder has it or the record is gone.
	 */
	claimRefresh(
		bucketId: string,
		id: string,
		holder: string,
		now: number,
		until: number
	): Promise<ConnectedAccount | null>;
	/* Writes a refresh's result and frees the lease, only while `holder` still holds it. */
	finishRefresh(
		bucketId: string,
		id: string,
		holder: string,
		patch: RefreshedTokens
	): Promise<boolean>;
	releaseRefresh(bucketId: string, id: string, holder: string): Promise<void>;
	/* Marks the account broken unless it already is; `first` says this call broke it, so one mail goes. */
	markBroken(
		bucketId: string,
		id: string,
		reason: ConnectedAccountBreak,
		at: number
	): Promise<{ first: boolean }>;
	/* A field update, never a whole-record write, so it cannot undo a refresh that lands beside it. */
	noteUse(
		bucketId: string,
		id: string,
		clientId: string,
		at: number
	): Promise<void>;
	/* Accounts across projects the keep-alive pass is due to refresh (specs/118 R11). */
	listKeepAliveDue(due: KeepAliveDue): Promise<ConnectedAccount[]>;
}

/* What a refresh writes. A refresh token the provider did not replace is passed through unchanged. */
export interface RefreshedTokens {
	accessToken: string;
	refreshToken?: string;
	tokenType: string;
	accessTokenExpiresAt?: number;
	refreshTokenExpiresAt?: number;
	scopes: string[];
	refreshedAt: number;
}

export interface KeepAliveDue {
	/* Refreshed (or connected) before this, epoch seconds. */
	staleBefore: number;
	/* Or holding a refresh token that expires before this. */
	expiringBefore: number;
	/* And used by some agent at or after this. */
	usedSince: number;
	limit: number;
}

export interface ConnectedAccountStoreConstructor {
	new (): ConnectedAccountStoreInstance;
}

export const RefusedOperation = t.Union([
	t.Literal('deactivate'),
	t.Literal('delete')
]);
export type RefusedOperation = Static<typeof RefusedOperation>;

/*
 * One person a held connection was refused the removal of, in one generation of its hold (specs/084 R2). The
 * `_id` is `${connectionId}:${epoch}:${userId}`, so a directory retrying the same removal bumps `attempts`
 * on one record rather than adding another. `operation` is the most recent refused one.
 *
 * The epoch is the connection's `tallyEpoch` when refused: a release moves it on, so a refusal racing the
 * release lands in a generation no read asks for, and the next hold starts empty.
 */
export const ProvisioningRefusal = t.Object({
	_id: t.String(),
	connectionId: t.String(),
	bucketId: t.String(),
	epoch: t.Integer({ minimum: 0 }),
	userId: t.String(),
	operation: RefusedOperation,
	firstAt: t.Date(),
	lastAt: t.Date(),
	attempts: t.Integer({ minimum: 1 })
});
export type ProvisioningRefusal = Static<typeof ProvisioningRefusal>;

export interface ProvisioningRefusalInput {
	connectionId: string;
	bucketId: string;
	epoch: number;
	userId: string;
	operation: RefusedOperation;
	at: Date;
}

export interface ProvisioningRefusalPage {
	/* Most recent attempt first. */
	refusals: ProvisioningRefusal[];
	/* Every record of the generation, however many `refusals` holds. */
	total: number;
}

export interface ProvisioningRefusalStoreInstance {
	/*
	 * Records one refused removal, in one atomic write: inserted with `attempts: 1` the first time, and on
	 * every later refusal of the same person in the same generation `attempts` is incremented and `lastAt`
	 * and `operation` replaced. Concurrent refusals never lose an attempt.
	 */
	note(input: ProvisioningRefusalInput): Promise<void>;
	/* One generation's refusals, most recent first, at most `limit`; a `limit` of 0 reads the total alone. */
	list(
		connectionId: string,
		epoch: number,
		limit: number
	): Promise<ProvisioningRefusalPage>;
	/* Answers how many records went, every generation of the connection included. */
	destroyByConnection(connectionId: string): Promise<number>;
	destroyByBucket(bucketId: string): Promise<number>;
}

export interface ProvisioningRefusalStoreConstructor {
	new (): ProvisioningRefusalStoreInstance;
}

/*
 * A person's activity (specs/133): what this server decided about them. Every value is an enumeration of the server,
 * an id, a path or tools-table row an administrator set, or an address the server attributed; never text a request
 * carried (research R5, R6, R8).
 */
export const PersonActivityKind = t.Union([
	t.Literal('signIn'),
	t.Literal('app'),
	t.Literal('api')
]);
export type PersonActivityKind = Static<typeof PersonActivityKind>;

export const ActivityOutcome = t.Union([
	t.Literal('let_in'),
	t.Literal('sign_in_again'),
	t.Literal('refused')
]);
export type ActivityOutcome = Static<typeof ActivityOutcome>;

export const ACTIVITY_REASONS = [
	'signed_in',
	'wrong_password',
	'locked',
	'deactivated',
	'email_unverified',
	'wrong_code',
	'code_required',
	'provider_closed',
	'not_in_group',
	'cannot_sign_in',
	'not_from_network',
	'outside_hours',
	'attribute_mismatch',
	'network_facts_unknown',
	'rule_no_one',
	'ambiguous_path',
	'unsafe_value',
	'sign_in_again',
	'sign_in_not_fresh',
	'no_person',
	'tool_not_listed',
	'tool_unnamed',
	'old_client',
	'bad_mcp_header',
	'insufficient_scope',
	/* An app behind the proxy or an API checked at it let the person through (specs/134). */
	'used',
	/*
	 * A known account's passkey failed at the sign-in door (specs/139): its signature, its counter or its mark. Never noted
	 * for an unknown passkey, whose account nobody knows.
	 */
	'passkey_refused',
	/* An application requires a passkey and the sign-in was not one (specs/142). */
	'passkey_required',
	/* Adaptive MFA step-up outcomes (specs/155). */
	'adaptive_step_up_counted',
	'adaptive_step_up_passed',
	'adaptive_step_up_failed',
	'other'
] as const;
export type ActivityReason = (typeof ACTIVITY_REASONS)[number];
export const ActivityReason = t.Union(
	ACTIVITY_REASONS.map((reason) => t.Literal(reason))
);

export const ActivityBrowser = t.Union([
	t.Literal('chrome'),
	t.Literal('edge'),
	t.Literal('firefox'),
	t.Literal('safari'),
	t.Literal('opera'),
	t.Literal('samsung'),
	t.Literal('other')
]);
export type ActivityBrowser = Static<typeof ActivityBrowser>;

export const ActivitySystem = t.Union([
	t.Literal('windows'),
	t.Literal('macos'),
	t.Literal('ios'),
	t.Literal('android'),
	t.Literal('linux'),
	t.Literal('chromeos'),
	t.Literal('other')
]);
export type ActivitySystem = Static<typeof ActivitySystem>;

export const ActivityCategory = t.Union([
	t.Literal('tor'),
	t.Literal('vpn'),
	t.Literal('hosting')
]);
export type ActivityCategory = Static<typeof ActivityCategory>;

export const ActivityPlace = t.Object({
	/* The application signed in to, or the client of the token an API was called with. */
	clientId: t.Optional(t.String()),
	/* A sign-in through `proxy.<bucketId>`: the origin of its validated redirect URI, which names the app. */
	appOrigin: t.Optional(t.String()),
	appId: t.Optional(t.String()),
	/* An API's canonical identifier. */
	resource: t.Optional(t.String()),
	/* The path of the app rule that decided, as configured; never the request's path. */
	rule: t.Optional(t.String()),
	/* A tools-table row name, or `*another` (lib/consts/person_activity.ts). */
	tool: t.Optional(t.String()),
	providerId: t.Optional(t.String())
});
export type ActivityPlace = Static<typeof ActivityPlace>;

export const PersonActivityRow = t.Object({
	_id: t.String(),
	bucketId: t.String(),
	accountId: t.String(),
	/* The UTC day of the events, `YYYY-MM-DD`. */
	day: t.String(),
	kind: PersonActivityKind,
	outcome: ActivityOutcome,
	reason: ActivityReason,
	place: ActivityPlace,
	method: t.Optional(
		t.Union([
			t.Literal('password'),
			t.Literal('password_code'),
			t.Literal('password_email_otp'),
			t.Literal('provider'),
			/* Read from the sign-in's `amr` holding `pop` (specs/139), before its context. */
			t.Literal('passkey')
		])
	),
	freshness: t.Optional(
		t.Object({
			requireCode: t.Optional(t.Literal(true)),
			requirePasskey: t.Optional(t.Literal(true)),
			maxAgeSeconds: t.Optional(t.Integer({ minimum: 0 }))
		})
	),
	address: t.Optional(t.String()),
	addressFrom: t.Optional(t.Union([t.Literal('sign_in'), t.Literal('proxy')])),
	facts: t.Optional(
		t.Object({
			country: t.Optional(t.String()),
			categories: t.Array(ActivityCategory)
		})
	),
	/*
	 * The network owner and location of `address`, looked up at FoxTrust's API at the flush (specs/136 data-model
	 * §4): only these five members, ever, and only on a row with an address. It follows its address when rows merge.
	 */
	lookup: t.Optional(
		t.Object(
			{
				asn: t.Optional(t.Integer({ minimum: 0 })),
				asName: t.Optional(t.String({ maxLength: 200 })),
				regionCode: t.Optional(t.String({ maxLength: 8 })),
				region: t.Optional(t.String({ maxLength: 200 })),
				city: t.Optional(t.String({ maxLength: 200 }))
			},
			{ additionalProperties: false }
		)
	),
	device: t.Optional(
		t.Object({ browser: ActivityBrowser, system: ActivitySystem })
	),
	/* Why the account's owner was emailed about this sign-in (specs/138): it came from a new network, browser or both. */
	alerted: t.Optional(
		t.Union([t.Literal('network'), t.Literal('browser'), t.Literal('both')])
	),
	/* Closed-union factual triggers that caused an adaptive MFA evaluation or challenge (specs/155). */
	riskSignals: t.Optional(
		t.Array(
			t.Union([
				t.Literal('attacker_list'),
				t.Literal('tor'),
				t.Literal('vpn'),
				t.Literal('hosting'),
				t.Literal('country'),
				t.Literal('new_country'),
				t.Literal('new_device')
			]),
			{ maxItems: 7 }
		)
	),
	/* Verification factor chosen to satisfy adaptive MFA step-up (specs/155). */
	stepUpMethod: t.Optional(
		t.Union([t.Literal('passkey'), t.Literal('totp'), t.Literal('email_otp')])
	),
	/*
	 * An API use row's tools (specs/134 research R3): distinct, the names kept first, at most 20; each a tools-table
	 * row name or `*another`, never the caller's text.
	 */
	tools: t.Optional(t.Array(t.String(), { maxItems: 20 })),
	count: t.Integer({ minimum: 1 }),
	firstAt: t.Date(),
	lastAt: t.Date(),
	expiresAt: t.Date()
});
export type PersonActivityRow = Static<typeof PersonActivityRow>;
export type ActivityLookup = NonNullable<PersonActivityRow['lookup']>;

/* Where a page of a person's timeline ended: the next page starts strictly before it. */
export interface PersonActivityCursor {
	lastAt: Date;
	id: string;
}

export interface PersonActivityQuery {
	kind?: PersonActivityKind;
	outcome?: ActivityOutcome;
	before?: PersonActivityCursor;
	limit: number;
	now: Date;
}

export interface PersonActivityPage {
	/* Newest `lastAt` first, ties by `_id`; never a row whose `expiresAt` has passed. */
	rows: PersonActivityRow[];
	next: PersonActivityCursor | null;
}

export interface PersonActivityWriteResult {
	written: number;
	failed: number;
}

export interface PersonActivityStoreInstance {
	/*
	 * Adds each row: inserted the first time, and on every later write of the same `_id` its `count` added, `firstAt`
	 * lowered, `lastAt` and `expiresAt` raised, and the address, facts and device replaced when the write carries
	 * them. Rows go in chunks; a chunk that fails is counted as failed and never retried here, because a retried
	 * addition counts twice (specs/133 research R11).
	 */
	write(rows: readonly PersonActivityRow[]): Promise<PersonActivityWriteResult>;
	listForPerson(
		bucketId: string,
		accountId: string,
		query: PersonActivityQuery
	): Promise<PersonActivityPage>;
	/* The days among `days` on which the project has an overflow row. */
	overflowDays(
		bucketId: string,
		days: readonly string[],
		now: Date
	): Promise<string[]>;
	/*
	 * A project's refusals and "sign in again" rows of people (never its overflow rows) last written at or after
	 * `since`, newest first by `(lastAt, _id)`, at most `limit`: what "Refused recently" reads (specs/134 research R6).
	 */
	listRefusals(
		bucketId: string,
		query: { since: Date; now: Date; limit: number }
	): Promise<PersonActivityRow[]>;
	destroyPerson(bucketId: string, accountId: string): Promise<number>;
	destroyBucket(bucketId: string): Promise<number>;
}

export interface PersonActivityStoreConstructor {
	new (): PersonActivityStoreInstance;
}

/* The transports WebAuthn Level 3 defines; a browser's other values are dropped, never stored (specs/139). */
export const PASSKEY_TRANSPORTS = [
	'usb',
	'nfc',
	'ble',
	'internal',
	'hybrid',
	'cable',
	'smart-card'
] as const;
export type PasskeyTransport = (typeof PASSKEY_TRANSPORTS)[number];

/*
 * A name a person gave a passkey: 1–64 characters, trimmed (no white space at either end), no control characters.
 * A mail never carries it (specs/139 research R17): someone who added a passkey could name it to mislead.
 */
const PASSKEY_NAME_PATTERN =
	'^[^\\s\\x00-\\x1F\\x7F](?:[^\\x00-\\x1F\\x7F]*[^\\s\\x00-\\x1F\\x7F])?$';

/*
 * One passkey of one person in one project (specs/139 data-model). Its own store area rather than a list on the
 * person, because the counter and `lastUsedAt` change at every sign-in, and a list read and written back is what
 * AGENTS.md forbids. Unowned (lib/consts/storage_inventory.ts): a person keeps passkeys through a lock and a sign-out
 * everywhere, so the paths that delete a person, a project or an unproven account remove them by hand.
 */
export const Passkey = t.Object({
	/* 22 random base64url characters: the id in URLs and forms, never the credential id. */
	_id: t.String({ minLength: 22, maxLength: 22 }),
	bucketId: t.String(),
	accountId: t.String(),
	/* base64url; at most 1023 bytes (WebAuthn §5.1). Unique with `bucketId`. */
	credentialId: t.String({
		minLength: 1,
		maxLength: 1366,
		pattern: '^[A-Za-z0-9_-]+$'
	}),
	/* The COSE public key, base64url. A public key: a copy grants nothing (lib/consts/sealed_fields.ts). */
	publicKey: t.String({ minLength: 1, maxLength: 4096 }),
	/* The RP ID the passkey was made for; compared with the project's current one at every use. */
	rpId: t.String(),
	/* The signature counter last accepted; written only by `recordUse`. */
	counter: t.Integer({ minimum: 0 }),
	/* The BE flag at creation: "can be synced". */
	backupEligible: t.Boolean(),
	/* The BS flag, refreshed at every use: "is synced". */
	backedUp: t.Boolean(),
	transports: t.Array(
		t.Union(PASSKEY_TRANSPORTS.map((transport) => t.Literal(transport))),
		{ maxItems: 8 }
	),
	/* As declared by the device, in UUID form; stored, never trusted or shown in this release. */
	aaguid: t.String(),
	createdAt: t.Date(),
	/*
	 * The proof the add was made under (FR-026). `password` is the offer after a sign-in with a password alone
	 * (specs/141), and only such a passkey is ever `conditional`. Spec 145 adds passkey sign-up (`registration`),
	 * self-service email recovery (`recovery`), administrator setup links (`admin_link`), and opt-in provider-only
	 * enrollment (`federated_mail`).
	 */
	createdVia: t.Union([
		t.Literal('passkey'),
		t.Literal('password_code'),
		t.Literal('password_mail'),
		t.Literal('password'),
		t.Literal('registration'),
		t.Literal('recovery'),
		t.Literal('admin_link'),
		t.Literal('federated_mail'),
		t.Literal('migration')
	]),
	/* The browser and system it was made on, from closed sets: the default name, and what a mail says. */
	createdOn: t.Object({ browser: ActivityBrowser, system: ActivitySystem }),
	name: t.Optional(
		t.String({ minLength: 1, maxLength: 64, pattern: PASSKEY_NAME_PATTERN })
	),
	lastUsedAt: t.Optional(t.Date()),
	/* Set when a use reported a lower counter (FR-015); while set, the passkey is refused for good. */
	copiedAt: t.Optional(t.Date()),
	/*
	 * "This wasn't me" (specs/139 research R16): the sha256 hex of the mailed secret and its end (epoch seconds),
	 * cleared once spent. On the passkey rather than in an account-owned area, so a sign-out everywhere by whoever
	 * added it cannot kill the owner's link.
	 */
	notMe: t.Optional(t.Object({ digest: t.String(), exp: t.Number() })),
	/*
	 * A passkey made after a password alone (specs/141 research R2, R6): it signs in as that password does, never as two
	 * factors, until it is confirmed. Not the browser's `mediation: 'conditional'` (autofill and silent creation), which
	 * the sign-in and offer pages also use; the two share only a word. Absent means full, so every earlier record reads
	 * as it did.
	 */
	conditional: t.Optional(t.Literal(true)),
	/*
	 * The mailed "Yes, this was me" while the passkey is conditional: the sha256 hex of the secret, its end (epoch
	 * seconds), and the sha256 hex of the holder of the browser session that made it, which is the only session the link
	 * acts in. On the passkey for `notMe`'s reason; removed together with `conditional`.
	 */
	confirm: t.Optional(
		t.Object({ digest: t.String(), exp: t.Number(), holder: t.String() })
	),
	/*
	 * Set to `createdAt + 72h` when created via self-service email recovery (specs/145 Q1=A): while in the future,
	 * signing in with this passkey caps reached ACR at `multi_factor` (never `phishing_resistant`). Cleared early if the
	 * person signs in with another full passkey.
	 */
	recoveredUntil: t.Optional(t.Date())
});
export type Passkey = Static<typeof Passkey>;

/*
 * People's passkeys (specs/139). Every read is scoped to a project, so a record of another project reads as absent.
 * The conditional writes are single statements on every backend, so two racing writers cannot both win.
 */
export interface PasskeyStoreInstance {
	/* Inserts; a passkey with the same credential id in the project answers 'exists' and writes nothing. */
	create(record: Passkey): Promise<'created' | 'exists'>;
	findByCredential(
		bucketId: string,
		credentialId: string
	): Promise<Passkey | null>;
	find(bucketId: string, id: string): Promise<Passkey | null>;
	listOf(bucketId: string, accountId: string): Promise<Passkey[]>;
	countOf(bucketId: string, accountId: string): Promise<number>;
	/*
	 * A sign-in's use: writes the counter, `lastUsedAt` and `backedUp` only where the stored counter is lower than the
	 * new one, or both are zero, and the passkey is not marked copied. Answers whether it wrote; losing the race
	 * refuses the sign-in (specs/139 research R5).
	 */
	recordUse(
		bucketId: string,
		id: string,
		use: { counter: number; backedUp: boolean; at: Date }
	): Promise<boolean>;
	/* Sets `copiedAt` once; a later call keeps the first time. */
	markCopied(bucketId: string, id: string, at: Date): Promise<void>;
	rename(
		bucketId: string,
		accountId: string,
		id: string,
		name: string | undefined
	): Promise<boolean>;
	/* Answers whether it removed. */
	remove(bucketId: string, accountId: string, id: string): Promise<boolean>;
	/* Every passkey of the person created at or after `since`; answers how many went. */
	removeAddedSince(
		bucketId: string,
		accountId: string,
		since: Date
	): Promise<number>;
	removeAllOf(bucketId: string, accountId: string): Promise<number>;
	removeAllIn(bucketId: string): Promise<number>;
	/*
	 * "This wasn't me": clears `notMe` only where its digest is `digest` and `exp > now` (epoch seconds). Answers
	 * whether it did, so one link acts once even when two requests race.
	 */
	spendNotMe(
		bucketId: string,
		id: string,
		digest: string,
		now: number
	): Promise<boolean>;
	/*
	 * The people of the project holding passkeys made for `rpId` and not marked copied, with how many each: the only
	 * passkeys that can sign them in there. What the turn-off preview, the Sign-in tab's count and the address change
	 * preview count (specs/140 research R6).
	 */
	holdingIn(
		bucketId: string,
		rpId: string,
		/* `full`: leave conditional passkeys out, for a count of who can meet a requirement of a passkey (specs/142). */
		options?: { full?: boolean }
	): Promise<{ accountId: string; passkeys: number }[]>;
	/*
	 * Makes a conditional passkey full: removes `conditional` and `confirm` only where `conditional` is set. Answers
	 * whether it did, so of two racing confirmations exactly one is told it did (specs/141).
	 */
	confirm(bucketId: string, id: string): Promise<boolean>;
	/*
	 * Lifts the 72-hour recovery ACR cooldown (`recoveredUntil`) from every recovered passkey of `(bucketId, accountId)`
	 * once the person signs in with another full passkey (specs/145 Q1=A). Returns how many passkeys were updated.
	 */
	clearRecoveryCaps(bucketId: string, accountId: string): Promise<number>;
	/*
	 * Whether any project holds a passkey with this credential id made for this RP ID. The one read of this area across
	 * projects, and asked only to decide whether a browser may be told a passkey is unknown (specs/141 research R10).
	 */
	knownAnywhere(rpId: string, credentialId: string): Promise<boolean>;
}

export interface PasskeyStoreConstructor {
	new (): PasskeyStoreInstance;
}

/*
 * A named set of one bucket's end users — what a bucket's roles always meant to be: flat, and a person may
 * be in any number of them. Kept by administrators, or owned by exactly one provisioning connection
 * (`provisionedBy`, the same field and meaning as on `User`), never both.
 *
 * Its members are not on this record. They are `BucketGroupMember` records, one per membership, so a change
 * to a 100,000-member group costs what the change costs rather than what the group costs (specs/071 research R1).
 */
export const BucketGroup = t.Object({
	_id: t.String(),
	bucketId: t.String(),
	displayName: t.String(),
	/* Unique per bucket, case-insensitively; derived on every write (lib/adapters/end_user_keys.ts). */
	displayNameKey: t.String(),
	externalId: t.Optional(t.String()),
	/* Unique per connection; present only beside `externalId` and `provisionedBy`. */
	externalIdKey: t.Optional(t.String()),
	provisionedBy: t.Optional(t.String()),
	createdAt: t.Date(),
	updatedAt: t.Date()
});
export type BucketGroup = Static<typeof BucketGroup>;

/* The id is `groupId:userId`, so adding the same member twice is the same record (membershipIdOf). */
export const BucketGroupMember = t.Object({
	_id: t.String(),
	groupId: t.String(),
	userId: t.String(),
	bucketId: t.String(),
	createdAt: t.Date()
});
export type BucketGroupMember = Static<typeof BucketGroupMember>;

export type NewBucketGroup = Pick<
	BucketGroup,
	'_id' | 'bucketId' | 'displayName' | 'externalId' | 'provisionedBy'
>;

/* Equality on fixed fields, ANDed, as `EndUserFilter`; `member` resolves through the membership area. */
export interface BucketGroupFilter {
	bucketId: string;
	provisionedBy?: string;
	id?: string;
	displayName?: string;
	externalId?: string;
	member?: string;
}

export interface BucketGroupQueryResult {
	groups: BucketGroup[];
	totalResults: number;
}

/*
 * One accepted change to a group. Every refusal a caller can provoke is decided before this reaches the
 * store; what the store may still refuse is a unique key, and it refuses that before touching a membership.
 * A key present with an undefined value removes the field.
 */
export interface BucketGroupChange {
	attributes?: Partial<
		Pick<BucketGroup, 'displayName' | 'externalId' | 'provisionedBy'>
	>;
	add?: string[];
	remove?: string[];
}

export interface BucketGroupStoreInstance {
	/* Throws UniqueValueTaken ('displayName' | 'externalId') before writing any membership. */
	create(group: NewBucketGroup, memberIds?: string[]): Promise<BucketGroup>;
	find(id: string): Promise<BucketGroup | null>;
	/* Up to MAX_END_USER_PAGE groups by id, in no particular order. */
	findMany(ids: string[]): Promise<BucketGroup[]>;
	/* Ordered by `_id`; `count: 0` answers only the total. */
	query(
		filter: BucketGroupFilter,
		page: EndUserPage
	): Promise<BucketGroupQueryResult>;
	/* Member ids ordered by user id; the whole set without a page. */
	memberIds(groupId: string, page?: EndUserPage): Promise<string[]>;
	memberCount(groupId: string): Promise<number>;
	/*
	 * Each user's group ids in the bucket, optionally only those of one connection — the claim's read for one
	 * user and a SCIM `/Users` page's for many.
	 */
	groupIdsOf(
		bucketId: string,
		userIds: string[],
		provisionedBy?: string
	): Promise<Map<string, string[]>>;
	/*
	 * Attributes first, then additions, then removals; `updatedAt` advances. One transaction where the
	 * backend has one (lib/consts/storage_divergences.ts, `bucket-group-change-atomicity`). Answers null for an
	 * unknown group. Throws UniqueValueTaken, having written nothing, on a taken name or external identifier.
	 */
	change(
		groupId: string,
		change: BucketGroupChange
	): Promise<BucketGroup | null>;
	/* Deletes the user's memberships in the bucket — the user is being deleted. */
	removeUser(bucketId: string, userId: string): Promise<void>;
	/* Memberships first, then the group: an interrupted delete leaves a smaller group, never orphans. */
	destroy(id: string): Promise<void>;
	destroyByBucket(bucketId: string): Promise<void>;
}

export interface BucketGroupStoreConstructor {
	new (): BucketGroupStoreInstance;
}

/*
 * A super administrator's decision that one client description document, or one host publishing them,
 * may reach the administrative MCP plane.
 *
 * Read live on every request rather than held in `ApplicationConfig`, because a withdrawal has to land
 * on the agent's next call — including on an instance that did not serve the withdrawal, which an
 * applied setting does not reach.
 */
export const McpClientPermission = t.Object({
	/* The permitted identifier URL, or the bare host when the entry is host-wide. */
	_id: t.String(),
	kind: t.Union([t.Literal('identifier'), t.Literal('host')]),
	/*
	 * Requires the client to authenticate by proving possession of a key it published in its own
	 * document. This is what defeats loopback impersonation outright: a stolen authorization code
	 * cannot be redeemed without the private half, which an impersonator does not have.
	 */
	requireKeyProof: t.Boolean(),
	/*
	 * Set only where the document offers loopback redirect targets alone. Such a document proves
	 * control of a domain but cannot prove which local process will receive the code, so the
	 * administrator granting it has to say they were told.
	 */
	loopbackAcknowledged: t.Boolean(),
	acknowledgedBy: t.Optional(t.String()),
	acknowledgedAt: t.Optional(t.Date()),
	createdAt: t.Date()
});
export type McpClientPermission = Static<typeof McpClientPermission>;

export interface McpClientPermissionStoreInstance {
	create(data: {
		_id: string;
		kind: 'identifier' | 'host';
		requireKeyProof?: boolean;
		loopbackAcknowledged?: boolean;
		acknowledgedBy?: string;
	}): Promise<McpClientPermission>;
	find(id: string): Promise<McpClientPermission | null>;
	list(): Promise<McpClientPermission[]>;
	update(
		id: string,
		patch: Partial<Pick<McpClientPermission, 'requireKeyProof'>>
	): Promise<McpClientPermission | null>;
	destroy(id: string): Promise<void>;
	/*
	 * Resolves an identifier against both kinds of entry in one call, so a caller cannot check the
	 * exact-identifier entries and forget the host-wide ones — which would be a silent refusal of an
	 * access the operator did grant.
	 */
	findFor(identifier: string): Promise<McpClientPermission | null>;
}

export interface McpClientPermissionStoreConstructor {
	new (): McpClientPermissionStoreInstance;
}

export const BlockedMcpAttemptReason = t.Union([
	t.Literal('client_not_permitted'),
	t.Literal('cimd_disabled'),
	t.Literal('dcr_not_allowed'),
	t.Literal('key_proof_required'),
	t.Literal('passkey_required'),
	t.Literal('redirect_uri_mismatch')
]);
export type BlockedMcpAttemptReason = Static<typeof BlockedMcpAttemptReason>;

export const McpBlockedAttempt = t.Object({
	_id: t.String(),
	reason: BlockedMcpAttemptReason,
	clientId: t.Optional(t.String()),
	permittable: t.Boolean(),
	count: t.Number(),
	firstSeenAt: t.Date(),
	lastSeenAt: t.Date(),
	expiresAt: t.Date()
});
export type McpBlockedAttempt = Static<typeof McpBlockedAttempt>;

export interface McpBlockedAttemptStoreInstance {
	record(entry: {
		_id: string;
		reason: BlockedMcpAttemptReason;
		clientId?: string;
		permittable: boolean;
		now: Date;
		expiresAt: Date;
		maxEntries: number;
	}): Promise<void>;
	listRecent(now: Date, limit: number): Promise<McpBlockedAttempt[]>;
	clearExpired(now: Date): Promise<void>;
}

export interface McpBlockedAttemptStoreConstructor {
	new (): McpBlockedAttemptStoreInstance;
}

export const VerificationMethod = t.Union([
	t.Literal('link'),
	t.Literal('code')
]);
export type VerificationMethod = Static<typeof VerificationMethod>;

/*
 * A bucket's scheduled destruction (specs/090): when it was deleted, by whom, and when it will be
 * destroyed. `purge` is internal — present only once a destruction has begun — and is never shown.
 */
export const BucketDeletion = t.Object({
	scheduledAt: t.Date(),
	purgeAt: t.Date(),
	scheduledBy: t.Object({
		userId: t.String(),
		email: t.Optional(t.String())
	}),
	purge: t.Optional(
		t.Object({
			/* A destruction in progress; another may start only after this. */
			claimedUntil: t.Date(),
			/* The `bucket.purge` audit entry was written, so a retried destruction never writes a second. */
			recordedAt: t.Optional(t.Date())
		})
	)
});
export type BucketDeletion = Static<typeof BucketDeletion>;

/*
 * A project's answer to FoxTrust's attacker list (specs/125). `exempt` holds networks never checked against the list,
 * each canonical (lib/behind_proxy/net.ts) and optionally ending at `until`.
 */
export const PasswordGuessingMode = t.Union([
	t.Literal('nothing'),
	t.Literal('count'),
	t.Literal('step_up'),
	t.Literal('refuse')
]);
export type PasswordGuessingMode = Static<typeof PasswordGuessingMode>;

export const PasswordGuessingExemption = t.Object(
	{
		network: t.String({ minLength: 1, maxLength: 60 }),
		until: t.Optional(t.String({ format: 'date-time' }))
	},
	{ additionalProperties: false }
);
export type PasswordGuessingExemption = Static<
	typeof PasswordGuessingExemption
>;

export const PasswordGuessingSetting = t.Object(
	{
		mode: PasswordGuessingMode,
		exempt: t.Array(PasswordGuessingExemption, { maxItems: 100 })
	},
	{ additionalProperties: false }
);
export type PasswordGuessingSetting = Static<typeof PasswordGuessingSetting>;

export const AdaptiveMfaMode = t.Union([
	t.Literal('off'),
	t.Literal('count'),
	t.Literal('step_up')
]);
export type AdaptiveMfaMode = Static<typeof AdaptiveMfaMode>;

export const AdaptiveMfaFallback = t.Union([
	t.Literal('email_otp'),
	t.Literal('totp_enroll')
]);
export type AdaptiveMfaFallback = Static<typeof AdaptiveMfaFallback>;

export const AdaptiveMfaCountriesRule = t.Object(
	{
		rule: t.Union([t.Literal('only'), t.Literal('not')]),
		codes: t.Array(t.String({ pattern: '^[A-Z]{2}$' }), {
			minItems: 1,
			maxItems: 250
		})
	},
	{ additionalProperties: false }
);
export type AdaptiveMfaCountriesRule = Static<typeof AdaptiveMfaCountriesRule>;

export const AdaptiveMfaSignals = t.Object(
	{
		tor: t.Optional(t.Boolean()),
		vpn: t.Optional(t.Boolean()),
		hosting: t.Optional(t.Boolean()),
		countries: t.Optional(AdaptiveMfaCountriesRule),
		newCountry: t.Optional(t.Boolean()),
		newDevice: t.Optional(t.Boolean())
	},
	{ additionalProperties: false }
);
export type AdaptiveMfaSignals = Static<typeof AdaptiveMfaSignals>;

export const AdaptiveMfaPolicy = t.Object(
	{
		mode: AdaptiveMfaMode,
		fallback: AdaptiveMfaFallback,
		signals: AdaptiveMfaSignals
	},
	{ additionalProperties: false }
);
export type AdaptiveMfaPolicy = Static<typeof AdaptiveMfaPolicy>;

export const LazyMigrationConnectorType = t.Union([
	t.Literal('cognito'),
	t.Literal('oidc_password'),
	t.Literal('webhook')
]);
export type LazyMigrationConnectorType = Static<
	typeof LazyMigrationConnectorType
>;

export const LazyMigrationHealthCategory = t.Union([
	t.Literal('ok'),
	t.Literal('auth_failed'),
	t.Literal('rate_limited'),
	t.Literal('timeout'),
	t.Literal('upstream_error'),
	t.Literal('blocked_address'),
	t.Literal('invalid_response')
]);
export type LazyMigrationHealthCategory = Static<
	typeof LazyMigrationHealthCategory
>;

export const LazyMigrationHealth = t.Object(
	{
		category: LazyMigrationHealthCategory,
		at: t.Date()
	},
	{ additionalProperties: false }
);
export type LazyMigrationHealth = Static<typeof LazyMigrationHealth>;

/*
 * Embedded lazy password verification profile for pre-seeded migrations (specs/153).
 * `connectorSecret` is a single unified leaf sealed under `lazyMigrationSecret`.
 */
export const LazyPasswordMigrationProfile = t.Object(
	{
		type: LazyMigrationConnectorType,
		enabled: t.Boolean(),
		timeoutMs: t.Number({ minimum: 1000, maximum: 15000, multipleOf: 1 }),
		targetCutoverAt: t.Optional(t.Date()),
		connectorSecret: t.Optional(t.String()),
		cognitoRegion: t.Optional(t.String()),
		cognitoUserPoolId: t.Optional(t.String()),
		cognitoClientId: t.Optional(t.String()),
		oidcTokenEndpoint: t.Optional(t.String()),
		oidcClientId: t.Optional(t.String()),
		oidcGrantType: t.Optional(
			t.Union([
				t.Literal('password'),
				t.Literal('http://auth0.com/oauth/grant-type/password-realm')
			])
		),
		oidcRealm: t.Optional(t.String()),
		oidcAudience: t.Optional(t.String()),
		oidcScope: t.Optional(t.String()),
		webhookUrl: t.Optional(t.String()),
		lastHealth: t.Optional(LazyMigrationHealth),
		createdAt: t.Date(),
		updatedAt: t.Date()
	},
	{ additionalProperties: false }
);
export type LazyPasswordMigrationProfile = Static<
	typeof LazyPasswordMigrationProfile
>;

export const UserBucket = t.Object({
	_id: t.String(),
	name: t.String(),
	/*
	 * The name the bucket's end users know the service by — "Acme ID" — shown at the top of the page where they
	 * allow an app access. Separate from `name`, which is the operator's label in a list and may say
	 * "prod-eu-users". Optional: without it that page shows the bucket's address, never `name`.
	 */
	displayName: t.Optional(t.String()),
	/*
	 * The bucket's address: the path segment its endpoints live beneath, and the path component of its
	 * issuer identifier. Distinct from `name`, which is the display name an operator reads in a list
	 * ("Default users") and carries spaces and capitals — one field cannot answer to both a human
	 * reading a table and a URL without failing one of them.
	 *
	 * Optional in the type because a bucket written before slugs existed has none, and such a bucket is
	 * simply not addressable until one is assigned. The default bucket has one too, but never uses it
	 * in an address: it is served at the root, which is what keeps every existing integration working.
	 */
	slug: t.Optional(t.String()),
	/*
	 * The bucket's own hostname, when it has one: `acme.auth.example.com`, and then its issuer
	 * identifier is that origin and its endpoints are the bare paths beneath it.
	 *
	 * **Mutually exclusive with `slug` as an address.** A named bucket holds one or the other, never
	 * both, and the write path refuses a body carrying both rather than resolving it by precedence — a
	 * bucket reachable at two addresses holds two issuer identifiers, which is the one thing an issuer
	 * identifier may not have, and a silent precedence rule leaves the operator who supplied the other
	 * believing it took effect.
	 *
	 * Present ⇔ addressed by a hostname of its own. A subdomain of the instance's host is not stored
	 * here: it is derived from the slug, and `subdomain` below says the slug is used that way. Which
	 * address state a bucket is in is *derived*, by `addressOf` in lib/configs/issuer.ts, and read from
	 * there rather than re-inferred at each site.
	 *
	 * Stored normalised — case folded, no trailing dot, no port (lib/consts/request_host.ts) — because
	 * uniqueness over a name compared in two forms is not uniqueness.
	 */
	host: t.Optional(t.String()),
	/*
	 * The slug is a subdomain of the instance's host rather than a path segment beneath it:
	 * `acme.auth.example.com` instead of `auth.example.com/acme` (specs/101).
	 *
	 * Present only with `slug`, never with `host`. The full name is not stored because it embeds the
	 * instance's host: stored, it would keep answering beneath the old host after `ISSUER` changed, while
	 * derived it follows `ISSUER` exactly as a path issuer does. The slug stays the project's one name
	 * across path and subdomain, so moving between the two writes no name at all.
	 *
	 * Absent on every record written before the form existed, which reads as the form it already had.
	 */
	subdomain: t.Optional(t.Literal(true)),
	/*
	 * When a request first reached this bucket's hostname, and when one last did.
	 *
	 * The only honest thing this server can say about whether an address works. Whether the name resolves
	 * here and whether a certificate exists for it are facts about the world outside the process, and
	 * both go stale the moment they are checked — a stored "verified" would be asserted once and believed
	 * long after it stopped being true. "A request arrived" either happened or did not.
	 *
	 * Embedded rather than given an area of its own, for the reason `User.federated` and `User.totp`
	 * record about themselves: bucket deletion destroys the record with the bucket, so no cascade arm
	 * needs to know the field exists.
	 *
	 * Written debounced and never on the response path — see lib/admin/auth/hostArrivals.ts.
	 */
	hostFirstSeenAt: t.Optional(t.Date()),
	hostLastSeenAt: t.Optional(t.Date()),
	/* The group that owns this bucket. Every access decision resolves through it. */
	ownerGroupId: t.String(),
	/*
	 * The plan this bucket is on (specs/102), recorded rather than implied: the catalogue's default when the bucket
	 * was created, so making another plan the default moves no existing bucket. Present on every bucket outside the
	 * System group — written at creation, by the 2026-10-18 migration, and when an owner change takes a bucket out
	 * of the System group — and changed only by `setPlan`. Ignored on a System-group bucket, which has no plan.
	 */
	planId: t.Optional(t.String()),
	/*
	 * Whether this bucket accepts an email and a password at all. Replaces `authMethods`, which was a
	 * dead field: nothing read it, and the admin bodies omitted it entirely, so no operator could set it.
	 *
	 * `false` means the login page renders no password form and every password-only door — sign-in,
	 * both registration methods, both forgot-password methods — answers 403. Defaulted `true` on read in
	 * both adapters, so a bucket document written before this field existed keeps the behaviour it had.
	 *
	 * Federation availability is deliberately NOT the mirror of this: it is derived from
	 * `federation.some((p) => p.enabled)`, so a provider is enabled in exactly one place. Two fields that
	 * both claim to say whether federation works is the shape that disagrees after the first edit.
	 */
	passwordLogin: t.Boolean(),
	/* This bucket's upstream providers, credentials included. Managed only through their own routes. */
	federation: t.Array(FederationProvider),
	/*
	 * Provider ids in the order their buttons appear (specs/088 R10), read through `orderProviders`. Beside
	 * `federation` rather than an order of that array, so a move never rewrites the providers — every provider
	 * write is a whole-array read-modify-write, and a move that rewrote it could revert a concurrent edit.
	 * Absent means the catalogue order, so nothing reshuffles on upgrade; an id no longer present is ignored.
	 */
	signInOrder: t.Optional(t.Array(t.String())),
	/*
	 * The services this project lets its people connect (specs/117), beside `federation` for the same reasons:
	 * owned by the project for life, deleted with it, sealed by the project store's decorator. Absent on a
	 * project written before 117, read as none. Managed only through their own routes.
	 */
	connectedServices: t.Optional(t.Array(ConnectedService)),
	// Whether self-service registration is accepted for this bucket. The reserved
	// admin bucket seeds this false; every other bucket defaults true.
	//
	// Governs the PASSWORD registration form only. Federated provisioning is the
	// per-provider `provisioning` knob — which is what lets a bucket close password
	// sign-ups while still accepting anyone from its corporate IdP.
	registrationOpen: t.Boolean(),
	// Whether a newly registered account must verify its email before it counts as
	// verified (and, when required, before it can sign in).
	emailVerificationRequired: t.Boolean(),
	// Which proof the registrant uses when verification is required.
	verificationMethod: VerificationMethod,
	/*
	 * Whether a **password** sign-in to this bucket must also carry a one-time code from an
	 * authenticator app. Defaulted `false` on read in both adapters, so a bucket document written
	 * before this field existed keeps the behaviour it had.
	 *
	 * A boolean beside `passwordLogin` rather than an enum replacing it, deliberately. An enum
	 * `'password' | 'password_totp'` would be a second field claiming to say whether the password
	 * door is open — precisely the shape `passwordLogin` above warns about, and it disagrees with
	 * `passwordLogin` the first time somebody edits one and not the other. As a boolean the two
	 * compose: `passwordLogin` says whether the door exists, this says whether it needs two keys.
	 *
	 * Governs the password door only. Federated sign-in is never gated by it — the upstream provider
	 * owns its own factor policy, exactly as `passwordLogin` governs password doors and federation
	 * availability is derived per provider.
	 *
	 * Permitted, and inert, while `passwordLogin` is false. The admin route says so rather than
	 * refusing: an operator recording intent ahead of opening the door is doing something reasonable.
	 */
	totpRequired: t.Boolean(),
	/*
	 * Absent ⇔ active. Present, the bucket is switched off and will be destroyed at `purgeAt` (specs/090).
	 *
	 * Embedded for the reason `hostFirstSeenAt` gives: it dies with the bucket, so no cascade arm and no
	 * storage area needs to know it exists. Written only by the conditional store methods below, never by
	 * `update`, because every transition of it is a race a compare-and-set has to decide.
	 */
	deletion: t.Optional(BucketDeletion),
	/*
	 * The keys the operator's proxy shows to have its reports of people's addresses believed (specs/124 research
	 * R5): at most two, so one can replace the other. Only a digest is kept — the key is only ever compared — and
	 * no view of the project carries this field.
	 */
	proxyKeys: t.Optional(
		t.Array(
			t.Object(
				{ id: t.String(), digest: t.String(), createdAt: t.Date() },
				{ additionalProperties: false }
			),
			{ maxItems: 2 }
		)
	),
	/*
	 * What a password sign-in from an address on FoxTrust's attacker list meets in this project (specs/125). Absent
	 * means counting only, so a project predating the field is counted, never refused. Older releases ignore it,
	 * which stops refusals: failing open is the safe side for a deny list.
	 */
	passwordGuessing: t.Optional(PasswordGuessingSetting),
	/*
	 * Whether people may turn on two-step verification themselves, on their own account page (specs/126). Absent
	 * means yes: nothing changes for anyone until a person acts. It has effect only while password sign-in is open and
	 * mail can be sent, since the enrolment is proved by a mailed link; the administrators' project never has it,
	 * because its people have no account pages.
	 */
	totpSelfService: t.Optional(t.Boolean()),
	/*
	 * Whether the project's people are emailed about a sign-in from a new network or browser (specs/138). Absent means
	 * off, except for the administrators' project, where absent means on: read it only through `alertsOn`.
	 */
	newSignInAlerts: t.Optional(t.Boolean()),
	/*
	 * Whether the project's people may sign in with a passkey and add passkeys on their own account page (specs/139).
	 * Absent means off. Read only through `passkeysAccepted` (lib/passkeys/relying_party.ts), which also keeps it off
	 * for the administrators' project. Turning it off deletes no passkey; on again, every one works again.
	 */
	passkeyLogin: t.Optional(t.Boolean()),
	/*
	 * Whether people are offered a passkey after a sign-in with a password (specs/141). Absent means on; it has no effect
	 * while the project does not accept passkeys.
	 */
	passkeyOffer: t.Optional(t.Boolean()),
	/*
	 * Whether signing in to the administrative console and authorizing administrative MCP agents requires a passkey
	 * (specs/144). Valid only on the administrators' project; absent means off.
	 */
	consolePasskeyRequired: t.Optional(t.Boolean()),
	/*
	 * Whether people may recover a lost passkey via a browser-bound 10-minute email link (specs/145 Q1=A).
	 * Absent means off; never valid on the administrators' project.
	 */
	passkeyRecovery: t.Optional(t.Boolean()),
	/*
	 * Whether password users without a working passkey are prompted to create one on sign-in with up to 3 skips
	 * within 14 days (specs/145). Absent means off; never valid on the administrators' project.
	 */
	passkeyRequired: t.Optional(t.Boolean()),
	/*
	 * Opt-in passkey creation on `/account/security` for identity-provider-only users (specs/145 B3).
	 * Absent means off; refused on the administrators' project and on any project with SCIM provisioning.
	 */
	passkeyForFederated: t.Optional(t.Boolean()),
	/*
	 * Single optional lazy password verification connector for pre-seeded migrations (specs/153).
	 * Stripped from `presentBucket` so only dedicated lazy-migration routes return a redacted view.
	 */
	lazyPasswordMigration: t.Optional(LazyPasswordMigrationProfile),
	/* Transparent, fact-based Adaptive MFA policy (specs/155). Absent reads as `mode: 'off'`. */
	adaptiveMfa: t.Optional(AdaptiveMfaPolicy),
	createdAt: t.Date(),
	updatedAt: t.Date()
});
export type UserBucket = Static<typeof UserBucket>;

/* One address form, as written: a slug (a path, or a subdomain with the marker) or a hostname. */
export type BucketAddressWrite =
	| { slug: string; subdomain?: true; host?: never }
	| { host: string; slug?: never; subdomain?: never };

export interface UserBucketStoreInstance {
	create(data: {
		_id?: string;
		name: string;
		displayName?: string;
		slug?: string;
		ownerGroupId: string;
		passwordLogin?: boolean;
		federation?: FederationProvider[];
		registrationOpen?: boolean;
		emailVerificationRequired?: boolean;
		verificationMethod?: VerificationMethod;
		totpRequired?: boolean;
		host?: string;
		subdomain?: true;
		planId?: string;
	}): Promise<UserBucket>;
	find(id: string): Promise<UserBucket | null>;
	/* Resolves a bucket by its address. Returns null for a slug nothing holds, which is what tells the
	 * router that a first path segment is one of the server's own routes rather than a tenant. */
	findBySlug(slug: string): Promise<UserBucket | null>;
	/*
	 * The same question for the other address form, and with the same contract: null means this address
	 * names no bucket, never "fall back to the default". A request arriving at an unknown host is
	 * refused for the reason an unknown slug is — serving the default bucket there would answer one
	 * population's endpoints at another population's address, and make a typo look like it worked.
	 *
	 * The host must already be normalised; this does not normalise it, because a store that silently
	 * accepted an un-normalised name would let a lookup succeed that the uniqueness constraint never saw.
	 */
	findByHost(host: string): Promise<UserBucket | null>;
	/*
	 * Moves a bucket to a new address, and is deliberately not part of `update` below.
	 *
	 * `update`'s patch type is what makes an ordinary edit ordinary: one audit action and one `ordinary`
	 * classification on the agent surface cover everything in it. An address change stops every
	 * integrated client validating tokens, so it carries its own route, its own audit action and its own
	 * `high` classification — the shape the comment on `slug` in the admin update body prescribes.
	 *
	 * **One call that writes one form and removes every other**, rather than a setter per form. A bucket
	 * holds a slug (as a path or a subdomain) or a hostname, never two, and setters each responsible for
	 * clearing the others' fields is the arrangement where one of them eventually forgets — leaving a
	 * bucket reachable at two addresses, which is two issuer identifiers for one population. A slug given
	 * without `subdomain` removes the marker: the slug is then a path again.
	 *
	 * Rejects rather than overwrites when the name is taken: the uniqueness guarantee is the store's,
	 * because a read-then-write in a handler cannot promise it.
	 *
	 * Clears `hostFirstSeenAt` and `hostLastSeenAt` in the same write: they record requests that reached
	 * the old address, and kept across the change they would report a new hostname as reached before any
	 * request had arrived at it (specs/081).
	 */
	setAddress(
		id: string,
		address: BucketAddressWrite
	): Promise<UserBucket | null>;
	list(): Promise<UserBucket[]>;
	listByGroup(groupId: string): Promise<UserBucket[]>;
	update(
		id: string,
		patch: Partial<
			Pick<
				UserBucket,
				| 'name'
				| 'displayName'
				| 'slug'
				| 'ownerGroupId'
				| 'passwordLogin'
				| 'federation'
				| 'registrationOpen'
				| 'emailVerificationRequired'
				| 'verificationMethod'
				| 'totpRequired'
				| 'hostFirstSeenAt'
				| 'hostLastSeenAt'
				| 'signInOrder'
				| 'connectedServices'
				| 'proxyKeys'
				| 'passwordGuessing'
				| 'totpSelfService'
				| 'newSignInAlerts'
				| 'passkeyLogin'
				| 'passkeyOffer'
				| 'consolePasskeyRequired'
				| 'passkeyRecovery'
				| 'passkeyRequired'
				| 'passkeyForFederated'
				| 'lazyPasswordMigration'
				| 'adaptiveMfa'
			>
		>
	): Promise<UserBucket | null>;
	/*
	 * Updates only `lazyPasswordMigration.lastHealth` when the profile still exists (specs/153).
	 * Never creates or resurrects a finalized or deleted profile.
	 */
	updateLazyMigrationHealth(
		bucketId: string,
		health: LazyMigrationHealth
	): Promise<boolean>;
	/*
	 * Puts a bucket on a plan, and is not part of `update` for the reason `setAddress` is not: the plan decides what
	 * the bucket's administrators may create, so it is changed by a super administrator through its own route and
	 * audit action, never as a side effect of an ordinary edit.
	 */
	setPlan(id: string, planId: string): Promise<UserBucket | null>;
	/*
	 * Writes a reserved bucket's slug only where the record has none (lib/admin/seed.ts): `update`
	 * cannot, because an address is not an ordinary edit.
	 */
	repairReservedSlug(id: string, slug: string): Promise<void>;
	/*
	 * The four transitions of a bucket's scheduled destruction (specs/090), each a compare-and-set in one
	 * statement, so two administrators, a restore racing a purge, or two server instances running the pass
	 * cannot both win. Each answers null (or does nothing) when its condition does not hold.
	 *
	 * - `scheduleDeletion` — only while not scheduled.
	 * - `cancelDeletion` — only while scheduled and no destruction holds a live claim (`claimedUntil >= now`).
	 * - `claimPurge` — only while scheduled with no live claim, and, when `due`, once `purgeAt <= now`; keeps
	 *   `recordedAt`, so a retried destruction does not record itself twice.
	 * - `markPurgeRecorded` — only once a claim exists.
	 * - `releasePurge` — only while the claim is still the one this caller took (`claimedUntil === until`);
	 *   lapses it, so a destruction that failed is retried at once rather than after the claim runs out.
	 */
	scheduleDeletion(
		id: string,
		deletion: Omit<BucketDeletion, 'purge'>
	): Promise<UserBucket | null>;
	cancelDeletion(id: string, now: Date): Promise<UserBucket | null>;
	claimPurge(
		id: string,
		now: Date,
		until: Date,
		options: { due: boolean }
	): Promise<UserBucket | null>;
	markPurgeRecorded(id: string, at: Date): Promise<void>;
	releasePurge(id: string, until: Date): Promise<void>;
	destroy(id: string): Promise<void>;
}

export interface UserBucketStoreConstructor {
	new (): UserBucketStoreInstance;
}

/*
 * Moving a bucket from one administrator group to another (specs/075). The one writer of a bucket's
 * `ownerGroupId` after creation; everything in the bucket — its applications and APIs — belongs to it by
 * reference and follows without a write of its own (specs/099).
 *
 * The write re-checks its precondition and changes nothing when it no longer holds, answering `conflict`:
 * that is what makes two concurrent moves of one bucket safe, since the second finds the bucket no longer
 * in a group it may move from.
 */
export type ContainerMoveResult = { status: 'moved' } | { status: 'conflict' };

export interface ContainerOwnershipStoreInstance {
	/* Sets `ownerGroupId = to` on the bucket provided it is currently in `from`; otherwise changes nothing. */
	moveBucket(
		bucketId: string,
		from: string,
		to: string
	): Promise<ContainerMoveResult>;
}

export interface ContainerOwnershipStoreConstructor {
	/*
	 * Handed the bucket store, which the memory backend writes through — its records live inside that
	 * instance — while the database backends address the area directly.
	 */
	new (stores: {
		buckets: UserBucketStoreInstance;
	}): ContainerOwnershipStoreInstance;
}

export const AdminSession = t.Object({
	_id: t.String(),
	userId: t.String(),
	bucketId: t.String(),
	/*
	 * The group the console is currently pointed at: what is listed, and where a new container is
	 * created. Server-held rather than caller-asserted, because it is read on an authorization
	 * boundary — a client-supplied scope would name a group the caller may since have been removed
	 * from. Re-validated against live membership on every request, falling back to the personal group
	 * rather than erroring, so a removed member keeps a usable console.
	 */
	activeGroupId: t.String(),
	/*
	 * The administrators' bucket provider this session signed in through, or null for a password
	 * sign-in (specs/080). Turning password sign-in off is allowed only from a session that came in
	 * through a provider, so whoever does it has just proved they can get back in. Absent on sessions
	 * created before it was recorded, which read as null.
	 */
	signedInWith: t.Optional(t.Union([t.String(), t.Null()])),
	/*
	 * The sign-in that established this console session (specs/144): the reached authentication context, the
	 * authentication methods, and the Unix timestamp (seconds) of the sign-in. Absent on sessions created before
	 * spec 144, which fail closed when `consolePasskeyRequired` is turned on.
	 */
	signInAcr: t.Optional(t.Union([t.String(), t.Null()])),
	signInAmr: t.Optional(t.Array(t.String())),
	signInAt: t.Optional(t.Number()),
	tokens: t.Object({
		accessToken: t.Optional(t.String()),
		idToken: t.Optional(t.String()),
		refreshToken: t.Optional(t.String())
	}),
	createdAt: t.Date(),
	expiresAt: t.Date(),
	absoluteExpiresAt: t.Date()
});
export type AdminSession = Static<typeof AdminSession>;

export interface AdminSessionStoreInstance {
	create(data: {
		userId: string;
		bucketId: string;
		activeGroupId: string;
		signedInWith?: string | null;
		signInAcr?: string | null;
		signInAmr?: string[];
		signInAt?: number;
		tokens: AdminSession['tokens'];
		ttlSeconds: number;
		absoluteTtlSeconds: number;
	}): Promise<AdminSession>;
	find(id: string): Promise<AdminSession | null>;
	touch(id: string, ttlSeconds: number): Promise<void>;
	/* Records a scope switch. Separate from `touch` so switching does not silently extend a session. */
	setActiveGroup(id: string, groupId: string): Promise<void>;
	destroy(id: string): Promise<void>;
	/*
	 * Ends every console session of one administrator, answering how many there were (specs/083): what a
	 * super administrator does for a colleague whose device was lost, and part of resetting their
	 * authenticator. Read by `userId`, which the inventory indexes for this.
	 */
	destroyByUser(userId: string): Promise<number>;
}

export interface AdminSessionStoreConstructor {
	new (): AdminSessionStoreInstance;
}

/*
 * Monthly and daily active users per bucket (specs/076). How a counted activity happened: a sign-in at this
 * server, a sign-in through an upstream identity provider, or tokens issued without a fresh sign-in.
 */
export const ACTIVITY_KINDS = ['local', 'federated', 'renewal'] as const;
export const ActivityKind = t.Union([
	t.Literal('local'),
	t.Literal('federated'),
	t.Literal('renewal')
]);
export type ActivityKind = Static<typeof ActivityKind>;

const ActivityGranularity = t.Union([t.Literal('month'), t.Literal('day')]);

/*
 * One person active in one bucket in one period. The `_id` is `${bucketId}|${period}|${accountId}`, so a
 * second activity in the period finds the record the first wrote and only adds its kind to `kinds`.
 *
 * Holds the account id and nothing else about the person: no name, no email, no address, no application
 * (FR-021). `provisioned` is the value at the first activity in the period and is never rewritten.
 */
export const ActivityMarkRecord = t.Object({
	_id: t.String(),
	bucketId: t.String(),
	period: t.String(),
	granularity: ActivityGranularity,
	accountId: t.String(),
	kinds: t.Array(ActivityKind),
	provisioned: t.Boolean(),
	expiresAt: t.Date()
});
export type ActivityMarkRecord = Static<typeof ActivityMarkRecord>;

const ActivityByKind = t.Object({
	local: t.Number(),
	federated: t.Number(),
	renewal: t.Number()
});

/* What a period counted. Each kind counts the distinct accounts with that kind, so they may sum past `total`. */
export const ActivityTally = t.Object({
	total: t.Number(),
	byKind: ActivityByKind,
	provisioned: t.Number()
});
export type ActivityTally = Static<typeof ActivityTally>;

/* An ended period's figure. Written once, insert-if-absent, and never updated or deleted. */
export const ActivityFigure = t.Object({
	_id: t.String(),
	type: t.Literal('figure'),
	bucketId: t.String(),
	period: t.String(),
	granularity: ActivityGranularity,
	total: t.Number(),
	byKind: ActivityByKind,
	provisioned: t.Number(),
	bucketName: t.String(),
	bucketSlug: t.Optional(t.String()),
	frozenAt: t.Date()
});
export type ActivityFigure = Static<typeof ActivityFigure>;

/* A deleted bucket, kept so its history stays listable once no loader can find the bucket itself. */
export const ActivityTombstone = t.Object({
	_id: t.String(),
	type: t.Literal('tombstone'),
	bucketId: t.String(),
	bucketName: t.String(),
	bucketSlug: t.Optional(t.String()),
	/*
	 * The group that owned the bucket when it was deleted, and what it was called then (specs/077), so the
	 * usage overview can still name the customer once that group is gone too. Optional because spec 076's
	 * tombstones have neither; such a bucket reads as an unknown customer, never a guessed one.
	 */
	ownerGroupId: t.Optional(t.String()),
	ownerLabel: t.Optional(t.String()),
	createdAt: t.Date(),
	deletedAt: t.Date()
});
export type ActivityTombstone = Static<typeof ActivityTombstone>;

/* Who owned a bucket at its deletion: the group, and its label as the console showed it then. */
export interface ActivityOwner {
	groupId: string;
	label: string;
}

/* The instant this instance began counting; a period before it is absent rather than zero (FR-015). */
export const ActivitySentinel = t.Object({
	_id: t.Literal('countingSince'),
	type: t.Literal('sentinel'),
	at: t.Date()
});
export type ActivitySentinel = Static<typeof ActivitySentinel>;

export interface ActivityMarkInput {
	bucketId: string;
	accountId: string;
	kind: ActivityKind;
	provisioned: boolean;
	at: Date;
}

export interface ActivityBucketSnapshot {
	_id: string;
	name: string;
	slug?: string;
	createdAt: Date;
}

export type LastMarked = { day: string } | { month: string };

export interface ActivityStoreInstance {
	/*
	 * The month's mark and the day's mark for one activity: two single-record upserts that set every field on
	 * insert and add `kind` to the set. Idempotent, so a repeated or concurrent call changes nothing more.
	 */
	mark(input: ActivityMarkInput): Promise<void>;
	/*
	 * Which of `periods` hold an unexpired mark of this person, read by the marks' own ids: what "Last active" on a
	 * person's page is computed from (specs/133 research R17).
	 */
	markedPeriods(
		bucketId: string,
		accountId: string,
		periods: readonly string[],
		at: Date
	): Promise<string[]>;
	/*
	 * For each of `accountIds`, the latest unexpired day mark, else the latest unexpired month mark: the list of
	 * people's "Last active" column, one query a page (specs/134 research R5). A day mark implies its month's, so the
	 * latest day is never older than the latest month.
	 */
	lastMarkedMany(
		bucketId: string,
		accountIds: readonly string[],
		at: Date
	): Promise<Map<string, LastMarked>>;
	/*
	 * The accounts of a bucket with a live mark in any of `periods`: what the list of people's "Last active" filter
	 * reads on the backends that cannot join to the marks in one statement (specs/134 research R5).
	 */
	accountsMarkedIn(
		bucketId: string,
		periods: readonly string[],
		at: Date
	): Promise<string[]>;
	/* An open period, counted from its marks; marks past their expiry are not counted. */
	count(bucketId: string, period: string, at: Date): Promise<ActivityTally>;
	/* Every bucket with marks in the period, counted. */
	countPeriod(period: string, at: Date): Promise<Map<string, ActivityTally>>;
	/* The buckets with at least one unexpired mark in the period: the closer's work list for it. */
	bucketsWithMarks(period: string, at: Date): Promise<string[]>;
	/*
	 * Counts the period and stores the result insert-if-absent, returning whichever figure is stored. The
	 * first writer wins, which is why a closed figure never changes (FR-007).
	 */
	freeze(
		bucketId: string,
		period: string,
		bucket: Pick<ActivityBucketSnapshot, 'name' | 'slug'>,
		at: Date
	): Promise<ActivityFigure>;
	figure(bucketId: string, period: string): Promise<ActivityFigure | null>;
	/* One bucket's figures of a granularity with `from <= period <= to`. */
	figures(
		bucketId: string,
		granularity: 'month' | 'day',
		from: string,
		to: string
	): Promise<ActivityFigure[]>;
	figuresForPeriod(period: string): Promise<ActivityFigure[]>;
	/*
	 * A bucket is being deleted. Writes its tombstone first, insert-if-absent, and throws if it cannot: the
	 * deletion must not begin without it (FR-011). Then freezes the open month and day; a failure there is
	 * logged and swallowed, because the marks remain and the closer freezes those periods later.
	 */
	retire(
		bucket: ActivityBucketSnapshot,
		owner: ActivityOwner,
		at: Date
	): Promise<void>;
	tombstone(bucketId: string): Promise<ActivityTombstone | null>;
	tombstones(): Promise<ActivityTombstone[]>;
	/* Insert-if-absent with `at`, then the stored instant. */
	countingSince(at: Date): Promise<Date>;
}

export interface ActivityStoreConstructor {
	new (): ActivityStoreInstance;
}

export const MigrationJobStatus = t.Union([
	t.Literal('planned'),
	t.Literal('running'),
	t.Literal('completed'),
	t.Literal('completed_with_errors'),
	t.Literal('failed')
]);
export type MigrationJobStatus = Static<typeof MigrationJobStatus>;

export const MigrationVerifySpec = t.Object({
	verificationKeyKids: t.Array(t.String()),
	providerIds: t.Array(t.String()),
	groupNames: t.Array(t.String()),
	resourceIdentifiers: t.Array(t.String()),
	expectedClientIds: t.Array(t.String()),
	expectedUserCount: t.Number()
});
export type MigrationVerifySpec = Static<typeof MigrationVerifySpec>;

/*
 * Durable migration job metadata stored in `migrationJobs` (specs/152). `stagedPackage` holds the
 * serialized `{ bundle, usersNdjson }` upload only until completion or deletion and is declared in
 * `SEALED_FIELDS` (`migrationStagedPackage`) so it is sealed at rest with the instance keyring.
 */
export const MigrationJobRecord = t.Object({
	_id: t.String(),
	bucketId: t.String(),
	source: t.String(),
	sourceIssuer: t.String(),
	status: MigrationJobStatus,
	planHash: t.String(),
	bundleSha256: t.String(),
	usersSha256: t.String(),
	decisionsSha256: t.String(),
	decisions: t.Record(t.String(), t.Unknown()),
	plan: t.Record(t.String(), t.Unknown()),
	verifySpec: MigrationVerifySpec,
	checkpoint: t.Optional(t.Record(t.String(), t.Unknown())),
	lastApplyReport: t.Optional(t.Record(t.String(), t.Unknown())),
	lastVerifyReport: t.Optional(t.Record(t.String(), t.Unknown())),
	stagedPackage: t.Optional(t.String()),
	createdBy: t.String(),
	createdAt: t.Date(),
	updatedAt: t.Date(),
	completedAt: t.Optional(t.Date())
});
export type MigrationJobRecord = Static<typeof MigrationJobRecord>;

export type MigrationJobPatch = Partial<
	Omit<MigrationJobRecord, '_id' | 'bucketId' | 'createdBy' | 'createdAt'>
>;

export interface MigrationJobStoreInstance {
	create(record: MigrationJobRecord): Promise<void>;
	findById(bucketId: string, jobId: string): Promise<MigrationJobRecord | null>;
	listByBucket(bucketId: string, limit?: number): Promise<MigrationJobRecord[]>;
	update(
		bucketId: string,
		jobId: string,
		patch: MigrationJobPatch
	): Promise<MigrationJobRecord | null>;
	tryAcquireRunLock(
		bucketId: string,
		jobId: string,
		now: Date
	): Promise<boolean>;
	delete(bucketId: string, jobId: string): Promise<boolean>;
	deleteForBucket(bucketId: string): Promise<number>;
	listAllWithStagedPackage?(): Promise<
		Array<{ _id: string; stagedPackage: string }>
	>;
}

export interface MigrationJobStoreConstructor {
	new (): MigrationJobStoreInstance;
}
