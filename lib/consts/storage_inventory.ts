/*
 * The declared inventory of persistent storage areas: every collection the server writes to, and the
 * indexes each one carries. `bun database/mongodb.ts` provisions from this table, the MongoDB store
 * classes take their collection names from it, and a two-way drift guard
 * (test/storage_contract/inventory_drift.spec.ts) fails the suite when the table and the code
 * disagree in either direction.
 *
 * This module deliberately imports nothing. `lib/adapters/mongodb/db.ts` opens its connection at
 * module scope and throws without MONGODB_URI, so anything reaching it is unloadable from the test
 * suite — which runs with no MONGODB_URI on purpose. Keeping this file import-free is what lets the
 * drift guard verify production storage without a production datastore.
 */

export type AreaKind = 'model' | 'store' | 'perBucket';

export interface IndexSpec {
	readonly key: Readonly<Record<string, 1>>;
	readonly unique?: boolean;
	/*
	 * Index only the documents that hold the key, so absent values do not collide with one another.
	 *
	 * Added for `userBuckets.host`, and the federated-identity comment further down is the argument for
	 * why it was worth extending this type there and not here. That case wanted a
	 * partialFilterExpression — a whole expression language — to make a *multikey* index unique, and
	 * settled for enforcing uniqueness in code because the residual race produces a duplicate naming
	 * the same account, which is harmless.
	 *
	 * A bucket's hostname has neither property. It is a scalar, so `sparse` alone is enough; and the
	 * residual race is two buckets sharing an address, which is two issuer identifiers for one
	 * population and unrecoverable without an operator noticing. A check in the handler cannot promise
	 * it, so the datastore must.
	 */
	readonly sparse?: boolean;
	readonly expireAfterSeconds?: number;
	/*
	 * The field holding the array this key indexes into, for a key MongoDB serves with a multikey
	 * index. Names the container rather than being a boolean, because the container is not derivable
	 * from the key: for `clientIds` it is the key itself, for `members.userId` it is everything before
	 * the leaf.
	 *
	 * MongoDB ignores it — it indexes array members automatically, which is exactly why nothing had to
	 * declare this before. A datastore without that behaviour needs to be told: a scalar index over an
	 * array value matches nothing, and the lookup silently degrades to a full scan rather than failing.
	 * That asymmetry is why this is a declaration and not an implementation detail of one backend.
	 */
	readonly multikey?: string;
	/*
	 * An index that serves "starts with" on a text key, for a datastore whose ordinary index cannot.
	 *
	 * PostgreSQL's default b-tree compares in the database collation, so it cannot bound `LIKE 'ada%'`
	 * unless the collation is C; built with `text_pattern_ops` it can (lib/adapters/postgres/jsonPath.ts).
	 * MongoDB needs nothing: an anchored, case-sensitive regular expression is bounded by the ordinary index
	 * on the same key, which every key declared this way already has — so MongoDB neither creates this one
	 * nor expects it (`documentIndexesFor`), and a second index on an identical key would be refused there.
	 */
	readonly prefix?: true;
}

/*
 * Which payload field names the principal an area's records belong to. One deletion engine reads this
 * for every area (lib/helpers/cascade.ts), so no call site enumerates collections: a cascade that was
 * hand-written per entity fails silently the first time an area is added, and two of the areas swept
 * here — ClientCredentials, which carries no grantId at all, and RegistrationAccessToken, which may be
 * issued with no expiry — are exactly the ones an author forgets.
 *
 * `reason` is required when nothing is owned and forbidden otherwise, so "no owner" is always a written
 * decision rather than a blank field. Same rule `reaped: null` follows, enforced the same way by
 * test/storage_contract/inventory_drift.spec.ts.
 */
export interface OwnerFields {
	readonly account: string | null;
	readonly client: string | null;
	readonly reason?: string;
}

export interface StorageArea {
	readonly name: string;
	readonly kind: AreaKind;
	/*
	 * The field an expiry index is built on, or null for an area whose records are permanent. Stated
	 * per area and never defaulted: the defect this table replaced was an `else` branch that applied
	 * an expiry index to every collection it did not otherwise recognise, so a new area inherited
	 * reaping by omission. `null` here has to be a decision someone wrote down.
	 */
	readonly reaped: string | null;
	readonly owners: OwnerFields;
	/*
	 * Indexes other than the expiry one, which indexesFor() derives from `reaped`, and the owner ones,
	 * which it derives from `owners` — so a field the cascade sweeps is always a field the datastore can
	 * find without a scan.
	 */
	readonly indexes: readonly IndexSpec[];
}

/*
 * Areas written through the model adapter (lib/adapters/mongodb/mongoAdapter.ts), stored as
 * `{ _id, payload, expiresAt? }`. This tuple is the runtime source of truth for KnownModelName —
 * the type is derived from it rather than the reverse, because only a value can be compared in a
 * test, and `keyof ModelPayloadByName` vanishes at runtime.
 */
export const MODEL_AREAS = [
	'AccessToken',
	'AssertionUsage',
	'AuthorizationCode',
	'BackchannelAuthenticationRequest',
	'BehindProxySession',
	'BehindProxySignIn',
	'Client',
	'ClientCredentials',
	'ClientLogo',
	'ClientUsage',
	'ConnectLink',
	'ConnectState',
	'DeprovisionSlot',
	'DeviceCode',
	'EmailOtpChallenge',
	'FederationState',
	'Grant',
	'InitialAccessToken',
	'Interaction',
	'LoginThrottle',
	'MailRequestTally',
	'NotMeLink',
	'PasskeyAdminLink',
	'PasskeyAttemptTally',
	'PasskeyCeremony',
	'PasskeyLinkThrottle',
	'PasskeyRecoveryChallenge',
	'PasskeyRegistrationChallenge',
	'PasswordGuessingTally',
	'PasswordResetChallenge',
	'PasswordResetThrottle',
	'PushedAuthorizationRequest',
	'RefreshToken',
	'RegistrationAccessToken',
	'ReplayDetection',
	'SecurityTally',
	'Session',
	'SignInAlertClaim',
	'TeamInvitationThrottle',
	'TotpAttempt',
	'TotpEnrollment',
	'TotpLink',
	'TotpLinkThrottle',
	'TotpSpentStep',
	'UpstreamSession',
	'VerificationChallenge',
	'VerificationResend'
] as const;

export type ModelAreaName = (typeof MODEL_AREAS)[number];

/*
 * Areas owned by a dedicated store class rather than by the model adapter. Imported by those classes
 * so each name is written exactly once in the repository — the two-places-one-name arrangement this
 * replaced is how `serviceConfig` came to be used at runtime and never provisioned.
 */
export const STORE_AREAS = {
	/*
	 * The signing and encryption keys of every issuer: each addressable bucket's, and the root issuer's
	 * under the reserved owner `ROOT_KEY_OWNER` (lib/consts/key_owner.ts). The root's used to be a flat
	 * `jwks` area; the 2026-09-30-root-keys-lifecycle migration moves them here.
	 */
	bucketKeys: 'bucketKeys',
	/*
	 * Audiences this server will mint tokens for, declared by an administrator. The document `_id` is
	 * the namespace and the canonical resource identifier joined, so uniqueness within a namespace is
	 * the primary key rather than a rule a route has to remember.
	 */
	protectedResources: 'protectedResources',
	/*
	 * SCIM provisioning connections: one customer directory's right to provision one bucket, bound to one
	 * of that bucket's federation providers. The `_id` is what an end user's `provisionedBy` holds.
	 */
	provisioningConnections: 'provisioningConnections',
	/*
	 * The removals a held provisioning connection was refused: one record per person per hold generation, so
	 * a release can show whom it lets the directory remove (specs/084 R2).
	 */
	provisioningRefusals: 'provisioningRefusals',
	/*
	 * The outside authorization servers a project vouches for its people to with ID-JAGs (specs/108). The `_id`
	 * is derived from the project and the issuer, so one connection per issuer per project is the primary key.
	 */
	outsideAuthorizationServers: 'outsideAuthorizationServers',
	/*
	 * The web apps a project puts sign-in in front of through the operator's own proxy (specs/122). One app per
	 * address per project is the unique `{bucketId, address}` index, not a rule a route has to remember.
	 */
	behindProxyApps: 'behindProxyApps',
	/*
	 * People's accounts at the services their project lets them connect (specs/117), with the upstream tokens
	 * sealed. The `_id` is derived from the project, the service, the person and the upstream account, so a
	 * reconnect of the same upstream account is the same record by its primary key.
	 */
	connectedAccounts: 'connectedAccounts',
	/*
	 * People's passkeys (specs/139): one record per passkey, with its public key, counter and marks. One credential id per
	 * project is the unique `{bucketId, credentialId}` index, not a rule a route has to remember.
	 */
	passkeys: 'passkeys',
	/*
	 * What this server decided about a person (specs/133): their sign-ins, failed sign-ins where the account was
	 * known, and what apps behind the proxy and APIs checked at it asked or refused. One row per sign-in; anything
	 * else is one row per person, day, place, outcome and reason, with a count.
	 */
	personActivity: 'personActivity',
	/*
	 * A bucket's groups of end users — what its roles became. Distinct from `groups`, which hold administrators
	 * and own buckets; the two are never the same record.
	 */
	bucketGroups: 'bucketGroups',
	/* One record per membership of a bucket group, so a change to a large group costs only the change. */
	bucketGroupMembers: 'bucketGroupMembers',
	userBuckets: 'userBuckets',
	/* The owner of every user bucket, and the only thing that grants access to one. */
	groups: 'groups',
	/* Pending invitations into a group. Single-use, and reaped on their own expiry. */
	groupInvitations: 'groupInvitations',
	adminSession: 'adminSession',
	adminAudit: 'adminAudit',
	/* Pending confirmations for the MCP control plane's high-consequence operations. */
	mcpConfirmation: 'mcpConfirmation',
	/*
	 * Which client identities may reach the administrative MCP plane. Keyed by the permitted identifier
	 * URL, or by a bare host when the entry covers everything that host publishes.
	 */
	mcpClientPermissions: 'mcpClientPermissions',
	/*
	 * Bounded, 24-hour diagnostic summaries of refused administrative MCP connection attempts (specs/146).
	 * Keyed by a deterministic digest of `(reason, clientId)` so repeated attempts increment in place.
	 */
	mcpBlockedAttempts: 'mcpBlockedAttempts',
	/*
	 * Durable project migration job records and temporary keyring-sealed staged package payloads (specs/152).
	 * Removed explicitly upon job deletion or project destruction; never reaped on TTL.
	 */
	migrationJobs: 'migrationJobs',
	/* Recorded internal server faults, grouped by fingerprint. */
	errorStore: 'errorStore',
	/*
	 * Who was active in which bucket in which UTC month and day (specs/076): one record per person per
	 * period, so a person is counted once however often they are active. Expires on its own.
	 */
	activityMarks: 'activityMarks',
	/* The frozen figure of every ended period, deleted buckets' tombstones and the counting-since sentinel. */
	activityFigures: 'activityFigures',
	/*
	 * The database's own account of which schema migrations it has had. One record per applied
	 * migration, and the only thing that makes "is this deployment current?" answerable without
	 * inspecting the data a migration would have changed.
	 */
	schemaMigrations: 'schemaMigrations',
	/* One area, five writers: configStore keeps the persisted ApplicationConfig, SmtpSettingsStore the
	 * SMTP credentials, PlanCatalogueStore the plan catalogue (specs/102), and two SingletonSecretStore
	 * instances the server's DPoP nonce secret and its pairwise identifier salt — singleton documents
	 * distinguished only by a derived ObjectId. One inventory entry, therefore, not five. Both secrets joined this area rather than claiming one
	 * each because it is already declared permanent (`reaped: null` below): a secret that expired on
	 * its own would be silently regenerated at the next startup, churning every client's nonces for no
	 * visible reason — and, for the salt, permanently breaking every relying party's account linkage.
	 * Since specs/116 the area also holds the error-origin salt, the usage-reporting and migration-lease
	 * singletons and the keyring's state (fingerprints and the encryption status, never key material); the
	 * SMTP password, the DPoP nonce secret and the error-origin salt are stored sealed with the keyring, the
	 * pairwise salt deliberately is not (lib/consts/sealed_fields.ts). Since specs/136 two more sealed
	 * singletons live here, this instance's key pair and the key FoxTrust issued it, and the usage-reporting
	 * singleton also holds the registration that got that key. */
	serviceConfig: 'serviceConfig'
} as const;

export type StoreAreaName = (typeof STORE_AREAS)[keyof typeof STORE_AREAS];

/* Each user bucket owns one end-user collection, named for the bucket. */
export const USER_AREA_PREFIX = 'user_';

export function userAreaFor(bucketId: string): string {
	return `${USER_AREA_PREFIX}${bucketId}`;
}

const EXPIRES_AT = 'expiresAt';

/*
 * Indexed on exactly the five areas revokeByGrantId deletes from (lib/helpers/revoke.ts). Grant
 * itself does not need it: a grant is addressed by _id, which *is* the grantId.
 */
const grantId: IndexSpec = { key: { 'payload.grantId': 1 } };

/* Ownership shorthands. Named rather than inlined so the table below reads as a matrix. */
const byAccountAndClient: OwnerFields = {
	account: 'accountId',
	client: 'clientId'
};
const byAccount: OwnerFields = { account: 'accountId', client: null };
const byClient: OwnerFields = { account: null, client: 'clientId' };
const unowned = (reason: string): OwnerFields => ({
	account: null,
	client: null,
	reason
});

const modelArea = (
	name: ModelAreaName,
	reaped: string | null,
	owners: OwnerFields,
	indexes: readonly IndexSpec[] = []
): StorageArea => ({ name, kind: 'model', reaped, owners, indexes });

const storeArea = (
	name: StoreAreaName,
	reaped: string | null,
	owners: OwnerFields,
	indexes: readonly IndexSpec[] = []
): StorageArea => ({ name, kind: 'store', reaped, owners, indexes });

/*
 * The templated per-bucket area. `name` holds the prefix rather than a real collection name; the
 * concrete areas are `userAreaFor(bucket._id)`, provisioned one per bucket. Uniqueness on `email`
 * is per area and therefore per bucket, and case-insensitive for free: UserStore lowercases on
 * both write and read, so the stored value is already normalised.
 *
 * Declared here rather than inline in the table below so PER_BUCKET_AREA can be exported directly.
 * Searching the table for it and asserting the result non-empty — which is what this replaced — was
 * claiming certainty about a search for something the module itself had just written.
 */
const perBucketArea: StorageArea = {
	name: USER_AREA_PREFIX,
	kind: 'perBucket',
	reaped: null,
	/* Holds the end-user principals themselves; destroyed with its bucket, never swept by owner. */
	owners: unowned('holds the account records a cascade sweeps on behalf of'),
	indexes: [
		{ key: { email: 1 }, unique: true },
		/*
		 * Resolves an account from the upstream identity it holds (UserStore.findByFederatedIdentity).
		 *
		 * Non-unique on purpose, and this is a recorded compromise rather than an oversight. A unique
		 * multikey index would index every password-only account as {null, null} and collide on the second
		 * one, so real uniqueness would need a partialFilterExpression — which IndexSpec above does not
		 * model, and extending it would mean extending the provisioning routine and the two-way
		 * reconciliation comparison with it. Uniqueness of (providerId, sub) is therefore enforced in code
		 * at link time. The residual race is a concurrent double-link, whose outcome is a duplicate entry
		 * naming the *same* account — never two accounts sharing an identity, because the lookup is by the
		 * pair.
		 *
		 * Bare field names, not `payload.*`: this area is written by UserStore directly rather than through
		 * the model adapter, so its documents have no `payload` wrapper.
		 */
		{ key: { 'federated.providerId': 1, 'federated.sub': 1 } },
		/*
		 * A provisioned username, unique per bucket case-insensitively, and an external identifier, unique
		 * per managing connection. Both are derived scalars (lib/adapters/end_user_keys.ts) rather than a
		 * collation or a compound index, and that is what lets `sparse` alone be correct here: a compound
		 * `{ provisionedBy, externalId }` index would index `(connection, null)` and make two users of one
		 * connection without an identifier collide — the partialFilterExpression problem the comment above
		 * records, avoided rather than modelled.
		 */
		{ key: { userNameKey: 1 }, unique: true, sparse: true },
		{ key: { externalIdKey: 1 }, unique: true, sparse: true },
		/*
		 * The console's search: the start of an email or a username, in any letter case, served by an index on
		 * every backend (specs/082 R1). Case-insensitive for free, as the unique indexes above are, because both
		 * keys are stored lower-case; the search lower-cases its text the same way.
		 */
		{ key: { email: 1 }, prefix: true },
		{ key: { userNameKey: 1 }, sparse: true, prefix: true }
	]
};

export const STORAGE_INVENTORY: readonly StorageArea[] = [
	modelArea('AccessToken', EXPIRES_AT, byAccountAndClient, [grantId]),
	modelArea('AuthorizationCode', EXPIRES_AT, byAccountAndClient, [grantId]),
	modelArea(
		'BackchannelAuthenticationRequest',
		EXPIRES_AT,
		byAccountAndClient,
		[grantId]
	),
	/*
	 * A person's session at one app behind a proxy (specs/122 R6), keyed by the SHA-256 of the cookie value.
	 * Account-owned, so every lock, deactivation, sign-out and deletion of the person ends it with no code of its
	 * own; it expires one session lifetime after the sign-in, with no sliding. `appId` is indexed because deleting
	 * an app ends its sessions, and a check accepts a session only for its own app.
	 */
	modelArea('BehindProxySession', EXPIRES_AT, byAccount, [
		{ key: { 'payload.appId': 1 } }
	]),
	/*
	 * A sign-in in front of an app, between the start and the callback: ten minutes, single use, sent as the
	 * OAuth `state`. Point-read by id only, so no index beyond the expiry one.
	 */
	modelArea(
		'BehindProxySignIn',
		EXPIRES_AT,
		unowned(
			'a sign-in in progress names no person yet; reaped on its own ten-minute expiry'
		)
	),
	/*
	 * The one model area that is never reaped. Clients are upserted with no TTL argument
	 * (lib/admin/clients/service.ts), so an expiry index here would match nothing today — and would
	 * silently delete registered OAuth clients the moment a client record gained an `expiresAt`,
	 * which MongoAdapter.upsert can leave behind because it never $unsets a stale one. Inert now,
	 * unrecoverable later; that asymmetry is why this is explicit rather than inherited.
	 */
	modelArea(
		'Client',
		null,
		unowned('a client is itself a principal, not owned by one'),
		/*
		 * Backs the sweep that reclaims self-registered clients which never completed an authorization
		 * (lib/models/client/dynamic_registration.ts). An index rather than a scan because the sweep runs
		 * on the registration path, and non-unique because the whole point is that many rows match.
		 *
		 * Note what this is NOT: an expiry index. The area stays `reaped: null` above for the reason
		 * stated there — a stale `expiresAt` surviving an upsert would delete an administrator-created
		 * client — and the sweep exists precisely so that reclamation does not need one.
		 */
		[
			{
				key: {
					'payload.registeredDynamically': 1,
					'payload.client_id_issued_at': 1
				}
			},
			/*
			 * The bucket a client belongs to (specs/099): how a bucket's applications are listed and how its
			 * deletion finds the ones that block it, through `findByIndexed`.
			 */
			{ key: { 'payload.bucketId': 1 } }
		]
	),
	/*
	 * Client-owned and reachable by no other route: a client-credentials token carries no grantId at
	 * all, so collecting grant ids and revoking by them misses this area entirely. Sweeping by owner
	 * field is what reaches it.
	 */
	modelArea('ClientCredentials', EXPIRES_AT, byClient),
	/*
	 * The logo an administrator gave a client, one record per client keyed by its id (specs/094). Beside
	 * the client record rather than in it: that record is read, serialized and hashed on every resolution
	 * — every authorization, token and introspection call — and up to 87 KB of image would ride along on
	 * each for a picture only the consent page shows. Never reaped; client-owned so deleting the client
	 * sweeps it.
	 */
	modelArea('ClientLogo', null, byClient),
	/*
	 * When an application first and last received a token (spec 107), one record per operator-created client. Never
	 * reaped: "last used" is meaningful however long ago it was. Client-owned, so deleting the client sweeps it.
	 */
	modelArea('ClientUsage', null, byClient),
	/*
	 * When a trusted provider's assertion was last accepted, and when an outside authorization server
	 * connection last had an ID-JAG issued for it (specs/108), keyed `provider:<bucketId>:<providerId>` and
	 * `outside:<connectionId>`. Never reaped, like ClientUsage. Not a field of the provider: providers live in
	 * the bucket document's `federation` array, which every write replaces whole, so a usage write there
	 * would race an administrator's edit.
	 */
	modelArea(
		'AssertionUsage',
		null,
		unowned(
			'owned by a bucket, which is not a principal; deleted with the provider, the connection or the bucket'
		)
	),
	modelArea('DeviceCode', EXPIRES_AT, byAccountAndClient, [
		grantId,
		{ key: { 'payload.userCode': 1 }, unique: true }
	]),
	/*
	 * The federated sign-in's round-trip record: one area holding two stages, because the interaction
	 * cookie provably cannot survive the trip to an upstream IdP (scoped `path: /ui/${uid}`, against a
	 * callback whose URL must be fixed for every interaction). Stage one is keyed by sha256(state)
	 * and holds the exchange context; stage two replaces it under sha256(ref) and holds only the
	 * interaction and the account it resolved to. Neither live identifier is ever a field.
	 *
	 * Account-owned, and that is a departure from what the backlog entry for this feature anticipated
	 * ("unowned, because it names no principal yet"). The stage-two payload carries `accountId`, and the
	 * reverse ownership check in test/storage_contract/inventory_drift.spec.ts fails any area whose
	 * payload holds an owner field the table does not declare — correctly, since such a record is one no
	 * cascade sweeps. Declaring it owned is also the better property: an outstanding handoff naming a
	 * deleted account dies with it. Stage-one records carry no `accountId`, so no sweep matches them and
	 * they simply expire, which is the true statement `unowned` was reaching for.
	 */
	modelArea('FederationState', EXPIRES_AT, byAccount),
	/*
	 * A connect flow in flight (specs/117 R5), keyed by sha256(state). Account-owned, unlike the accounts it
	 * creates: a lock should end a connect that has not come back yet.
	 */
	modelArea('ConnectState', EXPIRES_AT, byAccount),
	/*
	 * An agent's connect link (specs/119 R3): one slot per person, agent and service, keyed by a digest of the
	 * four, found by the link's value through its own index, as a session is by its uid. Owned by the person and
	 * the agent, so a lock, a deactivation or the agent's deletion ends the links they had open.
	 */
	modelArea('ConnectLink', EXPIRES_AT, byAccountAndClient, [
		{ key: { 'payload.uid': 1 }, unique: true }
	]),
	/*
	 * The consent record. Only a principal cascade destroys these — protocol revocation deliberately
	 * leaves them alive, because revoking a token is not withdrawing consent.
	 */
	modelArea('Grant', EXPIRES_AT, byAccountAndClient),
	/*
	 * InitialAccessToken and RegistrationAccessToken may be issued without an expiry. They keep the
	 * index regardless: MongoDB never expires a document that lacks the indexed field, so a
	 * non-expiring token simply survives, which is the intended behaviour.
	 */
	modelArea(
		'InitialAccessToken',
		EXPIRES_AT,
		unowned('deliberately not client-bound; the schema omits clientId')
	),
	modelArea('Interaction', EXPIRES_AT, byAccount),
	/*
	 * The password sign-in door's failure counters, addressed by `${bucketId}:${email}` exactly as the
	 * two areas below and VerificationResend are — which is what lets the account cascade destroy all
	 * three from the one id it computes before the account row goes.
	 *
	 * Unowned, and unlike its siblings that is a *requirement* rather than a consequence: a counter is
	 * written for any address submitted to an open password door, including one that resolves to no
	 * account, so that the presence of a record and the behaviour of the door never reveal whether an
	 * address is registered. There is frequently no principal to own it. Note the reading this inverts —
	 * a PasswordResetThrottle record is written only when mail is actually sent, so its existence does
	 * imply an account; a record here means only that somebody typed that address.
	 *
	 * Reaped, and the expiry is the control rather than housekeeping: the record carries the escalation
	 * step, so one that never expired would hold an address at the longest cooldown for good.
	 */
	modelArea(
		'LoginThrottle',
		EXPIRES_AT,
		unowned('addressed by the computed id `${bucketId}:${email}`, never swept')
	),
	/*
	 * How many mail-sending requests one caller address made in an hour (specs/115). Keyed by a network
	 * address, which is personal data, and kept no longer than two hours. Owns nothing: the caller is not a
	 * principal, and the count is for the asking, whoever was asked for.
	 */
	modelArea(
		'MailRequestTally',
		EXPIRES_AT,
		unowned(
			'addressed by the computed id `${address}:${hourStartEpochSeconds}`, never swept; holds a network address for at most two hours'
		)
	),
	/*
	 * Per project, day and process, how many password sign-ins came from addresses on FoxTrust's attacker list,
	 * how many of those had the right password and how many were refused (specs/125). Numbers only: no address,
	 * account or email. Owns nothing and is left to expire with the 8-day window it serves; a deleted project's
	 * records go with the window rather than with the project, since they name no one. Listed by project through
	 * `findByIndexed`, so a project's figure is never a scan.
	 */
	/*
	 * Failed passkey sign-ins from one caller address in one UTC hour (specs/139 research R10), in MailRequestTally's
	 * shape and for its reason: keyed by a network address, kept no longer than two hours, owning nothing.
	 */
	/*
	 * The "This wasn't me" links (specs/126 about a factor, specs/138 about a new sign-in), keyed by the digest of the
	 * token and expiring after three days. Unowned on purpose: whoever turned a factor on or signed in from somewhere
	 * new can press Sign out everywhere, and that sweep must not take away the owner's way back. So only deleting the
	 * person or destroying the project removes them, by hand, through the two indexes below.
	 */
	modelArea(
		'NotMeLink',
		EXPIRES_AT,
		unowned(
			'kept through every revocation of the account, so its owner can still answer the mail; removed by hand with the person and the project'
		),
		[{ key: { 'payload.accountId': 1 } }, { key: { 'payload.bucketId': 1 } }]
	),
	modelArea(
		'PasskeyAttemptTally',
		EXPIRES_AT,
		unowned(
			'addressed by the computed id `${address}:${hourStartEpochSeconds}`, never swept; holds a network address for at most two hours'
		)
	),
	/*
	 * An add or a removal of a passkey prepared on the person's own page (specs/139 research R15), keyed by the
	 * browser session. Account-owned, so a sign-out everywhere kills a half-done add with the session that began it;
	 * point-read by id and expiring five minutes after its write.
	 */
	modelArea('PasskeyCeremony', EXPIRES_AT, byAccount),
	/*
	 * Pre-account passkey registration email challenges (specs/145 Q2=A, S4): keyed by digest or random id, expiring
	 * after ten minutes. Unowned because no account exists until the passkey attestation succeeds.
	 */
	modelArea(
		'PasskeyRegistrationChallenge',
		EXPIRES_AT,
		unowned(
			'pre-account passkey registration challenge; no account exists yet; expires after ten minutes'
		)
	),
	/*
	 * Self-service passkey recovery links (specs/145 S3): browser-bound, keyed by digest, expiring after ten minutes.
	 * Account-owned so deletion, lock, or deactivation invalidates any outstanding recovery link immediately.
	 */
	modelArea('PasskeyRecoveryChallenge', EXPIRES_AT, byAccount),
	/*
	 * Administrator-sent passkey enrollment links (specs/145 S14): any-browser, keyed by digest, expiring after
	 * twenty-four hours. Account-owned so deletion, lock, deactivation, or sign-out everywhere ends them.
	 */
	modelArea('PasskeyAdminLink', EXPIRES_AT, byAccount),
	/*
	 * Rate-limit windows and latest-link pointers for passkey registration, recovery, and admin setup links (specs/145),
	 * addressed by `${purpose}:${bucketId}:${emailOrAccountId}` so account deletion removes them by computed id.
	 */
	modelArea(
		'PasskeyLinkThrottle',
		EXPIRES_AT,
		unowned(
			'addressed by the computed id `${purpose}:${bucketId}:${emailOrAccountId}`, never swept; holds rate window and latest challenge pointer'
		)
	),
	modelArea(
		'PasswordGuessingTally',
		EXPIRES_AT,
		unowned(
			'addressed by the computed id `${bucketId}:${day}:${processId}`, read by its bucket index, expires after 8 days; holds no address, account or email'
		),
		[{ key: { 'payload.bucketId': 1 } }]
	),
	/*
	 * The self-service password reset's two areas. The challenge is account-owned rather than merely
	 * expiring: an outstanding secret can take the account over, so it must not outlive the account it
	 * names — sweeping it is the declaration, not code somewhere else. Its record id is a digest of the
	 * emailed token, so an id here reveals nothing and the ownership index is the only way in.
	 */
	modelArea('PasswordResetChallenge', EXPIRES_AT, byAccount),
	/*
	 * Request counters, addressed by `${bucketId}:${email}` exactly as VerificationResend is — which is
	 * what lets the account cascade destroy both from the one id it computes before the account row goes.
	 * Owns nothing: it exists for an address, which may have no account yet or any more.
	 */
	modelArea(
		'PasswordResetThrottle',
		EXPIRES_AT,
		unowned('addressed by the computed id `${bucketId}:${email}`, never swept')
	),
	/*
	 * Counters bounding team invitation mail (specs/103), in PasswordResetThrottle's shape: one per address and
	 * team (`${teamId}:${email}`) and one per inviter (`inviter:${adminId}`). Separate from the invitations
	 * themselves because revoking an invitation destroys its record, and a bound counted from records would
	 * reset on every revoke. Owns nothing — a counter exists for an address that may have no account — and
	 * expires with its window.
	 */
	modelArea(
		'TeamInvitationThrottle',
		EXPIRES_AT,
		unowned(
			'addressed by a computed id `${teamId}:${email}` or `inviter:${adminId}`, never swept'
		)
	),
	modelArea(
		'PushedAuthorizationRequest',
		EXPIRES_AT,
		unowned(
			'the client id lives inside the opaque `request` string, not in a field'
		)
	),
	modelArea('RefreshToken', EXPIRES_AT, byAccountAndClient, [grantId]),
	/*
	 * Swept first by the client cascade: this is the only swept area whose records may be issued with no
	 * expiry, so it is the only residue a partial failure would leave unbounded.
	 */
	modelArea('RegistrationAccessToken', EXPIRES_AT, byClient),
	/*
	 * A provisioning connection's deprovisioning tally (specs/072): a ring of slots, each held for the
	 * threshold's window by one admitted deprovisioning. Expiry is the mechanism, not housekeeping — a slot
	 * frees itself exactly one window after it was taken, which is what makes the count a rolling one.
	 */
	modelArea(
		'DeprovisionSlot',
		EXPIRES_AT,
		unowned(
			'keyed by connection and tally epoch; a count, not a record of anyone'
		)
	),
	modelArea(
		'ReplayDetection',
		EXPIRES_AT,
		unowned('keyed by iss/jti; belongs to no principal')
	),
	/*
	 * Account-owned only. `authorizations` nests a clientId per entry, but no index reaches into a
	 * sub-document and the entry is inert once its grant is destroyed, so client deletion deliberately
	 * leaves it (see lib/helpers/cascade.ts).
	 */
	modelArea('Session', EXPIRES_AT, byAccount, [
		{ key: { 'payload.uid': 1 }, unique: true }
	]),
	/*
	 * The second factor's two areas, both account-owned, and neither is owned by convention.
	 *
	 * Their payloads name `accountId`, and the reverse ownership check in
	 * test/storage_contract/inventory_drift.spec.ts fails any area whose payload holds an owner field
	 * this table does not declare — the finding already recorded for FederationState above, and correct
	 * for the same reason: such a record is one no cascade sweeps.
	 *
	 * Declaring them owned is also the better property in both cases. An outstanding enrolment offer
	 * naming a deleted account dies with it rather than sitting on a secret for nobody, and a deleted
	 * account's lockout window does not survive to greet an account later created under a reused id.
	 *
	 * Point-read by id in both cases — the enrolment by the interaction uid, the window by
	 * `${bucketId}:${accountId}` — so neither needs an index beyond the expiry and owner ones
	 * indexesFor() derives.
	 */
	modelArea('TotpAttempt', EXPIRES_AT, byAccount),
	modelArea('TotpEnrollment', EXPIRES_AT, byAccount),
	/*
	 * One accepted step of one enrolment: the replay guard, written by an insert-if-absent so that racing
	 * verifications of one code let exactly one through. Account-owned like its siblings, point-read by id, and
	 * expiring two minutes after it is written, once no clock could accept that step again.
	 */
	modelArea('TotpSpentStep', EXPIRES_AT, byAccount),
	/*
	 * A person's own two-step verification (specs/126): the links mailed to them, keyed by the digest of the token,
	 * and how often one account was mailed an enrolment link. Account-owned, so a sign-out everywhere kills a link
	 * bound to a browser session along with the session, and a deleted person's pending links and counts die with
	 * them; point-read by id, and expiring — ten minutes for a link, a day for the count. The "This wasn't me" links
	 * are not here: see NotMeLink.
	 */
	modelArea('TotpLink', EXPIRES_AT, byAccount),
	modelArea('TotpLinkThrottle', EXPIRES_AT, byAccount),
	/*
	 * Who has been emailed about a new sign-in today (specs/138): one claim per account, day, network and browser, and
	 * one per each of an account's five daily slots, each written by an insert-if-absent so two processes send one
	 * email. Account-owned, so signing out everywhere clears them with the rest; expiring two days after the day.
	 */
	/*
	 * Daily non-PII security and FoxTrust threat tallies (specs/154): one record per scope (project id or '*'),
	 * UTC day, and process uuid; expires after 31 days. Holds strictly numeric counters with no address, account,
	 * email, user-agent, or caller text.
	 */
	modelArea(
		'SecurityTally',
		EXPIRES_AT,
		unowned(
			'addressed by `${scope}:${day}:${processId}`, read by scope index, expires after 31 days; holds strictly numeric counts with no address, account or email'
		),
		[{ key: { 'payload.scope': 1 } }]
	),
	modelArea('SignInAlertClaim', EXPIRES_AT, byAccount),
	/*
	 * An upstream session at one provider of one bucket → the account it signed in, keyed by
	 * `sha256("<bucketId>:<providerId>:<sid>")`. Read only by the back-channel logout receiver, to resolve a
	 * logout token that names the upstream session alone (specs/073 R4). Account-owned so the cascade sweeps
	 * it with the account; it expires one session lifetime after the sign-in that wrote it.
	 */
	modelArea('UpstreamSession', EXPIRES_AT, byAccount),
	/*
	 * Verification challenges and resend counters are written with a TTL and were never provisioned,
	 * so before this table they auto-created on first write with no expiry index at all: expired
	 * challenges accumulated forever and a stale resend window could keep refusing a legitimate
	 * resend. This pair is the defect the inventory exists to close.
	 */
	/*
	 * Swept by accountId alone. `bucketId` would narrow nothing — an accountId is a nanoid, unique
	 * across every bucket — and asking for it would cost a two-field sweep on the adapter forever.
	 */
	modelArea('VerificationChallenge', EXPIRES_AT, byAccount),
	/*
	 * Single-use, 10-minute Email OTP challenge for Adaptive MFA step-up (specs/155). Swept by accountId on
	 * deletion, lock, deactivation, sign-out everywhere, and project destruction.
	 */
	modelArea('EmailOtpChallenge', EXPIRES_AT, byAccount),
	/*
	 * Its id *is* `${bucketId}:${email}`, so the account cascade destroys it by computed id rather than
	 * by scanning. That is also why the cascade must read the user's email before destroying the account
	 * row: nothing else records it, and the obvious ordering skips this record with no error anywhere.
	 */
	modelArea(
		'VerificationResend',
		EXPIRES_AT,
		unowned('addressed by the computed id `${bucketId}:${email}`, never swept')
	),

	/*
	 * Never reaped by age: a key leaves when its state says so — retired, and past the lifetime of every
	 * token it could have signed, or revoked — which a TTL on the record could not know. Owned by a bucket, which is
	 * not a principal, so the bucket-delete route cascades it explicitly. Indexed on `bucketId` because
	 * every read is one bucket's set.
	 */
	storeArea(
		STORE_AREAS.bucketKeys,
		null,
		unowned(
			'owned by a bucket, which is not a principal, and cascaded by the bucket-delete route — or by the root issuer (owner #root), which no bucket deletion reaches'
		),
		[{ key: { bucketId: 1 } }]
	),
	/*
	 * Never reaped, and that is the point rather than housekeeping: a declaration that expired on its
	 * own would stop every token being minted for a live integration, with nothing to say why.
	 *
	 * Unowned by an account or a client. It is owned by a *bucket*, and a bucket is not a principal —
	 * owner fields here drive the account and client cascades, which sweep model areas, so declaring
	 * one would claim a sweep that never reaches this area. A bucket is refused deletion while it holds
	 * any, so nothing is left behind (specs/099).
	 *
	 * `bucketId` is indexed because the console lists a bucket's resources by it; the identifier needs no
	 * index, being half of the `_id`, and every resolution reads by the whole of it.
	 */
	storeArea(
		STORE_AREAS.protectedResources,
		null,
		unowned(
			'owned by a bucket, which is not a principal; a bucket that holds any is refused deletion'
		),
		[{ key: { bucketId: 1 } }]
	),
	/*
	 * Never reaped: a connection that expired on its own would stop a customer's provisioning with nothing
	 * to say why. Owned by a bucket, which is not a principal, so the bucket-delete and connection-delete
	 * routes cascade it — and revoke its tokens, which are `ClientCredentials` rows owned by the client
	 * `scim-<_id>` and so reached by the client cascade.
	 *
	 * `providerKey` is unique because a provider binds to at most one connection; `staticTokenDigest` is
	 * unique and sparse because a static token is looked up by its digest on every SCIM request that
	 * presents one, and most connections hold none.
	 */
	storeArea(
		STORE_AREAS.provisioningConnections,
		null,
		unowned(
			'owned by a bucket, which is not a principal; cascaded by the bucket-delete and connection-delete routes'
		),
		[
			{ key: { bucketId: 1 } },
			{ key: { providerKey: 1 }, unique: true },
			{ key: { staticTokenDigest: 1 }, unique: true, sparse: true },
			/*
			 * The overlapping previous static token (specs/088 R4), looked up after the current one misses.
			 * Not unique: 256-bit values do not collide, and a unique index would need its own duplicate-key
			 * mapping in both stores for a collision that cannot happen.
			 */
			{ key: { 'previousStaticToken.digest': 1 }, sparse: true }
		]
	),
	/*
	 * Never reaped by age: a refusal that expired on its own would let a release remove somebody the
	 * administrator was never shown. A record leaves when its hold does — release, connection delete and bucket
	 * delete each destroy the connection's records — and a hold generation is bounded by the people the
	 * directory manages, so the area cannot grow past them.
	 *
	 * Unowned, though each record names an end user: owner fields drive the cascades that sweep model areas,
	 * and an end user is not a principal of the inventory. A person deleted while held is skipped when the
	 * hold is read, and their record goes with the hold.
	 *
	 * `{connectionId, epoch, lastAt}` serves the one read: a generation's refusals, most recent first.
	 * `bucketId` serves the bucket-delete cascade.
	 */
	/*
	 * Never reaped: a connection that expired on its own would stop a project's agents reaching an outside MCP
	 * server with nothing to say why. Owned by a bucket, which is not a principal, so the bucket-delete route
	 * cascades it. `bucketId` is indexed because the console lists a project's connections by it; issuance
	 * reads by the derived `_id`.
	 */
	storeArea(
		STORE_AREAS.outsideAuthorizationServers,
		null,
		unowned(
			'owned by a bucket, which is not a principal; cascaded by the bucket-delete route'
		),
		[{ key: { bucketId: 1 } }]
	),
	/*
	 * Never reaped: an app that expired on its own would stop a project's people reaching a web app with nothing
	 * to say why. Owned by a bucket, which is not a principal, so the bucket-delete route cascades it. `bucketId`
	 * serves the console's list and the implicit client's redirect URIs; the unique `{bucketId, address}` is what
	 * keeps two apps of one project off one address under a concurrent write. A check reads by `_id`.
	 */
	storeArea(
		STORE_AREAS.behindProxyApps,
		null,
		unowned(
			'owned by a bucket, which is not a principal; cascaded by the bucket-delete route'
		),
		[
			{ key: { bucketId: 1 } },
			{ key: { bucketId: 1, address: 1 }, unique: true }
		]
	),
	/*
	 * Never reaped: a token that expired upstream is still the person's connection until they or an
	 * administrator remove it. Unowned on purpose, though every record names a person: an account owner here
	 * means "swept by every lock, deactivation and end of access", and a person keeps connected accounts
	 * through a lock (specs/117 Clarifications). The three paths that must delete them do so by hand: the
	 * person's deletion, the service's deletion, and the bucket-delete route.
	 */
	storeArea(
		STORE_AREAS.connectedAccounts,
		null,
		unowned(
			'a person keeps connected accounts through a lock (specs/117); deleted by the person, service and project deletion paths'
		),
		[
			{ key: { bucketId: 1, accountId: 1 } },
			{ key: { bucketId: 1, serviceId: 1 } },
			/* The keep-alive pass's scan across projects (specs/118 R11). */
			{ key: { refreshedAt: 1 } }
		]
	),
	/*
	 * Never reaped: a passkey works until its person removes it. Unowned on purpose, though every record names a
	 * person, for the reason connected accounts are: an account owner here would mean "swept by every lock,
	 * deactivation and sign-out everywhere", and a person keeps their passkeys through all three (specs/139 FR-032).
	 * The paths that must delete them do so by hand: the person's deletion, the project's destruction, the completed
	 * reset of an account whose address was never proven, and an invitation's reclaim.
	 *
	 * `{bucketId, credentialId}` unique is the sign-in lookup, and what keeps one passkey from being stored twice in a
	 * project under a concurrent add. `{bucketId, accountId}` serves a person's list and count, and its prefix the
	 * project's removal. `{credentialId}` alone is the one lookup across projects, asked before a browser may be told a
	 * passkey is unknown (specs/141 research R10).
	 */
	storeArea(
		STORE_AREAS.passkeys,
		null,
		unowned(
			'a person keeps passkeys through a lock and a sign-out everywhere (specs/139); deleted by the person, project, unverified-reset and reclaim paths'
		),
		[
			{ key: { bucketId: 1, credentialId: 1 }, unique: true },
			{ key: { bucketId: 1, accountId: 1 } },
			{ key: { credentialId: 1 } }
		]
	),
	/*
	 * Unowned on purpose, though every row names a person, for the reason connected accounts are: an account owner
	 * here would mean "swept by every lock, deactivation and Sign out everywhere", and a person's activity is what an
	 * administrator reads at exactly that moment. The person's deletion and the project's destruction remove it by
	 * hand (lib/person_activity/forget.ts).
	 *
	 * Reaped on `expiresAt`, which every write moves to 90 days after the row's last event, so expiry is spread over
	 * the day rather than falling due for a whole day at once.
	 *
	 * `{bucketId, accountId, lastAt, _id}` serves a person's timeline newest first, walked backwards, with `_id` making
	 * the order total; its prefixes serve deletion by person and by project. `{bucketId, outcome, lastAt}` serves
	 * "Refused recently" (specs/134): without the outcome a busy project's read would walk every row of what its people
	 * used that day to find a handful of refusals (Н5).
	 */
	storeArea(
		STORE_AREAS.personActivity,
		EXPIRES_AT,
		unowned(
			'a person keeps their activity through a lock (specs/133); deleted by the person and project deletion paths'
		),
		[
			{ key: { bucketId: 1, accountId: 1, lastAt: 1, _id: 1 } },
			{ key: { bucketId: 1, outcome: 1, lastAt: 1 } }
		]
	),
	storeArea(
		STORE_AREAS.provisioningRefusals,
		null,
		unowned(
			'a refused removal recorded against a held connection; cleared with the hold by release, connection delete and bucket delete'
		),
		[
			{ key: { connectionId: 1, epoch: 1, lastAt: 1 } },
			{ key: { bucketId: 1 } }
		]
	),
	/*
	 * Never reaped: a group that expired on its own would silently change what every relying party lets its
	 * members do. `displayNameKey` is unique because a relying party reading the `groups` claim cannot tell
	 * two groups of one name apart; `externalIdKey` is unique and sparse because an external identifier
	 * means something only inside the connection that issued it, and administrator-kept groups have none.
	 */
	storeArea(
		STORE_AREAS.bucketGroups,
		null,
		unowned(
			'owned by a bucket, which is not a principal; destroyed with the bucket'
		),
		[
			{ key: { displayNameKey: 1 }, unique: true },
			{ key: { externalIdKey: 1 }, unique: true, sparse: true },
			{ key: { bucketId: 1, provisionedBy: 1 } }
		]
	),
	/*
	 * One record per (group, user), keyed `groupId:userId`, so adding a member twice is one record and a
	 * write never rewrites the rest of the group. `groupId` serves "who is in this group"; `bucketId, userId`
	 * serves "which groups is this user in", the `groups` claim's read.
	 */
	storeArea(
		STORE_AREAS.bucketGroupMembers,
		null,
		unowned(
			'a link between a bucket group and an end user, destroyed with either; an end user is not a principal of the inventory'
		),
		[{ key: { groupId: 1, userId: 1 } }, { key: { bucketId: 1, userId: 1 } }]
	),
	/*
	 * Permanent, and read on every administrative MCP request — which is what makes a withdrawal land
	 * on the agent's next call rather than when its token expires. An expiry here would silently
	 * restore access nobody re-granted, which is the opposite of what the list is for.
	 *
	 * No secondary index: both lookups are point reads on the primary key, one for the identifier and
	 * one for its host.
	 */
	storeArea(
		STORE_AREAS.mcpClientPermissions,
		null,
		unowned(
			'an operator decision about a client identity; belongs to no principal and no group'
		)
	),
	/*
	 * Bounded diagnostic summary of refused administrative MCP connection attempts (specs/146).
	 * Reaped on `expiresAt` after 24 hours; indexed on `lastSeenAt` for reverse-chronological listing and cap eviction.
	 */
	storeArea(
		STORE_AREAS.mcpBlockedAttempts,
		'expiresAt',
		unowned(
			'diagnostic summary of refused administrative MCP connection attempts; belongs to no principal and no group'
		),
		[{ key: { lastSeenAt: 1 } }]
	),
	/*
	 * Durable project migration job metadata and temporary sealed staged package payload (specs/152).
	 * Never reaped automatically; deleted explicitly by operators or when its project is destroyed.
	 */
	storeArea(
		STORE_AREAS.migrationJobs,
		null,
		unowned(
			'project migration job metadata and temporary sealed package payload; removed explicitly or when its project is deleted'
		),
		[{ key: { bucketId: 1 } }, { key: { bucketId: 1, updatedAt: 1 } }]
	),
	storeArea(
		STORE_AREAS.userBuckets,
		null,
		unowned(
			'a container: guarded against deletion while occupied, never cascaded'
		),
		[
			{ key: { ownerGroupId: 1 } },
			/*
			 * A bucket's hostname is its address, so two buckets may not share one. Unique and sparse
			 * rather than checked in the handler: two operators assigning one name at the same moment both
			 * read "free" and both write, and the loser is only discovered when a request resolves to
			 * whichever document the datastore returns first. Sparse because every bucket addressed by a
			 * path holds no hostname at all, and absent values must not collide with each other.
			 */
			{ key: { host: 1 }, unique: true, sparse: true },
			/*
			 * The same for the slug (specs/101). It was a read-then-write check in the handler alone, so two
			 * creates with one slug both succeeded; once a slug can be a subdomain, that is two projects
			 * claiming one origin. Sparse because a bucket addressed by a hostname holds no slug.
			 */
			{ key: { slug: 1 }, unique: true, sparse: true }
		]
	),
	/*
	 * Groups own every user bucket, so `members.userId` is read on every admin request —
	 * `contextFor` resolves the caller's memberships there, where it previously scanned projects by
	 * manager. Indexed for that reason, not for reporting.
	 *
	 * Permanent, and unowned by an account or a client: destroying an administrator must not destroy a
	 * group other people belong to, and a group outliving its last member is prevented by a route
	 * invariant rather than by a cascade.
	 */
	storeArea(
		STORE_AREAS.groups,
		null,
		unowned(
			'a container of containers: an administrator is removed from it, never cascaded through it'
		),
		[
			/* Multikey over an array of objects: groupStore reads find({ 'members.userId' }). */
			{ key: { 'members.userId': 1 }, multikey: 'members' },
			{ key: { kind: 1 } }
		]
	),
	/*
	 * Reaped on `expiresAt`, and the TTL is the point rather than housekeeping: an invitation that
	 * outlived its expiry is a standing offer of access to a group, which is the one thing an
	 * invitation must never become.
	 */
	storeArea(
		STORE_AREAS.groupInvitations,
		EXPIRES_AT,
		/*
		 * Unowned despite carrying `invitedBy`. Owner fields drive the account cascade, which sweeps
		 * *model* areas; declaring one here would claim a sweep that does not reach this area, and the
		 * drift guard refuses exactly that. Expiry is what bounds an invitation's life instead, which is
		 * the stronger guarantee anyway: it lapses whether or not the inviter is ever deleted.
		 */
		unowned('reaped on expiry; an invitation outlives no account by design')
	),
	/*
	 * Safe to reap on `expiresAt` despite the two expiry fields: touch() clamps the sliding
	 * `expiresAt` to `absoluteExpiresAt`, so it can never outlive the hard cap.
	 */
	/*
	 * The MCP control plane's confirmation tokens: one record per described-but-not-yet-performed
	 * high-consequence operation.
	 *
	 * Reaped on `expiresAt`, and the TTL is the point rather than housekeeping — a confirmation that
	 * outlived its window could be redeemed against state that has since changed, which is the failure
	 * the two-step gate exists to prevent. Redemption deletes the record before dispatching, so the
	 * reaper only ever collects confirmations nobody used.
	 *
	 * Unowned: a record names the administrator who was shown the description, but it is a few minutes
	 * of transient protocol state, not a possession. Sweeping it on principal deletion would buy
	 * nothing the TTL does not already do, and the principal's own deletion invalidates every
	 * confirmation it holds anyway, because redemption re-resolves the principal.
	 */
	storeArea(
		STORE_AREAS.mcpConfirmation,
		EXPIRES_AT,
		unowned(
			'transient confirmation state, reaped by TTL; a stale record cannot be redeemed because redemption re-resolves the principal'
		)
	),
	storeArea(
		STORE_AREAS.adminSession,
		EXPIRES_AT,
		unowned(
			'operator sessions, out of scope: admin deletion deactivates, and revoking their sessions is a separate concern'
		),
		/*
		 * Every session of one administrator, ended at once when a super administrator signs a colleague out
		 * or resets their authenticator (specs/083). Indexed so that is a lookup, not a scan of every console
		 * session on the instance.
		 */
		[{ key: { userId: 1 } }]
	),
	/*
	 * Append-only and permanent: the constitution requires an immutable admin audit trail, so no expiry
	 * on any of these — an entry is never removed.
	 *
	 * One index per shape the read surface actually queries. `{ timestamp, _id }` serves the total
	 * newest-first ordering: MongoDB traverses an index in either direction, so no descending twin is
	 * needed, and the `_id` tiebreaker is what keeps paging from dropping a row when two actions share a
	 * timestamp. The other four exist because the trail grows without bound while the filters must stay
	 * point lookups — including `actorEmail`, whose own index is what keeps the actor filter's second
	 * `$or` arm off a collection scan.
	 *
	 * Deployments provisioned before this feature also carry a bare `{ timestamp: 1 }` index, now a
	 * redundant prefix of the first entry below. Reconciliation does not drop it, deliberately: only
	 * expiry rules are safe to remove, since an unrecognised ordinary index may be an operator's.
	 */
	storeArea(
		STORE_AREAS.adminAudit,
		null,
		unowned(
			'append-only and immutable by constitution: no cascade may ever reach the trail'
		),
		[
			{ key: { timestamp: 1, _id: 1 } },
			{ key: { actorId: 1, timestamp: 1 } },
			{ key: { actorEmail: 1, timestamp: 1 } },
			{ key: { action: 1, timestamp: 1 } },
			{ key: { targetType: 1, targetId: 1, timestamp: 1 } },
			{ key: { targetScope: 1, timestamp: 1 } },
			/*
			 * The group-scoped read, which is every audit read a tenant administrator makes: their
			 * groups' entries, newest first. Compound rather than a bare `ownerGroupId` because the
			 * restriction and the ordering are never applied apart.
			 */
			{ key: { ownerGroupId: 1, timestamp: 1 } },
			/*
			 * The same read's second arm: a move is listed for the group it left as well as the one it
			 * joined, and each branch of that disjunction needs an index of its own to be served by one.
			 */
			{ key: { formerOwnerGroupId: 1, timestamp: 1 } },
			/*
			 * The bucket filter's two arms that no other index serves (specs/085): an entry joining a
			 * bucket and leaving one. Its other two arms ride the target and `targetScope` indexes above.
			 */
			{ key: { bucketId: 1, timestamp: 1 } },
			{ key: { formerBucketId: 1, timestamp: 1 } }
		]
	),
	/*
	 * The one area with an expiry field that is *advanced* rather than fixed at write: a group's
	 * `expiresAt` moves forward on every occurrence, so the retention window runs from the last time a
	 * fault was seen, not the first. A fault that has been happening for six weeks is the last thing
	 * that should age out.
	 *
	 * Unowned, and the reason is not a formality. A record naming a client is *about* that client's
	 * request; it is not the client's data. Deleting a client must not erase the evidence of the faults
	 * its requests caused, so no cascade arm may ever reach this area.
	 */
	storeArea(
		STORE_AREAS.errorStore,
		'expiresAt',
		unowned(
			'diagnostic evidence of a server fault; deleting the subject must not erase what happened'
		),
		/*
		 * Ascending throughout, though every read is newest-first: the listing sort is the exact reverse
		 * of `{ lastSeenAt, _id }`, which MongoDB serves by walking the same index backwards. Same
		 * arrangement, for the same reason, as the adminAudit area's `{ timestamp: 1, _id: 1 }`.
		 *
		 * The `_id` tiebreaker is what makes the order total. Two faults recorded in the same
		 * millisecond is ordinary here rather than a corner case — a storm is one of the things this
		 * store exists to show — and without the tiebreaker paging would drop or repeat a group.
		 */
		[
			{ key: { fingerprint: 1 }, unique: true },
			{ key: { lastSeenAt: 1, _id: 1 } },
			{ key: { errorCode: 1, lastSeenAt: 1 } },
			{ key: { route: 1, lastSeenAt: 1 } },
			{ key: { surface: 1, lastSeenAt: 1 } },
			{ key: { status: 1, lastSeenAt: 1 } },
			{ key: { 'samples.clientId': 1, lastSeenAt: 1 } },
			{ key: { 'samples.reference': 1 } }
		]
	),
	/*
	 * Unowned, and that is what keeps the history: an area naming an account owner is swept by
	 * `cascadeForAccount` on every end-user deletion and every bucket deletion, and a month in which a
	 * deleted person was active must still count them (FR-009). The bucket delete route does not sweep it
	 * either, deliberately (FR-011).
	 *
	 * Reaped on `expiresAt`: thirteen months after a month ends, forty days after a day ends (FR-021).
	 */
	storeArea(
		STORE_AREAS.activityMarks,
		EXPIRES_AT,
		unowned(
			'evidence of how many people used a bucket; deleting a person must not change a month they counted in'
		),
		[
			{ key: { bucketId: 1, period: 1 } },
			{ key: { period: 1, bucketId: 1 } },
			/* The list of people's "Last active", read by the accounts of one page (specs/134 research R5). */
			{ key: { bucketId: 1, accountId: 1, period: 1 } }
		]
	),
	/*
	 * Permanent: a frozen figure is what a future invoice is computed from, and it outlives both the marks
	 * it was counted from and the bucket itself. Never swept by the bucket delete route, for that reason.
	 */
	storeArea(
		STORE_AREAS.activityFigures,
		null,
		unowned(
			'the usage history of a bucket, kept after the bucket and its people are gone'
		),
		[{ key: { type: 1, bucketId: 1, period: 1 } }]
	),
	storeArea(
		STORE_AREAS.serviceConfig,
		null,
		unowned('server configuration; no principal owns it')
	),
	/*
	 * Permanent, and the `reaped: null` here is a control rather than housekeeping: a migration record
	 * that expired would let a completed migration be applied a second time, which is the one thing the
	 * record exists to prevent. The migration itself is required to survive that (a step must be safe to
	 * apply twice, because on MongoDB the effect and this record cannot be one write) — but a store that
	 * forgets on a timer would turn a safety net into a scheduled hazard.
	 *
	 * The `_id` IS the declared migration id, so ordering and uniqueness are the primary key rather than
	 * rules a runner has to remember, and no secondary index is needed: the runner reads the whole set
	 * once per run and compares it against a declaration of the same size.
	 */
	storeArea(
		STORE_AREAS.schemaMigrations,
		null,
		unowned("the database's own schema state; no principal owns it")
	),

	perBucketArea
];

export const PER_BUCKET_AREA: StorageArea = perBucketArea;

/* The fixed areas, i.e. everything the routine provisions without consulting the bucket list. */
export const FIXED_AREAS: readonly StorageArea[] = STORAGE_INVENTORY.filter(
	(area) => area.kind !== 'perBucket'
);

/* The fields a cascade sweeps an area by, in declaration order. */
export function ownerFieldsOf(area: StorageArea): string[] {
	return [area.owners.account, area.owners.client].filter(
		(field): field is string => field !== null
	);
}

/*
 * Every index an area should carry: its own, one per declared owner field, and the expiry index. The
 * single place the derived ones are computed, so the provisioning routine and the reconciliation
 * comparison cannot disagree about what "correct" means for an area — and so a field the deletion
 * cascade sweeps by is always a field the datastore can find without a collection scan. Deriving beats
 * hand-declaring for the same reason the ownership table does: an owner field added without its index
 * would work, slowly, and announce nothing.
 */
export function indexesFor(area: StorageArea): IndexSpec[] {
	return [
		...area.indexes,
		...ownerFieldsOf(area).map((field) => singleKeyIndex(`payload.${field}`)),
		...(area.reaped === null
			? []
			: [{ ...singleKeyIndex(area.reaped), expireAfterSeconds: 0 }])
	];
}

/*
 * The indexes a document store builds: every declared one except those that only teach another datastore a
 * prefix search the document store's ordinary index already answers (`IndexSpec.prefix`).
 */
export function documentIndexesFor(area: StorageArea): IndexSpec[] {
	return indexesFor(area).filter((spec) => spec.prefix !== true);
}

/* Built through a typed local rather than an object literal with a computed key, which widens `1` to
 * `number` and stops matching IndexSpec. */
function singleKeyIndex(field: string): IndexSpec {
	const key: Record<string, 1> = {};
	key[field] = 1;
	return { key };
}

/* The concrete area for one bucket: the per-bucket index declarations under a real collection name. */
export function areaForBucket(bucketId: string): StorageArea {
	return { ...PER_BUCKET_AREA, name: userAreaFor(bucketId) };
}

/*
 * Resolve a declared area by name, throwing when there is none. An area name the inventory does not
 * declare is a programming error, so failing here — with the name in the message — beats handing back
 * `undefined` for a caller to trip over later, or to silence with a cast.
 *
 * Note this resolves *declared* names only: the per-bucket entry is templated, so `user_redfox` is not
 * a declared name. Use areaForBucket for those.
 */
export function areaNamed(name: string): StorageArea {
	const found = STORAGE_INVENTORY.find((area) => area.name === name);
	if (!found) {
		throw new Error(`no storage area declared for '${name}'`);
	}
	return found;
}

/*
 * The field a model area may be listed by through `ModelAdapter.findByIndexed` (specs/099): only one with a
 * single-field index of its own declared above. Checked by every adapter before it queries, so a listing is
 * never a scan and no caller-chosen name reaches a query — the rule the owner fields keep by construction.
 */
export function assertIndexedField(areaName: string, field: string): void {
	const area = areaNamed(areaName);
	const declared = area.indexes.some((spec) => {
		const keys = Object.keys(spec.key);
		return keys.length === 1 && keys[0] === `payload.${field}`;
	});
	if (!declared) {
		throw new TypeError(
			`${areaName} declares no index on payload.${field}, so it cannot be listed by it`
		);
	}
}
