import { verifyApiSignInRequirement } from './verify_api_sign_in_requirement.js';
import { verifyApiToolConditions } from './verify_api_tool_conditions.js';
import { createHash } from 'node:crypto';

import { STORE_AREAS } from '../lib/consts/storage_inventory.js';
import {
	verifyAddressChangeForgetsArrivals,
	verifyEndUserIdentity,
	verifyEndUserSearch,
	verifySubdomainAddressing
} from './verify_end_user_identity.js';
import { verifyProvisioningConnections } from './verify_provisioning_connections.js';
import { verifyOutsideServers } from './verify_outside_servers.js';
import { verifyBehindProxy } from './verify_behind_proxy.js';
import { verifyAdminSessionsByUser } from './verify_admin_sessions.js';
import { verifyBucketGroups } from './verify_bucket_groups.js';
import { verifyActivity } from './verify_activity.js';
import { verifyTelemetry } from './verify_telemetry.js';
import { verifyAttackerListCounts } from './verify_attacker_list.js';
import { verifyTwoStep } from './verify_two_step.js';
import { verifySealing } from './verify_sealing.js';
import { verifyConnectedAccounts } from './verify_connected_accounts.js';
import {
	verifyContainerOwnership,
	verifyPersonalGroupRepair
} from './verify_container_ownership.js';
import { verifyProjectRemoval } from './verify_remove_projects.js';
import { verifyReservedHostnamesKey } from './verify_reserved_hostnames_key.js';
import {
	verifyClientAddress,
	verifyMailTallyRace
} from './verify_client_address.js';
import { verifyPlans } from './verify_plans.js';
import { verifyAcrPhishingResistant } from './verify_acr_phishing_resistant.js';
import { verifyAdminSignUp } from './verify_admin_signup.js';

/*
 * Storage fidelity for the MongoDB backend, against a real MongoDB — the properties of per-issuer
 * namespaces and bucket keys an in-memory double cannot exhibit.
 *
 *   MONGODB_URI=mongodb://localhost:27017 DATABASE_NAME=oauth_scratch_x  bun run db:setup
 *   MONGODB_URI=mongodb://localhost:27017 DATABASE_NAME=oauth_scratch_x  bun database/verify_mongodb.ts
 *
 * Provision the database before every run: the uniqueness checks are the provisioned indexes' to pass, and the
 * script drops the database when it is done.
 *
 * DESTRUCTIVE, and refuses any database whose name does not say it is disposable — the guard
 * `verify_postgres.ts` carries, for the same reason. A script rather than a spec, so `bun test` can
 * never reach it (Constitution Principle III).
 */

const THROWAWAY =
	/(^|[-_])(test|tmp|scratch|throwaway|migrationcheck)([-_]|$)/i;

const database = process.env.DATABASE_NAME ?? '';
if (!process.env.MONGODB_URI || !THROWAWAY.test(database)) {
	console.error(
		`refusing to run against '${database}': set MONGODB_URI and a DATABASE_NAME containing test, tmp, ` +
			'scratch, throwaway or migrationcheck as a whole word.'
	);
	process.exit(1);
}
delete process.env.POSTGRES_URL;

/* After the guard, for the reason verify_postgres.ts gives: importing the adapters connects. */
const {
	ActivityStore,
	TelemetryStateStore,
	AdminAuditStore,
	AdminSessionStore,
	BehindProxyAppStore,
	BucketGroupStore,
	BucketKeysStore,
	ContainerOwnershipStore,
	GroupStore,
	OutsideAuthorizationServerStore,
	ProtectedResourceStore,
	ProvisioningConnectionStore,
	UserBucketStore,
	UserStore
} = await import('../lib/adapters/mongodb/index.js');
const { db } = await import('../lib/adapters/mongodb/db.js');
const { adapter } = await import('../lib/adapters/index.js');
const { LEGACY_PROJECTS_AREA, MIGRATIONS } =
	await import('../lib/consts/migrations.js');
const { generateJWKS } = await import('../lib/helpers/jwks.js');
const { toPublicJwk } = await import('../lib/configs/keystore.js');
const { verifyPublicJWK } = await import('../lib/configs/verifyJWKs.js');
const { DuplicateEndUserError } = await import('../lib/adapters/types.js');

let failures = 0;
function check(name: string, ok: boolean, detail = ''): void {
	console.log(
		`${ok ? '  ok  ' : ' FAIL '} ${name}${detail ? ` — ${detail}` : ''}`
	);
	if (!ok) failures += 1;
}

const stamp = Date.now();
const resources = new ProtectedResourceStore();

const identifier = `https://fidelity.invalid/api/${stamp}`;
const declaredTwice = await Promise.allSettled(
	['first', 'second'].map((name) =>
		resources.create({
			namespace: '@root',
			identifier,
			bucketId: 'fidelity',
			name,
			scopes: ['read']
		})
	)
);
check(
	'two simultaneous declarations of one identifier in one namespace: exactly one wins',
	declaredTwice.filter((r) => r.status === 'fulfilled').length === 1,
	declaredTwice.map((r) => r.status).join(', ')
);

const bucketKeys = new BucketKeysStore();
const claimBucket = `fidelity-bucket-${stamp}`;
const {
	keys: [material]
} = await generateJWKS('RS256');
const claimedBy = await Promise.all(
	['first', 'second', 'third'].map((kid) =>
		bucketKeys.createIfAbsent({
			_id: `${claimBucket} #initial`,
			bucketId: claimBucket,
			kid: `${claimBucket}-${kid}`,
			jwk: { ...material, kid: `${claimBucket}-${kid}` },
			alg: 'RS256',
			use: 'sig',
			state: 'signing',
			createdAt: new Date(),
			stateChangedAt: new Date()
		})
	)
);
check(
	'three simultaneous first keys for one bucket: exactly one is stored',
	claimedBy.filter(Boolean).length === 1 &&
		(await bucketKeys.listByBucket(claimBucket)).length === 1,
	claimedBy.join(', ')
);

/* No multi-document transaction on a standalone mongod, so the store undoes its own copies. */
const moveBucket = `fidelity-move-${stamp}`;
for (const suffix of ['a', 'b']) {
	await resources.create({
		namespace: `${moveBucket}-from`,
		identifier: `https://move.invalid/${suffix}`,
		bucketId: moveBucket,
		name: suffix,
		scopes: ['read']
	});
}
await resources.create({
	namespace: `${moveBucket}-to`,
	identifier: 'https://move.invalid/b',
	bucketId: 'someone-else',
	name: 'taken',
	scopes: ['read']
});
const refused = await resources.moveBucketNamespace(
	moveBucket,
	`${moveBucket}-from`,
	`${moveBucket}-to`
);
check(
	'a move into a namespace already declaring one identifier moves nothing',
	'conflicts' in refused &&
		(await resources.find(`${moveBucket}-from`, 'https://move.invalid/a')) !==
			null &&
		(await resources.find(`${moveBucket}-to`, 'https://move.invalid/a')) ===
			null,
	JSON.stringify(refused)
);

const namespacing = MIGRATIONS.find((m) =>
	m.id.endsWith('protected-resources-namespaced')
);
const legacyBucket = `fidelity-legacy-bucket-${stamp}`;
const legacyProject = `fidelity-legacy-project-${stamp}`;
const legacyIdentifier = `https://legacy.invalid/${stamp}`;
await db.collection<{ _id: string }>(STORE_AREAS.userBuckets).insertOne({
	_id: legacyBucket,
	name: 'legacy',
	slug: `legacy${stamp}`
} as {
	_id: string;
});
await db
	.collection<{ _id: string }>(LEGACY_PROJECTS_AREA)
	.insertOne({ _id: legacyProject, bucketId: legacyBucket } as { _id: string });
await db.collection<{ _id: string }>(STORE_AREAS.protectedResources).insertOne({
	_id: legacyIdentifier,
	projectId: legacyProject,
	name: 'legacy',
	scopes: ['read'],
	tokenFormat: 'jwt',
	accessTokenTTL: 900,
	trailingSlashSignificant: false,
	createdAt: new Date(),
	updatedAt: new Date()
} as { _id: string });
if (namespacing && !('noop' in namespacing.mongodb)) {
	await namespacing.mongodb.apply(db);
	await namespacing.mongodb.apply(db);
}
/* Read raw: until the 2026-10-16 migration the re-keyed record still names its project, not its bucket. */
const rekeyed = await db
	.collection<{ _id: string; identifier?: string }>(
		STORE_AREAS.protectedResources
	)
	.findOne({ _id: `${legacyBucket} ${legacyIdentifier}` });
const forProject = await db
	.collection(STORE_AREAS.protectedResources)
	.countDocuments({ projectId: legacyProject });
check(
	'the namespacing migration re-keys a legacy declaration once, applied twice',
	rekeyed?.identifier === legacyIdentifier && forProject === 1,
	`${forProject} document(s) for the project`
);

/*
 * Every project names a bucket (specs/098): a project stored with a null bucket, and one written before the
 * field existed, both come out on the Default bucket; one that named a bucket is left alone; and the second
 * application selects nothing.
 */
const requireBucket = MIGRATIONS.find((m) =>
	m.id.endsWith('projects-require-bucket')
);
const unbound = {
	nulled: `fidelity-null-bucket-${stamp}`,
	absent: `fidelity-absent-bucket-${stamp}`,
	bound: `fidelity-bound-bucket-${stamp}`
};
await db
	.collection<{ _id: string; slug: string; bucketId?: string | null }>(
		LEGACY_PROJECTS_AREA
	)
	.insertMany([
		{ _id: unbound.nulled, slug: unbound.nulled, bucketId: null },
		{ _id: unbound.absent, slug: unbound.absent },
		{ _id: unbound.bound, slug: unbound.bound, bucketId: legacyBucket }
	]);
let secondRun: unknown = null;
if (requireBucket && !('noop' in requireBucket.mongodb)) {
	await requireBucket.mongodb.apply(db);
	secondRun = await requireBucket.mongodb.apply(db);
}
const bucketsAfter = await Promise.all(
	Object.values(unbound).map(async (id) => {
		const doc = await db
			.collection<{ _id: string; bucketId?: unknown }>(LEGACY_PROJECTS_AREA)
			.findOne({ _id: id });
		return doc?.bucketId;
	})
);
check(
	'the bucket migration gives a null and an absent bucket the Default bucket, leaves a named one, and does nothing twice',
	JSON.stringify(bucketsAfter) ===
		JSON.stringify(['redfox', 'redfox', legacyBucket]) &&
		JSON.stringify(secondRun) ===
			JSON.stringify(['projects given the default bucket: 0']),
	`${JSON.stringify(bucketsAfter)}; second run ${JSON.stringify(secondRun)}`
);

/* The bucket becomes the only container (specs/099). */
{
	type Raw = { _id: string } & Record<string, unknown>;
	await verifyProjectRemoval(
		{
			insertProject: async (doc) => {
				await db.collection<Raw>(LEGACY_PROJECTS_AREA).insertOne(doc as Raw);
			},
			insertClient: async (id, payload) => {
				await db.collection<Raw>('Client').insertOne({ _id: id, payload });
			},
			readClient: async (id) => {
				const found = await db.collection<Raw>('Client').findOne({ _id: id });
				const payload = found?.payload;
				return payload && typeof payload === 'object'
					? (payload as Record<string, unknown>)
					: null;
			},
			insertResource: async (doc) => {
				await db
					.collection<Raw>(STORE_AREAS.protectedResources)
					.insertOne(doc as Raw);
			},
			readResource: async (id) =>
				db.collection<Raw>(STORE_AREAS.protectedResources).findOne({ _id: id }),
			apply: async () => {
				const removal = MIGRATIONS.find((m) =>
					m.id.endsWith('remove-projects')
				);
				if (!removal || 'noop' in removal.mongodb) return null;
				return removal.mongodb.apply(db);
			}
		},
		String(stamp),
		check
	);
}

/* The reserved hostnames setting moves to the key that names projects (specs/100). */
{
	type Raw = { _id: string } & Record<string, unknown>;
	const settings = db.collection<Raw>(STORE_AREAS.serviceConfig);
	await verifyReservedHostnamesKey(
		{
			insertSettings: async (id, config) => {
				await settings.insertOne({ _id: id, config });
			},
			readSettings: async (id) => {
				const config = (await settings.findOne({ _id: id }))?.config;
				return config && typeof config === 'object'
					? (config as Record<string, unknown>)
					: null;
			},
			removeSettings: async (id) => {
				await settings.deleteOne({ _id: id });
			},
			apply: async () => {
				const move = MIGRATIONS.find((m) =>
					m.id.endsWith('projects-reserved-hostnames')
				);
				if (!move || 'noop' in move.mongodb) return null;
				return move.mongodb.apply(db);
			}
		},
		String(stamp),
		check
	);
}

/* How the server is reached replaces whether proxy headers are trusted (specs/115). */
{
	const { ObjectId } = await import('mongodb');
	const { userAreaFor } = await import('../lib/consts/storage_inventory.js');
	const { ADMIN_BUCKET_ID } = await import('../lib/admin/consts.js');
	const settings = db.collection(STORE_AREAS.serviceConfig);
	const admins = db.collection<{ _id: string } & Record<string, unknown>>(
		userAreaFor(ADMIN_BUCKET_ID)
	);
	const settingsId = new ObjectId('429643fc2242030b49d9df4f');
	const markerId = 'fidelity-client-address-admin';
	await verifyClientAddress(
		{
			writeSettings: async (config) => {
				if (config === null) {
					await settings.deleteOne({ _id: settingsId });
					return;
				}
				await settings.updateOne(
					{ _id: settingsId },
					{ $set: { config } },
					{ upsert: true }
				);
			},
			readSettings: async () => {
				const config: unknown = (await settings.findOne({ _id: settingsId }))
					?.config;
				return config && typeof config === 'object'
					? (config as Record<string, unknown>)
					: null;
			},
			otherAdministratorsExist: async () =>
				(await admins.findOne({ _id: { $ne: markerId } })) !== null,
			addAdministrator: async () => {
				await admins.updateOne(
					{ _id: markerId },
					{ $set: { email: `${markerId}@x.io` } },
					{ upsert: true }
				);
			},
			removeAdministrator: async () => {
				await admins.deleteOne({ _id: markerId });
			},
			apply: async () => {
				const step = MIGRATIONS.find((m) =>
					m.id.endsWith('client-address-source')
				);
				if (!step || 'noop' in step.mongodb) return null;
				return step.mongodb.apply(db);
			}
		},
		check
	);
	await verifyAcrPhishingResistant(
		{
			writeSettings: async (config) => {
				if (config === null) {
					await settings.deleteOne({ _id: settingsId });
					return;
				}
				await settings.updateOne(
					{ _id: settingsId },
					{ $set: { config } },
					{ upsert: true }
				);
			},
			readSettings: async () => {
				const config: unknown = (await settings.findOne({ _id: settingsId }))
					?.config;
				return config && typeof config === 'object'
					? (config as Record<string, unknown>)
					: null;
			},
			apply: async () => {
				const step = MIGRATIONS.find((m) =>
					m.id.endsWith('acr-phishing-resistant')
				);
				if (!step || 'noop' in step.mongodb) return null;
				return step.mongodb.apply(db);
			}
		},
		check
	);
}
await verifyMailTallyRace(check);

{
	const { UserBucketStore: PlanBucketStore, PlanCatalogueStore } =
		await import('../lib/adapters/mongodb/index.js');
	await verifyPlans(
		{
			buckets: new PlanBucketStore(),
			catalogue: new PlanCatalogueStore(),
			apply: async () => {
				const record = MIGRATIONS.find((m) =>
					m.id.endsWith('projects-record-plan')
				);
				if (!record || 'noop' in record.mongodb) return null;
				return record.mongodb.apply(db);
			}
		},
		String(Date.now()),
		check
	);
}

{
	const { UserBucketStore: SignUpBucketStore } =
		await import('../lib/adapters/mongodb/index.js');
	await verifyAdminSignUp(
		{
			buckets: new SignUpBucketStore(),
			apply: async () => {
				const signUp = MIGRATIONS.find((m) =>
					m.id.endsWith('admin-signup-requires-verification')
				);
				if (!signUp || 'noop' in signUp.mongodb) return null;
				return signUp.mongodb.apply(db);
			}
		},
		check
	);
}

/*
 * The root keys migration, against legacy flat keys in the order MongoDB returns them: two RS256 keys, an
 * ES256 key and an encryption key. The first RS256 key in natural order signed before the upgrade and must
 * be the one that signs after it; applying the migration twice must change nothing.
 */
const rootKeys = MIGRATIONS.find((m) => m.id.endsWith('root-keys-lifecycle'));
const { LEGACY_ROOT_KEYS_AREA } = await import('../lib/consts/migrations.js');
const { ROOT_KEY_OWNER } = await import('../lib/consts/key_owner.js');
const legacyArea = db.collection<Record<string, unknown>>(
	LEGACY_ROOT_KEYS_AREA
);
/*
 * A provisioned scratch database — which the uniqueness checks above need — already holds the root key
 * `db:setup` generated, and one kept between runs holds the last run's. The migration then finds a signer it did
 * not create and the count is off by one: the fixture must start from no root keys, as verify_postgres.ts's does.
 * Not a state an upgrade reaches: `db:setup` generates no root key while legacy keys await the migration.
 */
await legacyArea.deleteMany({});
await db
	.collection(STORE_AREAS.bucketKeys)
	.deleteMany({ bucketId: ROOT_KEY_OWNER });
const [firstRsa, secondRsa, ec] = await Promise.all([
	generateJWKS('RS256'),
	generateJWKS('RS256'),
	generateJWKS('ES256')
]).then((sets) => sets.map((set) => set.keys[0]));
await legacyArea.insertMany([
	{ ...firstRsa, updatedAt: new Date() },
	{ ...secondRsa, updatedAt: new Date() },
	{ ...ec, updatedAt: new Date() },
	{
		...firstRsa,
		kid: `enc-${stamp}`,
		alg: 'RSA-OAEP-256',
		use: 'enc',
		updatedAt: new Date()
	}
]);
if (rootKeys && !('noop' in rootKeys.mongodb)) {
	await rootKeys.mongodb.apply(db);
	await rootKeys.mongodb.apply(db);
}
const migrated = await new BucketKeysStore().listByBucket(ROOT_KEY_OWNER);
const stateOf = (kid: string) => migrated.find((key) => key.kid === kid)?.state;
check(
	'the root keys migration keeps the key that signed, per algorithm, applied twice',
	migrated.length === 4 &&
		stateOf(firstRsa.kid) === 'signing' &&
		stateOf(secondRsa.kid) === 'published' &&
		stateOf(ec.kid) === 'signing' &&
		stateOf(`enc-${stamp}`) === 'published' &&
		(await legacyArea.countDocuments()) === 0,
	migrated.map((key) => `${key.alg}:${key.state}`).join(', ')
);

/*
 * Roles to groups (specs/071), against legacy records as a release before it wrote them: a bucket declaring
 * roles, its users holding them — one in two spellings, one undeclared, one blank — and administrators holding
 * super_admin (one deactivated) and project_admin. Applied twice; the second application must change nothing.
 */
const rolesMigration = MIGRATIONS.find((m) => m.id.endsWith('roles-to-groups'));
const rolesBucket = `fidelity-roles-${stamp}`;
await db.collection<{ _id: string }>(STORE_AREAS.userBuckets).insertOne({
	_id: rolesBucket,
	name: 'roles',
	ownerGroupId: 'unassigned',
	roles: ['editor', 'viewer']
} as { _id: string });
/* Raw legacy documents, in the shape the release before this one wrote. */
type Raw = { _id: string } & Record<string, unknown>;
await db.collection<Raw>(`user_${rolesBucket}`).insertMany([
	{ _id: 'u1', email: 'u1@x.io', roles: ['editor'] },
	{ _id: 'u2', email: 'u2@x.io', roles: ['Editor', 'viewer'] },
	{ _id: 'u3', email: 'u3@x.io', roles: ['auditor', '  '] }
]);
await db.collection<Raw>('user_admin').insertMany([
	{
		_id: `root-${stamp}`,
		email: 'root@x.io',
		active: true,
		roles: ['super_admin', 'project_admin']
	},
	{
		_id: `retired-${stamp}`,
		email: 'retired@x.io',
		active: false,
		roles: ['super_admin']
	},
	{
		_id: `pa-${stamp}`,
		email: 'pa@x.io',
		active: true,
		roles: ['project_admin']
	}
]);
const snapshot = async () => ({
	groups: await db
		.collection(STORE_AREAS.bucketGroups)
		.countDocuments({ bucketId: rolesBucket }),
	memberships: await db
		.collection(STORE_AREAS.bucketGroupMembers)
		.countDocuments({ bucketId: rolesBucket })
});
let roleReport: readonly string[] = [];
let afterFirst = { groups: -1, memberships: -1 };
if (rolesMigration && !('noop' in rolesMigration.mongodb)) {
	const lines = await rolesMigration.mongodb.apply(db);
	roleReport = Array.isArray(lines) ? lines.map(String) : [];
	afterFirst = await snapshot();
	await rolesMigration.mongodb.apply(db);
}
const bucketGroupStore = new BucketGroupStore();
const migratedGroups = (
	await bucketGroupStore.query(
		{ bucketId: rolesBucket },
		{ startIndex: 1, count: 100 }
	)
).groups;
const membersByName: Record<string, string[]> = {};
for (const group of migratedGroups) {
	membersByName[group.displayName] = await bucketGroupStore.memberIds(
		group._id
	);
}
check(
	'every declared and held role becomes a group with exactly its holders',
	JSON.stringify(membersByName) ===
		JSON.stringify({ auditor: ['u3'], editor: ['u1', 'u2'], viewer: ['u2'] }) ||
		JSON.stringify(Object.fromEntries(Object.entries(membersByName).sort())) ===
			JSON.stringify({ auditor: ['u3'], editor: ['u1', 'u2'], viewer: ['u2'] }),
	JSON.stringify(membersByName)
);
const superGroup = await db
	.collection<Raw>('groups')
	.findOne({ _id: 'super-administrators' });
const superMembers = ((superGroup?.members ?? []) as { userId: string }[]).map(
	(m) => m.userId
);
check(
	'every super_admin holder, active or not, and nobody else, is a member of Super administrators',
	superMembers.includes(`root-${stamp}`) &&
		superMembers.includes(`retired-${stamp}`) &&
		!superMembers.includes(`pa-${stamp}`),
	superMembers.join(', ')
);
check(
	'the roles migration applied twice changes nothing the second time',
	JSON.stringify(await snapshot()) === JSON.stringify(afterFirst),
	JSON.stringify(afterFirst)
);
check(
	'no migrated record still carries roles',
	(await db
		.collection(`user_${rolesBucket}`)
		.countDocuments({ roles: { $exists: true } })) === 0 &&
		(await db
			.collection('user_admin')
			.countDocuments({ roles: { $exists: true } })) === 0 &&
		(await db
			.collection(STORE_AREAS.userBuckets)
			.countDocuments({ roles: { $exists: true } })) === 0
);
for (const line of roleReport) console.log(`       ${line}`);
for (const line of await verifyBucketGroups(bucketGroupStore, check)) {
	console.log(`       ${line}`);
}

/*
 * Monthly and daily active users per bucket (specs/076). MongoDB's TTL monitor runs on its own schedule and
 * cannot be asked to, so reclamation here is the TTL index on `expiresAt` being in place.
 */
await verifyActivity(
	new ActivityStore(),
	async () =>
		(await db.collection(STORE_AREAS.activityMarks).indexes()).some(
			(index) => index.key.expiresAt === 1 && index.expireAfterSeconds === 0
		),
	check
);

/* The usage-reporting state (specs/113): one identifier, one claim per day, counts that add up. */
await verifyTelemetry(() => new TelemetryStateStore(), check);

/* The attacker list's sign-in counters (specs/125): records per project, day and process, read by the bucket index. */
await verifyAttackerListCounts(adapter('PasswordGuessingTally'), check);

/* A person's own two-step verification (specs/126): the new fields written and removed, links and steps spent once. */
await verifyTwoStep(
	{
		buckets: new UserBucketStore(),
		users: (bucketId) => new UserStore(bucketId),
		links: adapter('TotpLink'),
		notMeLinks: adapter('NotMeLink'),
		spent: adapter('TotpSpentStep'),
		attempts: adapter('TotpAttempt'),
		clients: adapter('Client')
	},
	check
);

/* The encryption pass's store and the keyring state (specs/116): each leaf compare-and-set where it is stored. */
{
	const {
		KeyringStateStore,
		MongoAdapter,
		SealingStore,
		SingletonSecretStore,
		SmtpSettingsStore
	} = await import('../lib/adapters/mongodb/index.js');
	const { ObjectId } = await import('mongodb');
	await verifySealing(
		{
			sealing: new SealingStore(),
			keyring: () => new KeyringStateStore(),
			buckets: new UserBucketStore(),
			users: (bucketId) => new UserStore(bucketId),
			keys: new BucketKeysStore(),
			smtp: new SmtpSettingsStore(),
			secret: (name) => new SingletonSecretStore(name),
			model: (name) => new MongoAdapter(name),
			forget: async (documentName) => {
				/* Arrived at independently of the stores, as verify_postgres.ts does for the same documents. */
				const id = createHash('sha256')
					.update(documentName)
					.digest('hex')
					.substring(0, 24);
				await db
					.collection(STORE_AREAS.serviceConfig)
					.deleteOne({ _id: new ObjectId(id) });
			}
		},
		check
	);
}

/* Connected services and accounts (specs/117): rows by derived id, scoped reads and deletions, the pass's writes. */
{
	const { ConnectedAccountStore, SealingStore } =
		await import('../lib/adapters/mongodb/index.js');
	await verifyConnectedAccounts(
		{
			sealing: new SealingStore(),
			buckets: new UserBucketStore(),
			accounts: new ConnectedAccountStore(),
			resources
		},
		check
	);
}

/* Moving containers between groups, and making personal groups personal again (specs/075). */
{
	const moveBuckets = new UserBucketStore();
	const moveAudit = new AdminAuditStore();
	await verifyContainerOwnership(
		{
			buckets: moveBuckets,
			ownership: new ContainerOwnershipStore(),
			audit: moveAudit
		},
		check
	);
	const repair = MIGRATIONS.find((m) =>
		m.id.endsWith('personal-groups-single-member')
	);
	await verifyPersonalGroupRepair(
		{ groups: new GroupStore(), audit: moveAudit },
		async (groupId) => {
			await db.collection<Raw>(STORE_AREAS.groups).insertOne({
				_id: groupId,
				name: 'owner@x.io',
				kind: 'personal',
				members: [
					{ userId: 'owner', role: 'owner' },
					{ userId: 'colleague', role: 'owner' },
					{ userId: 'viewer', role: 'member' }
				],
				createdAt: new Date(),
				updatedAt: new Date()
			});
		},
		async () =>
			repair && !('noop' in repair.mongodb)
				? repair.mongodb.apply(db)
				: undefined,
		check
	);
}

/* A bucket created here, so its user area carries the indexes declared today. */
const identityBucket = await new UserBucketStore().create({
	name: `identity-${stamp}`,
	ownerGroupId: 'unassigned'
});
await verifyEndUserIdentity(new UserStore(identityBucket._id), check);
await verifyEndUserSearch(new UserStore(identityBucket._id), check);
await verifyAddressChangeForgetsArrivals(
	new UserBucketStore(),
	identityBucket._id,
	check
);
await verifySubdomainAddressing(new UserBucketStore(), check);
await verifyProvisioningConnections(new ProvisioningConnectionStore(), check);
await verifyOutsideServers(
	new OutsideAuthorizationServerStore(),
	adapter('AssertionUsage'),
	check
);
await verifyApiSignInRequirement(resources, check);
await verifyApiToolConditions(resources, check);
await verifyBehindProxy(
	new BehindProxyAppStore(),
	adapter('BehindProxySession'),
	check
);

/* Provisioned by db:setup from the inventory: the index ending an administrator's sessions reads by (specs/083). */
const sessionIndexes = await db.collection(STORE_AREAS.adminSession).indexes();
check(
	'console sessions are indexed by the administrator they belong to',
	sessionIndexes.some(
		(index) => JSON.stringify(index.key) === JSON.stringify({ userId: 1 })
	),
	sessionIndexes.map((index) => JSON.stringify(index.key)).join(', ')
);
await verifyAdminSessionsByUser(new AdminSessionStore(), check);

/* Spec 148: verification-only public keys, atomic user create with federated + totp, duplicate _id, password CAS. */
{
	const migBucket = `fidelity-mig-${stamp}`;
	const migExpires = new Date(Date.now() + 86_400_000);
	const migPubChecked = verifyPublicJWK(
		toPublicJwk({
			...material,
			kid: `${migBucket}-verify-only`
		})
	);
	if (!migPubChecked.ok) {
		throw new Error(`unexpected invalid test key: ${migPubChecked.message}`);
	}
	const insertedKey = await bucketKeys.createIfAbsent({
		_id: `${migBucket} #verify-only`,
		bucketId: migBucket,
		kid: `${migBucket}-verify-only`,
		jwk: migPubChecked.key,
		alg: 'RS256',
		use: 'sig',
		state: 'verify_only',
		createdAt: new Date(),
		stateChangedAt: new Date(),
		expiresAt: migExpires,
		sourceIssuer: 'https://legacy.example.com'
	});
	const readBackKey = await bucketKeys.find(
		migBucket,
		`${migBucket}-verify-only`
	);
	check(
		'verify_only bucket key stores public JWK, expiresAt Date, and sourceIssuer',
		insertedKey &&
			readBackKey?.state === 'verify_only' &&
			!('d' in readBackKey.jwk) &&
			readBackKey.expiresAt instanceof Date &&
			readBackKey.sourceIssuer === 'https://legacy.example.com'
	);

	const migUsers = new UserStore(identityBucket._id);
	const migUserId = `mig-user-${stamp}`;
	const migEmail = `mig-${stamp}@fidelity.invalid`;
	const createdUser = await migUsers.create(
		migEmail,
		'old-hash',
		false,
		migUserId,
		{
			federated: [
				{
					providerId: 'legacy-idp',
					sub: 'ext-sub-1',
					linkedAt: new Date()
				}
			],
			totp: {
				secret: 'JBSWY3DPEHPK3PXP',
				enrolledAt: new Date(),
				lastStep: 0
			}
		}
	);
	check(
		'UserStore.create persists explicit id, federated link, and totp atomically',
		createdUser._id === migUserId &&
			createdUser.federated?.[0]?.sub === 'ext-sub-1' &&
			createdUser.totp?.secret === 'JBSWY3DPEHPK3PXP'
	);

	let dupIdField: string | undefined;
	try {
		await migUsers.create(
			`mig-dup-${stamp}@fidelity.invalid`,
			'h',
			false,
			migUserId
		);
	} catch (error) {
		if (error instanceof DuplicateEndUserError) dupIdField = error.field;
	}
	check(
		'UserStore.create rejects duplicate explicit id with DuplicateEndUserError(id)',
		dupIdField === 'id',
		`field=${String(dupIdField)}`
	);

	const swappedOk = await migUsers.compareAndSwapPassword(
		migUserId,
		'old-hash',
		'new-hash'
	);
	const swappedStale = await migUsers.compareAndSwapPassword(
		migUserId,
		'old-hash',
		'stale-overwrite'
	);
	check(
		'UserStore.compareAndSwapPassword swaps only when expectedHash matches',
		swappedOk &&
			!swappedStale &&
			(await migUsers.find(migUserId))?.password === 'new-hash'
	);
}

console.log(
	`\n${failures === 0 ? 'all fidelity checks passed' : `${failures} check(s) FAILED`}`
);
await db.dropDatabase();
process.exit(failures === 0 ? 0 : 1);
