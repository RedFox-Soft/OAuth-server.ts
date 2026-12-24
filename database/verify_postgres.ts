import { verifyApiSignInRequirement } from './verify_api_sign_in_requirement.js';
import { verifyApiToolConditions } from './verify_api_tool_conditions.js';
import { createHash, randomBytes } from 'node:crypto';
import { unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { STORAGE_DIVERGENCES } from '../lib/consts/storage_divergences.js';
import { member } from '../lib/helpers/_/object.js';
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
import {
	FIXED_AREAS,
	STORE_AREAS,
	areaForBucket,
	areaNamed
} from '../lib/consts/storage_inventory.js';

/*
 * Storage fidelity for the PostgreSQL backend, against a real PostgreSQL.
 *
 *   POSTGRES_URL=postgres://…/oauth_scratch  bun database/verify_postgres.ts
 *
 * DESTRUCTIVE. It creates tables, writes rows no application would write, and refuses to run unless
 * the target database names itself disposable (see the guard below), so it cannot be pointed at production by a stray shell.
 *
 * Constitution Principle III permits a suite that uses a real database under three conditions: it
 * must be invoked separately, must not be reachable from the default run, and must be confined to
 * properties an in-memory double cannot exhibit. This is a script rather than a spec file precisely
 * so `bun test` can never reach it.
 *
 * Everything here earned its place by finding something. Three defects in this backend were invisible
 * to the hermetic suite and visible immediately to a real database — a `Buffer` returning as the
 * wrong kind, a `Date` returning as a string, and documents written as jsonb *strings* so that every
 * predicate reaching inside them silently matched nothing. Each is checked below.
 */

const THROWAWAY =
	/(^|[-_])(test|tmp|scratch|throwaway|migrationcheck)([-_]|$)/i;

const url = process.env.POSTGRES_URL;
if (!url) {
	console.error('POSTGRES_URL must be provided as an env var');
	process.exit(1);
}

/*
 * The blast-radius guard, and the reason this is safe to hand to somebody.
 *
 * A fidelity check has to write to a real database, so the only thing between it and somebody's
 * tenants is which database it is pointed at. Requiring the name to say out loud that it is
 * disposable makes the dangerous case unreachable by accident while costing a deliberate user one
 * word.
 */
const database = new URL(url).pathname.replace(/^\//, '');
if (!THROWAWAY.test(database)) {
	console.error(
		`refusing to run against '${database}': the database name must contain test, tmp, scratch, ` +
			'throwaway or migrationcheck as a whole word. Point POSTGRES_URL at a scratch database.'
	);
	process.exit(1);
}

/*
 * Imported here rather than at the top, and after the guard above has had its say: the adapter index
 * chooses a backend as it evaluates, so a static import would connect — or refuse, on a machine with
 * both connection strings set — before this script had a chance to reject the database name.
 */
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
	SingletonSecretStore,
	UserBucketStore,
	UserStore,
	close,
	indexStatements,
	sql,
	sweepOnce,
	tableExists
} = await import('../lib/adapters/postgres/index.js');
const { columnFor } = await import('../lib/adapters/postgres/jsonPath.js');
const { adapter } = await import('../lib/adapters/index.js');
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

/*
 * How a child process is given exactly one datastore, and why it takes a file.
 *
 * Deleting MONGODB_URI from the environment handed to the child is not enough: Bun loads `.env` and
 * `.env.local` in the child itself, so a developer's leftover Mongo string reappears there and the
 * child is refused for naming two datastores — a refusal this script would then read as the failure
 * it was trying to measure. Two checks passed for exactly that wrong reason before this existed.
 *
 * `--env-file` replaces Bun's default dotenv loading outright, which is the only way to say "these
 * variables and no others". The inherited environment is filtered as well, because a variable
 * exported in the operator's shell is not in any file.
 */
const childFiles: string[] = [];

async function childEnv(
	connection: string
): Promise<{ file: string; env: Record<string, string> }> {
	const file = join(
		tmpdir(),
		`oauth-verify-${process.pid}-${childFiles.length}.env`
	);
	const issuer = process.env.ISSUER ?? 'http://localhost:3000';
	await Bun.write(
		file,
		[
			`POSTGRES_URL=${connection}`,
			`ISSUER=${issuer}`,
			'NODE_ENV=production',
			''
		].join('\n')
	);
	childFiles.push(file);

	const env = { ...process.env } as Record<string, string>;
	delete env.MONGODB_URI;
	delete env.DATABASE_NAME;
	env.POSTGRES_URL = connection;
	return { file, env };
}

const handle = sql();

/* The three secrets share one area, told apart by a derived id — the same derivation the store uses.
 * Duplicated here rather than exported, because a check that reuses the code under test to find its
 * own row proves less than one that arrives at the row independently. */
function secretIdOf(documentName: string): string {
	return createHash('sha256')
		.update(documentName)
		.digest('hex')
		.substring(0, 24);
}

/* ---- 1. bytea: the defect that prompted the constitutional carve-out ------------------------ */

for (const name of ['dpopNonceSecret', 'pairwiseSalt', 'errorOriginSalt']) {
	const store = new SingletonSecretStore(name);

	/*
	 * Start from absent. Provisioning creates two of these three, and `create` is create-if-absent
	 * that returns the winner — so against a provisioned database the round-trip check would compare
	 * this run's candidate against the value provisioning wrote and fail for the wrong reason. That
	 * is the store behaving correctly; the check has to name its own starting state.
	 */
	await handle`
		DELETE FROM ${handle(STORE_AREAS.serviceConfig)}
		WHERE id = ${secretIdOf(name)}
	`;

	const written = randomBytes(32);
	const readBack = await store.create(written);

	check(
		`${name}: reads back as bytes a caller's guard accepts`,
		readBack instanceof Uint8Array,
		`got ${Object.prototype.toString.call(readBack)}`
	);
	check(
		`${name}: round-trips byte for byte`,
		readBack instanceof Uint8Array && Buffer.from(readBack).equals(written)
	);

	/* A losing writer must adopt the winner's value rather than overwrite it — two instances
	 * provisioning the same secret at once is the ordinary case, not a corner one. */
	const second = await store.create(randomBytes(32));
	check(
		`${name}: a second create adopts the stored value instead of replacing it`,
		second instanceof Uint8Array && Buffer.from(second).equals(written)
	);

	/* Conditional replace: two instances that both find an unusable secret must not both install one. */
	const replacement = randomBytes(32);
	const stale = randomBytes(32);
	await store.replace(stale, replacement);
	const afterStale = await store.read();
	check(
		`${name}: replace against a value nobody observed does not take effect`,
		afterStale instanceof Uint8Array && Buffer.from(afterStale).equals(written)
	);

	const afterReal = await store.replace(await store.read(), replacement);
	check(
		`${name}: replace against the observed value does take effect`,
		afterReal instanceof Uint8Array &&
			Buffer.from(afterReal).equals(replacement)
	);
}

/* ---- 2. documents are jsonb objects, not jsonb strings -------------------------------------- */

const shapes = await handle<{ kind: string; held: number }[]>`
	SELECT jsonb_typeof(doc) AS kind, count(*)::int AS held
	FROM ${handle(STORE_AREAS.userBuckets)} GROUP BY 1
`;
check(
	'stored documents are jsonb objects',
	shapes.length > 0 && shapes.every((r) => r.kind === 'object'),
	shapes.map((r) => `${r.kind}×${r.held}`).join(', ')
);

/* The consequence, checked directly rather than inferred: a predicate that reaches inside the
 * document has to match. This is what the double-encoding defect broke while every round trip
 * still looked perfect. */
const byName = await handle`
	SELECT id FROM ${handle(STORE_AREAS.userBuckets)} WHERE doc->>'name' = 'Administrators'
`;
check('a predicate inside the document matches', byName.length === 1);

/*
 * The same defect inside one field. `repairReservedSlug` wrote `${JSON.stringify(slug)}::jsonb`, which Bun
 * JSON-encodes again, so a reserved bucket provisioned before addresses existed got its slug with the quotes
 * in it and `findBySlug` lost it. Checked on a copy of a seeded bucket with its address removed: repaired
 * from nothing, and repaired from the damaged value the old write left.
 */
const repairId = `fidelity-slug-${Date.now()}`;
await handle`
	INSERT INTO ${handle(STORE_AREAS.userBuckets)} (id, doc)
	SELECT ${repairId}, (doc - 'slug' - 'host') || ${{ _id: repairId }}
	FROM ${handle(STORE_AREAS.userBuckets)} ORDER BY id LIMIT 1
`;
const bucketStore = new UserBucketStore();
await bucketStore.repairReservedSlug(repairId, repairId);
check(
	'a repaired slug is stored as the slug, and found by it',
	(await bucketStore.findBySlug(repairId))?._id === repairId
);
await handle`
	UPDATE ${handle(STORE_AREAS.userBuckets)}
	SET doc = jsonb_set(doc, '{slug}', to_jsonb(${JSON.stringify(repairId)}::text))
	WHERE id = ${repairId}
`;
await bucketStore.repairReservedSlug(repairId, repairId);
check(
	'a slug the old repair double-encoded is repaired on the next run',
	(await bucketStore.findBySlug(repairId))?._id === repairId
);
await bucketStore.destroy(repairId);

/* ---- 3. dates survive the round trip as dates ----------------------------------------------- */

const users = new UserStore('redfox');
const created = await users.create(
	`fidelity-${Date.now()}@example.com`,
	'not-a-real-hash'
);
const reread = await users.find(created._id);
check(
	'a stored Date reads back as a Date, not a string',
	reread?.createdAt instanceof Date,
	`got ${typeof reread?.createdAt}`
);

/* ---- 4. uniqueness is enforced by the datastore, under concurrency --------------------------- */

const clash = `clash-${Date.now()}@example.com`;
const both = await Promise.allSettled([
	users.create(clash, 'a'),
	users.create(clash, 'b')
]);
check(
	'two simultaneous registrations of one address: exactly one wins',
	both.filter((r) => r.status === 'fulfilled').length === 1,
	both.map((r) => r.status).join(', ')
);

/* The same property one level up, on a different key: a resource identifier is unique within its
 * namespace because the two joined are the primary key, not because a route remembered to look first. */
const resources = new ProtectedResourceStore();
const identifier = `https://fidelity.invalid/api/${Date.now()}`;
const declaredTwice = await Promise.allSettled([
	resources.create({
		namespace: '@root',
		identifier,
		bucketId: 'fidelity',
		name: 'first',
		scopes: ['read']
	}),
	resources.create({
		namespace: '@root',
		identifier,
		bucketId: 'fidelity',
		name: 'second',
		scopes: ['read']
	})
]);
check(
	'two simultaneous declarations of one identifier in one namespace: exactly one wins',
	declaredTwice.filter((r) => r.status === 'fulfilled').length === 1,
	declaredTwice.map((r) => r.status).join(', ')
);

/* Single use, which the hermetic suite cannot show: the in-memory store answers within one turn of the
 * event loop, so the window between a read and a write that let a code be redeemed twice never opens
 * there. Here it is a real round-trip, and exactly one caller may win. */
const codeId = `fidelity-code-${Date.now()}`;
await adapter('AuthorizationCode').upsert(
	codeId,
	{ consumed: false, exp: 9e9 },
	3600
);
const consumedBy = await Promise.all(
	Array.from({ length: 5 }, () => adapter('AuthorizationCode').consume(codeId))
);
check(
	'five simultaneous consumptions of one record: exactly one is told it consumed it',
	consumedBy.filter(Boolean).length === 1,
	consumedBy.join(', ')
);

const replayId = `fidelity-replay-${Date.now()}`;
const createdBy = await Promise.all(
	Array.from({ length: 5 }, () =>
		adapter('ReplayDetection').create(replayId, { iss: 'fidelity' }, 60)
	)
);
check(
	'five simultaneous creations of one identifier: exactly one stores it',
	createdBy.filter(Boolean).length === 1,
	createdBy.join(', ')
);

const counterId = `fidelity-counter-${Date.now()}`;
await adapter('LoginThrottle').upsert(
	counterId,
	{ failures: 0, windowStart: 0, step: 0, exp: 9e9 },
	3600
);
const counted = await Promise.all(
	Array.from({ length: 5 }, () =>
		adapter('LoginThrottle').increment(counterId, 'failures')
	)
);
check(
	'five simultaneous increments of one counter: each is answered its own value',
	[...counted].sort().join(',') === '1,2,3,4,5',
	counted.join(', ')
);

const staleId = `fidelity-stale-${Date.now()}`;
await adapter('ReplayDetection').upsert(staleId, { iss: 'fidelity' }, -1);
check(
	'an identifier held only by an expired, unreaped row can be created again',
	await adapter('ReplayDetection').create(staleId, { iss: 'fidelity' }, 60)
);

/* A bucket's first key is claimed under one fixed id, which is what leaves exactly one key when two
 * instances create it at the same moment. Two different candidate keys, one id. */
const bucketKeys = new BucketKeysStore();
const claimBucket = `fidelity-bucket-${Date.now()}`;
const { generateJWKS } = await import('../lib/helpers/jwks.js');
const {
	keys: [material]
} = await generateJWKS('RS256');
const candidate = (kid: string) => ({
	_id: `${claimBucket} #initial`,
	bucketId: claimBucket,
	kid,
	jwk: { ...material, kid },
	alg: 'RS256',
	use: 'sig' as const,
	state: 'signing' as const,
	createdAt: new Date(),
	stateChangedAt: new Date()
});
const claimedBy = await Promise.all(
	['first', 'second', 'third'].map((kid) =>
		bucketKeys.createIfAbsent(candidate(`${claimBucket}-${kid}`))
	)
);
check(
	'three simultaneous first keys for one bucket: exactly one is stored',
	claimedBy.filter(Boolean).length === 1 &&
		(await bucketKeys.listByBucket(claimBucket)).length === 1,
	claimedBy.join(', ')
);

/* A bucket's declarations move all or none. The target already declares one of the two, so the move
 * is refused and both stay where they were — in one transaction here, which the hermetic store can
 * only imitate. */
const moveBucket = `fidelity-move-${Date.now()}`;
const moveFrom = `${moveBucket}-from`;
const moveTo = `${moveBucket}-to`;
for (const suffix of ['a', 'b']) {
	await resources.create({
		namespace: moveFrom,
		identifier: `https://move.invalid/${suffix}`,
		bucketId: moveBucket,
		name: suffix,
		scopes: ['read']
	});
}
await resources.create({
	namespace: moveTo,
	identifier: 'https://move.invalid/b',
	bucketId: 'someone-else',
	name: 'taken',
	scopes: ['read']
});
const refusedMove = await resources.moveBucketNamespace(
	moveBucket,
	moveFrom,
	moveTo
);
check(
	'a move into a namespace already declaring one identifier moves nothing',
	'conflicts' in refusedMove &&
		(await resources.find(moveFrom, 'https://move.invalid/a')) !== null &&
		(await resources.find(moveTo, 'https://move.invalid/a')) === null,
	JSON.stringify(refusedMove)
);

/* The first declared migration, applied twice to a legacy record: re-keyed once, then left alone. */
const { LEGACY_PROJECTS_AREA, MIGRATIONS } =
	await import('../lib/consts/migrations.js');
/* Gone from the inventory (specs/099), so provisioning no longer makes it; the migrations still read it. */
await handle`
	CREATE TABLE IF NOT EXISTS ${handle(LEGACY_PROJECTS_AREA)} (
		id TEXT PRIMARY KEY, doc JSONB NOT NULL, expires_at TIMESTAMPTZ
	)
`;
const namespacing = MIGRATIONS.find((m) =>
	m.id.endsWith('protected-resources-namespaced')
);
const legacyBucket = `fidelity-legacy-bucket-${Date.now()}`;
const legacyProject = `fidelity-legacy-project-${Date.now()}`;
const legacyIdentifier = `https://legacy.invalid/${Date.now()}`;
await handle`
	INSERT INTO ${handle(STORE_AREAS.userBuckets)} (id, doc, expires_at)
	VALUES (${legacyBucket}, ${{ _id: legacyBucket, name: 'legacy', slug: `legacy${Date.now()}` }}, NULL)
`;
await handle`
	INSERT INTO ${handle(LEGACY_PROJECTS_AREA)} (id, doc, expires_at)
	VALUES (${legacyProject}, ${{ _id: legacyProject, bucketId: legacyBucket }}, NULL)
`;
await handle`
	INSERT INTO ${handle(STORE_AREAS.protectedResources)} (id, doc, expires_at)
	VALUES (${legacyIdentifier}, ${{
		_id: legacyIdentifier,
		projectId: legacyProject,
		name: 'legacy',
		scopes: ['read'],
		tokenFormat: 'jwt',
		accessTokenTTL: 900,
		trailingSlashSignificant: false,
		createdAt: new Date(),
		updatedAt: new Date()
	}}, NULL)
`;
if (namespacing && !('noop' in namespacing.postgres)) {
	await namespacing.postgres.apply(handle);
	await namespacing.postgres.apply(handle);
}
/* Read raw: until the 2026-10-16 migration the re-keyed record still names its project, not its bucket. */
const [rekeyedRow]: ({ doc: { identifier?: string } } | undefined)[] =
	await handle`
	SELECT doc FROM ${handle(STORE_AREAS.protectedResources)} WHERE id = ${`${legacyBucket} ${legacyIdentifier}`}
`;
const rekeyed = rekeyedRow?.doc;
const leftovers: unknown[] = await handle`
	SELECT id FROM ${handle(STORE_AREAS.protectedResources)} WHERE doc->>'projectId' = ${legacyProject}
`;
check(
	'the namespacing migration re-keys a legacy declaration once, applied twice',
	rekeyed?.identifier === legacyIdentifier && leftovers.length === 1,
	`${leftovers.length} row(s) for the project`
);

/*
 * Every project names a bucket (specs/098): a project stored with a JSON null bucket, and one written before
 * the field existed, both come out on the Default bucket; one that named a bucket is left alone; and the
 * second application selects nothing.
 */
const requireBucket = MIGRATIONS.find((m) =>
	m.id.endsWith('projects-require-bucket')
);
const unboundStamp = Date.now();
const unbound = {
	nulled: `fidelity-null-bucket-${unboundStamp}`,
	absent: `fidelity-absent-bucket-${unboundStamp}`,
	bound: `fidelity-bound-bucket-${unboundStamp}`
};
for (const [id, doc] of [
	[
		unbound.nulled,
		{ _id: unbound.nulled, slug: unbound.nulled, bucketId: null }
	],
	[unbound.absent, { _id: unbound.absent, slug: unbound.absent }],
	[
		unbound.bound,
		{ _id: unbound.bound, slug: unbound.bound, bucketId: legacyBucket }
	]
] as const) {
	await handle`
		INSERT INTO ${handle(LEGACY_PROJECTS_AREA)} (id, doc, expires_at)
		VALUES (${id}, ${doc}, NULL)
	`;
}
let secondRun: unknown = null;
if (requireBucket && !('noop' in requireBucket.postgres)) {
	await requireBucket.postgres.apply(handle);
	secondRun = await requireBucket.postgres.apply(handle);
}
const bucketsAfter: unknown[] = [];
for (const id of Object.values(unbound)) {
	const [row]: ({ bucket: unknown } | undefined)[] = await handle`
		SELECT doc->>'bucketId' AS bucket FROM ${handle(LEGACY_PROJECTS_AREA)} WHERE id = ${id}
	`;
	bucketsAfter.push(row?.bucket);
}
check(
	'the bucket migration gives a null and an absent bucket the Default bucket, leaves a named one, and does nothing twice',
	JSON.stringify(bucketsAfter) ===
		JSON.stringify(['redfox', 'redfox', legacyBucket]) &&
		JSON.stringify(secondRun) ===
			JSON.stringify(['projects given the default bucket: 0']),
	`${JSON.stringify(bucketsAfter)}; second run ${JSON.stringify(secondRun)}`
);

/* The bucket becomes the only container (specs/099). */
await verifyProjectRemoval(
	{
		insertProject: async (doc) => {
			await handle`
				INSERT INTO ${handle(LEGACY_PROJECTS_AREA)} (id, doc, expires_at)
				VALUES (${String(doc._id)}, ${doc}, NULL)
			`;
		},
		insertClient: async (id, payload) => {
			await handle`
				INSERT INTO ${handle('Client')} (id, payload, expires_at)
				VALUES (${id}, ${payload}, NULL)
			`;
		},
		readClient: async (id) => {
			const [row]: ({ payload: Record<string, unknown> } | undefined)[] =
				await handle`SELECT payload FROM ${handle('Client')} WHERE id = ${id}`;
			return row?.payload ?? null;
		},
		insertResource: async (doc) => {
			await handle`
				INSERT INTO ${handle(STORE_AREAS.protectedResources)} (id, doc, expires_at)
				VALUES (${String(doc._id)}, ${doc}, NULL)
			`;
		},
		readResource: async (id) => {
			const [row]: ({ doc: Record<string, unknown> } | undefined)[] =
				await handle`SELECT doc FROM ${handle(STORE_AREAS.protectedResources)} WHERE id = ${id}`;
			return row?.doc ?? null;
		},
		apply: async () => {
			const removal = MIGRATIONS.find((m) => m.id.endsWith('remove-projects'));
			if (!removal || 'noop' in removal.postgres) return null;
			return removal.postgres.apply(handle);
		}
	},
	String(Date.now()),
	check
);

/* The reserved hostnames setting moves to the key that names projects (specs/100). */
await verifyReservedHostnamesKey(
	{
		insertSettings: async (id, config) => {
			await handle`
				INSERT INTO ${handle(STORE_AREAS.serviceConfig)} (id, doc, expires_at)
				VALUES (${id}, ${config}, NULL)
			`;
		},
		readSettings: async (id) => {
			const [row]: ({ doc: Record<string, unknown> } | undefined)[] =
				await handle`SELECT doc FROM ${handle(STORE_AREAS.serviceConfig)} WHERE id = ${id}`;
			return row?.doc ?? null;
		},
		removeSettings: async (id) => {
			await handle`DELETE FROM ${handle(STORE_AREAS.serviceConfig)} WHERE id = ${id}`;
		},
		apply: async () => {
			const move = MIGRATIONS.find((m) =>
				m.id.endsWith('projects-reserved-hostnames')
			);
			if (!move || 'noop' in move.postgres) return null;
			return move.postgres.apply(handle);
		}
	},
	String(Date.now()),
	check
);

/* How the server is reached replaces whether proxy headers are trusted (specs/115). */
{
	const { userAreaFor } = await import('../lib/consts/storage_inventory.js');
	const { ADMIN_BUCKET_ID } = await import('../lib/admin/consts.js');
	const settingsArea = handle(STORE_AREAS.serviceConfig);
	const admins = handle(userAreaFor(ADMIN_BUCKET_ID));
	const settingsId = '429643fc2242030b49d9df4f';
	const markerId = 'fidelity-client-address-admin';
	await verifyClientAddress(
		{
			writeSettings: async (config) => {
				if (config === null) {
					await handle`DELETE FROM ${settingsArea} WHERE id = ${settingsId}`;
					return;
				}
				await handle`
					INSERT INTO ${settingsArea} (id, doc, expires_at)
					VALUES (${settingsId}, ${config}, NULL)
					ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc
				`;
			},
			readSettings: async () => {
				const [row]: ({ doc: Record<string, unknown> } | undefined)[] =
					await handle`SELECT doc FROM ${settingsArea} WHERE id = ${settingsId}`;
				return row?.doc ?? null;
			},
			otherAdministratorsExist: async () =>
				(await handle`SELECT 1 FROM ${admins} WHERE id <> ${markerId} LIMIT 1`)
					.length > 0,
			addAdministrator: async () => {
				await handle`
					INSERT INTO ${admins} (id, doc, expires_at)
					VALUES (${markerId}, ${{ _id: markerId, email: `${markerId}@x.io` }}, NULL)
					ON CONFLICT (id) DO NOTHING
				`;
			},
			removeAdministrator: async () => {
				await handle`DELETE FROM ${admins} WHERE id = ${markerId}`;
			},
			apply: async () => {
				const step = MIGRATIONS.find((m) =>
					m.id.endsWith('client-address-source')
				);
				if (!step || 'noop' in step.postgres) return null;
				return step.postgres.apply(handle);
			}
		},
		check
	);
	await verifyAcrPhishingResistant(
		{
			writeSettings: async (config) => {
				if (config === null) {
					await handle`DELETE FROM ${settingsArea} WHERE id = ${settingsId}`;
					return;
				}
				await handle`
					INSERT INTO ${settingsArea} (id, doc, expires_at)
					VALUES (${settingsId}, ${config}, NULL)
					ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc
				`;
			},
			readSettings: async () => {
				const [row]: ({ doc: Record<string, unknown> } | undefined)[] =
					await handle`SELECT doc FROM ${settingsArea} WHERE id = ${settingsId}`;
				return row?.doc ?? null;
			},
			apply: async () => {
				const step = MIGRATIONS.find((m) =>
					m.id.endsWith('acr-phishing-resistant')
				);
				if (!step || 'noop' in step.postgres) return null;
				return step.postgres.apply(handle);
			}
		},
		check
	);
}
await verifyMailTallyRace(check);

{
	const { UserBucketStore: PlanBucketStore, PlanCatalogueStore } =
		await import('../lib/adapters/postgres/index.js');
	await verifyPlans(
		{
			buckets: new PlanBucketStore(),
			catalogue: new PlanCatalogueStore(),
			apply: async () => {
				const record = MIGRATIONS.find((m) =>
					m.id.endsWith('projects-record-plan')
				);
				if (!record || 'noop' in record.postgres) return null;
				return record.postgres.apply(handle);
			}
		},
		String(Date.now()),
		check
	);
}

{
	const { UserBucketStore: SignUpBucketStore } =
		await import('../lib/adapters/postgres/index.js');
	await verifyAdminSignUp(
		{
			buckets: new SignUpBucketStore(),
			apply: async () => {
				const signUp = MIGRATIONS.find((m) =>
					m.id.endsWith('admin-signup-requires-verification')
				);
				if (!signUp || 'noop' in signUp.postgres) return null;
				return signUp.postgres.apply(handle);
			}
		},
		check
	);
}

/*
 * The root keys migration, against legacy flat keys in a table that has no order: two RS256 keys and an
 * ES256 key. With no order to recover, the lowest kid of each algorithm signs;
 * applying the migration twice must change nothing.
 */
{
	const rootKeysMigration = MIGRATIONS.find((m) =>
		m.id.endsWith('root-keys-lifecycle')
	);
	const { LEGACY_ROOT_KEYS_AREA } = await import('../lib/consts/migrations.js');
	const { ROOT_KEY_OWNER } = await import('../lib/consts/key_owner.js');
	await handle`
		CREATE TABLE IF NOT EXISTS ${handle(LEGACY_ROOT_KEYS_AREA)} (
			id TEXT PRIMARY KEY, doc JSONB NOT NULL, expires_at TIMESTAMPTZ
		)
	`;
	// A scratch database kept between runs holds the keys an earlier provisioning or run left behind.
	await handle`DELETE FROM ${handle(LEGACY_ROOT_KEYS_AREA)}`;
	await handle`
		DELETE FROM ${handle(STORE_AREAS.bucketKeys)} WHERE doc->>'bucketId' = ${ROOT_KEY_OWNER}
	`;
	const legacyKeys = await Promise.all([
		generateJWKS('RS256'),
		generateJWKS('RS256'),
		generateJWKS('ES256')
	]).then((sets) => sets.map((set) => set.keys[0]));
	for (const key of legacyKeys) {
		await handle`
			INSERT INTO ${handle(LEGACY_ROOT_KEYS_AREA)} (id, doc, expires_at)
			VALUES (${key.kid}, ${key}, NULL)
		`;
	}
	if (rootKeysMigration && !('noop' in rootKeysMigration.postgres)) {
		await rootKeysMigration.postgres.apply(handle);
		await rootKeysMigration.postgres.apply(handle);
	}
	const migrated = await bucketKeys.listByBucket(ROOT_KEY_OWNER);
	const rsaKids = legacyKeys
		.filter((key) => key.alg === 'RS256')
		.map((key) => key.kid)
		.sort();
	const stateOf = (kid: string) =>
		migrated.find((key) => key.kid === kid)?.state;
	const [legacyLeft] = await handle<{ n: number }[]>`
		SELECT count(*)::int AS n FROM ${handle(LEGACY_ROOT_KEYS_AREA)}
	`;
	check(
		'the root keys migration makes the lowest kid of each algorithm sign, applied twice',
		stateOf(rsaKids[0]) === 'signing' &&
			stateOf(rsaKids[1]) === 'published' &&
			stateOf(legacyKeys[2].kid) === 'signing' &&
			legacyLeft.n === 0,
		migrated.map((key) => `${key.alg}:${key.state}`).join(', ')
	);
	await handle`DROP TABLE ${handle(LEGACY_ROOT_KEYS_AREA)}`;
}

/* The fixture rows go, so the provisioning checks below see only what provisioning made. */
await handle`DELETE FROM ${handle(STORE_AREAS.protectedResources)} WHERE id LIKE ${'%fidelity%'} OR doc->>'bucketId' LIKE ${'fidelity-%'}`;
await handle`DELETE FROM ${handle('Client')} WHERE id LIKE ${'fidelity-%'}`;
await handle`DROP TABLE ${handle(LEGACY_PROJECTS_AREA)}`;
await handle`DELETE FROM ${handle(STORE_AREAS.userBuckets)} WHERE id = ${legacyBucket}`;

/* ---- 5. the sweeper removes what expired, and nothing else ---------------------------------- */

await adapter('AccessToken').upsert('fidelity-expired', { exp: 1 }, -1);
await adapter('AccessToken').upsert('fidelity-live', { exp: 9e9 }, 3600);
await adapter('Client').upsert('fidelity-permanent', { clientId: 'x' });

const swept = await sweepOnce();
check(
	'the sweeper removes an expired record',
	(await adapter('AccessToken').find('fidelity-expired')) === undefined,
	`${swept} row(s) reclaimed`
);
check(
	'the sweeper leaves a live record alone',
	(await adapter('AccessToken').find('fidelity-live')) !== undefined
);
check(
	'the sweeper never touches an area declared permanent',
	(await adapter('Client').find('fidelity-permanent')) !== undefined
);

/* A row in a reaped area that carries no expiry at all. The partial index the sweep rides on is
 * `WHERE expires_at IS NOT NULL`, so this row is invisible to it — which is the intended answer, and
 * worth asserting rather than assuming, because the alternative (a sweep that reads NULL as "long
 * ago") deletes live records. */
const handleForNulls = sql();
await handleForNulls`
	INSERT INTO ${handleForNulls('AccessToken')} (id, payload, expires_at)
	VALUES ('fidelity-no-expiry', ${{ exp: 9e9 }}, NULL)
	ON CONFLICT (id) DO UPDATE SET payload = EXCLUDED.payload, expires_at = NULL
`;
await sweepOnce();
check(
	'the sweeper leaves a row with no expiry in a reaped area alone',
	(await adapter('AccessToken').find('fidelity-no-expiry')) !== undefined
);

/* ---- 6. the provisioned area set ------------------------------------------------------------ */

const missing: string[] = [];
for (const area of FIXED_AREAS) {
	if (!(await tableExists(handle, area.name))) missing.push(area.name);
}

/* Read the bucket list from the table rather than naming the two seeded ones, so a bucket this run
 * created is swept too — that is the case the section-7 sweep below was added for. */
const bucketRows: { id: string }[] =
	await handle`SELECT id FROM ${handle(STORE_AREAS.userBuckets)}`;
const runtimeAreas = bucketRows.map((row) => areaForBucket(row.id));

for (const area of runtimeAreas) {
	if (!(await tableExists(handle, area.name))) missing.push(area.name);
}
check('every declared area exists', missing.length === 0, missing.join(', '));

/*
 * A bucket created the way an administrator creates one — through the store the console calls, not
 * through the provisioning script. Its user table has to exist *and* be constrained at that moment:
 * a bucket added after deployment whose table carried no unique-email index is exactly the
 * registration race the constraint is there to make unwinnable.
 */
const buckets = new UserBucketStore();
const runtime = await buckets.create({
	name: `fidelity-${Date.now()}`,
	ownerGroupId: 'unassigned'
});
const runtimeArea = areaForBucket(runtime._id);
check(
	'a bucket created at runtime gets its area',
	await tableExists(handle, runtimeArea.name),
	runtimeArea.name
);

/*
 * The users search's prefix indexes (specs/082), built with text_pattern_ops so LIKE 'ada%' can use them
 * whatever the database collation. Named rather than inferred: an index the planner never chooses is a
 * sequential scan that only shows under load.
 */
const runtimeIndexes = new Set(
	(
		await handle<{ indexname: string }[]>`
			SELECT indexname FROM pg_indexes WHERE tablename = ${runtimeArea.name}
		`
	).map((row) => row.indexname)
);
const prefixIndexes = indexStatements(runtimeArea).filter((planned) =>
	planned.statement.includes('text_pattern_ops')
);
check(
	'a bucket created at runtime carries the search prefix indexes',
	prefixIndexes.length === 2 &&
		prefixIndexes.every((planned) => runtimeIndexes.has(planned.name)),
	[...runtimeIndexes].join(', ')
);

const runtimeUsers = new UserStore(runtime._id);
const shared = `runtime-${Date.now()}@example.com`;
const racing = await Promise.allSettled([
	runtimeUsers.create(shared, 'a'),
	runtimeUsers.create(shared, 'b')
]);
check(
	'and its constraint, applied at creation rather than at the next provisioning run',
	racing.filter((r) => r.status === 'fulfilled').length === 1,
	racing.map((r) => r.status).join(', ')
);

/*
 * A bucket's hostname is its address, so two buckets may not share one — and a handler cannot promise
 * that however carefully it looks first, because two operators assigning one name at the same moment
 * both read "free". This is the check the in-memory adapter can only simulate: it has no concurrency
 * to lose the race to, so a read-then-write there would pass forever and lose it here.
 */
const contested = `fidelity-${Date.now()}.example.test`;
const racingHosts = await Promise.allSettled([
	buckets.create({
		name: `host-a-${Date.now()}`,
		ownerGroupId: 'unassigned',
		host: contested
	}),
	buckets.create({
		name: `host-b-${Date.now()}`,
		ownerGroupId: 'unassigned',
		host: contested
	})
]);
check(
	'two buckets assigned one hostname at once: exactly one succeeds',
	racingHosts.filter((r) => r.status === 'fulfilled').length === 1,
	racingHosts.map((r) => r.status).join(', ')
);

/*
 * And the loser is refused as a taken value rather than as an internal fault, which is what lets the
 * admin route answer 409 instead of 500 on the race it cannot prevent.
 */
const loser = racingHosts.find((r) => r.status === 'rejected');
check(
	'and the loser is refused as a taken value, not as an internal fault',
	member(loser?.reason, 'name') === 'UniqueValueTaken',
	loser === undefined
		? 'nothing was rejected'
		: String(member(loser.reason, 'name'))
);

/* Buckets without a hostname must not collide with one another — the reason the index is sparse. */
const hostless = await Promise.allSettled([
	buckets.create({
		name: `hostless-a-${Date.now()}`,
		ownerGroupId: 'unassigned'
	}),
	buckets.create({
		name: `hostless-b-${Date.now()}`,
		ownerGroupId: 'unassigned'
	})
]);
check(
	'two buckets with no hostname do not collide, which is what sparse buys',
	hostless.every((r) => r.status === 'fulfilled'),
	hostless.map((r) => r.status).join(', ')
);

/*
 * Array parameters. Bun binds a bare JS array as text PostgreSQL cannot read as an array — "malformed
 * array literal" — so the two statements that pass one threw on every call: an account update (it
 * sends the keys it clears) and an audit read filtered by group. Found by a round trip through every
 * store against a real server; neither statement reaches the in-memory suite.
 *
 * The same update is where a nested date comes back: the stores' schema-driven reading revives dates
 * at any depth, where the per-store field lists it replaced stopped at the top level.
 */
const account = await runtimeUsers.create(
	`update-${Date.now()}@example.com`,
	'hash'
);
const linkedAt = new Date();
const linked = await runtimeUsers.update(account._id, {
	federated: [{ providerId: 'fidelity', sub: 'sub-1', linkedAt }]
});
check(
	'an account update is accepted, and its nested dates read back as Dates',
	linked?.federated?.[0]?.linkedAt instanceof Date &&
		linked.federated[0].linkedAt.getTime() === linkedAt.getTime()
);
const cleared = await runtimeUsers.update(account._id, {
	federated: undefined
});
check(
	'an update that clears a field removes it',
	cleared !== null && !('federated' in cleared)
);

await verifyEndUserIdentity(runtimeUsers, check);
await verifyEndUserSearch(runtimeUsers, check);
await verifyAddressChangeForgetsArrivals(buckets, runtime._id, check);
await verifySubdomainAddressing(buckets, check);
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

/* The index ending an administrator's sessions reads by (specs/083), as provisioned from the inventory. */
const sessionArea = areaNamed(STORE_AREAS.adminSession);
const sessionIndexes = new Set(
	(
		await handle<{ indexname: string }[]>`
			SELECT indexname FROM pg_indexes WHERE tablename = ${sessionArea.name}
		`
	).map((row) => row.indexname)
);
const byUser = indexStatements(sessionArea).filter((planned) =>
	planned.statement.includes("'userId'")
);
check(
	'console sessions are indexed by the administrator they belong to',
	byUser.length === 1 &&
		byUser.every((planned) => sessionIndexes.has(planned.name)),
	[...sessionIndexes].join(', ')
);
await verifyAdminSessionsByUser(new AdminSessionStore(), check);

/*
 * Roles to groups (specs/071), against legacy records as a release before it wrote them. The bucket is made
 * through the store so its user area exists with today's indexes, then given the roles an older release
 * stored; applied twice, the second application must change nothing.
 */
{
	const rolesMigration = MIGRATIONS.find((m) =>
		m.id.endsWith('roles-to-groups')
	);
	const rolesBucket = await new UserBucketStore().create({
		name: `roles-${Date.now()}`,
		ownerGroupId: 'unassigned'
	});
	await handle`
		UPDATE ${handle(STORE_AREAS.userBuckets)} SET doc = doc || ${{ roles: ['editor', 'viewer'] }}
		WHERE id = ${rolesBucket._id}
	`;
	for (const [id, roles] of [
		['u1', ['editor']],
		['u2', ['Editor', 'viewer']],
		['u3', ['auditor', '  ']]
	] as const) {
		await handle`
			INSERT INTO ${handle(`user_${rolesBucket._id}`)} (id, doc, expires_at)
			VALUES (${id}, ${{ _id: id, email: `${id}@x.io`, roles }}, NULL)
		`;
	}
	const stamp = Date.now();
	/* The administrators' area exists on a provisioned instance; made here when this database has none yet. */
	const { provisionUserArea } =
		await import('../lib/adapters/postgres/provision.js');
	await provisionUserArea(handle, 'admin');
	for (const [id, active, roles] of [
		[`root-${stamp}`, true, ['super_admin', 'project_admin']],
		[`retired-${stamp}`, false, ['super_admin']],
		[`pa-${stamp}`, true, ['project_admin']]
	] as const) {
		await handle`
			INSERT INTO ${handle('user_admin')} (id, doc, expires_at)
			VALUES (${id}, ${{ _id: id, email: `${id}@x.io`, active, roles }}, NULL)
		`;
	}
	const snapshot = async () =>
		JSON.stringify({
			groups: (
				await handle<
					{ n: number }[]
				>`SELECT count(*)::int AS n FROM ${handle(STORE_AREAS.bucketGroups)} WHERE doc->>'bucketId' = ${rolesBucket._id}`
			).at(0)?.n,
			memberships: (
				await handle<
					{ n: number }[]
				>`SELECT count(*)::int AS n FROM ${handle(STORE_AREAS.bucketGroupMembers)} WHERE doc->>'bucketId' = ${rolesBucket._id}`
			).at(0)?.n
		});
	let report: readonly string[] = [];
	let afterFirst = '';
	if (rolesMigration && !('noop' in rolesMigration.postgres)) {
		const lines = await rolesMigration.postgres.apply(handle);
		report = Array.isArray(lines) ? lines.map(String) : [];
		afterFirst = await snapshot();
		await rolesMigration.postgres.apply(handle);
	}
	const groupStore = new BucketGroupStore();
	const migrated = (
		await groupStore.query(
			{ bucketId: rolesBucket._id },
			{ startIndex: 1, count: 100 }
		)
	).groups;
	const membersByName: Record<string, string[]> = {};
	for (const group of migrated.sort((a, b) =>
		a.displayName < b.displayName ? -1 : 1
	)) {
		membersByName[group.displayName] = await groupStore.memberIds(group._id);
	}
	check(
		'every declared and held role becomes a group with exactly its holders',
		JSON.stringify(membersByName) ===
			JSON.stringify({ auditor: ['u3'], editor: ['u1', 'u2'], viewer: ['u2'] }),
		JSON.stringify(membersByName)
	);
	const superRow = (
		await handle<{ doc: { members?: { userId: string }[] } | null }[]>`
		SELECT doc FROM ${handle(STORE_AREAS.groups)} WHERE id = 'super-administrators'
	`
	).at(0);
	const superMembers = (superRow?.doc?.members ?? []).map((m) => m.userId);
	check(
		'every super_admin holder, active or not, and nobody else, is a member of Super administrators',
		superMembers.includes(`root-${stamp}`) &&
			superMembers.includes(`retired-${stamp}`) &&
			!superMembers.includes(`pa-${stamp}`),
		superMembers.join(', ')
	);
	check(
		'the roles migration applied twice changes nothing the second time',
		(await snapshot()) === afterFirst,
		afterFirst
	);
	for (const line of report) console.log(`       ${line}`);
	for (const line of await verifyBucketGroups(groupStore, check)) {
		console.log(`       ${line}`);
	}
}

/* Monthly and daily active users per bucket (specs/076). */
await verifyActivity(
	new ActivityStore(),
	async (markId) => {
		await sweepOnce();
		const rows = await handle`
			SELECT id FROM ${handle(STORE_AREAS.activityMarks)} WHERE id = ${markId}
		`;
		return rows.length === 0;
	},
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
	const { KeyringStateStore, SealingStore, SmtpSettingsStore, SqlAdapter } =
		await import('../lib/adapters/postgres/index.js');
	await verifySealing(
		{
			sealing: new SealingStore(),
			keyring: () => new KeyringStateStore(),
			buckets: new UserBucketStore(),
			users: (bucketId) => new UserStore(bucketId),
			keys: new BucketKeysStore(),
			smtp: new SmtpSettingsStore(),
			secret: (name) => new SingletonSecretStore(name),
			model: (name) => new SqlAdapter(name),
			forget: async (documentName) => {
				await handle`
					DELETE FROM ${handle(STORE_AREAS.serviceConfig)}
					WHERE id = ${secretIdOf(documentName)}
				`;
			}
		},
		check
	);
}

/* Connected services and accounts (specs/117): rows by derived id, scoped reads and deletions, the pass's writes. */
{
	const { ConnectedAccountStore, SealingStore } =
		await import('../lib/adapters/postgres/index.js');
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
			const now = new Date();
			await handle`
				INSERT INTO ${handle(STORE_AREAS.groups)} (id, doc, expires_at)
				VALUES (${groupId}, ${{
					_id: groupId,
					name: 'owner@x.io',
					kind: 'personal',
					members: [
						{ userId: 'owner', role: 'owner' },
						{ userId: 'colleague', role: 'owner' },
						{ userId: 'viewer', role: 'member' }
					],
					createdAt: now,
					updatedAt: now
				}}, NULL)
			`;
		},
		async () =>
			repair && !('noop' in repair.postgres)
				? repair.postgres.apply(handle)
				: undefined,
		check
	);
}

const audit = new AdminAuditStore();
const auditGroup = `fidelity-group-${Date.now()}`;
await audit.record({
	actorId: account._id,
	actorEmail: account.email,
	action: 'fidelity.check',
	targetType: 'group',
	targetId: auditGroup,
	ownerGroupId: auditGroup
});
const scoped = await audit.list({ ownerGroupIds: [auditGroup] });
check(
	"an audit read filtered by group finds that group's entries",
	scoped.entries.length === 1 && scoped.entries[0]?.action === 'fidelity.check',
	`${scoped.entries.length} entries`
);
const nobody = await audit.list({ ownerGroupIds: [] });
check(
	'and an empty group list selects nothing, as the memory adapter does',
	nobody.entries.length === 0,
	`${nobody.entries.length} entries`
);

/*
 * Two driver behaviours the plan named as risks (research D1). `timestamptz` must come back as a
 * Date in its own right, and `int8` comes back as a *string* — deliberately, since a 64-bit integer
 * does not fit a JavaScript number. Both are checked against the driver rather than trusted, because
 * a change in either would surface as a wrong value somewhere far from here.
 */
const [types] = await handle`
	SELECT now() AS moment, (2 ^ 62)::int8 AS big, count(*)::int AS counted
	FROM ${handle(STORE_AREAS.userBuckets)}
`;
check(
	'timestamptz reads back as a Date',
	(types as { moment: unknown }).moment instanceof Date
);
check(
	'int8 reads back as a string, so 64-bit values survive',
	typeof (types as { big: unknown }).big === 'string',
	`got ${typeof (types as { big: unknown }).big}`
);
check(
	'and an int4 count reads back as a number, which is why counts are cast',
	typeof (types as { counted: unknown }).counted === 'number'
);

/*
 * Provisioning is idempotent, checked by running the real script rather than by re-calling the
 * function it happens to use: the claim operators rely on is about `bun run db:setup:pg`, including
 * its seeding and its migration baseline, not about one helper inside it.
 */
const reprovisionEnv = await childEnv(url);
const reprovision = Bun.spawn(
	['bun', '--env-file', reprovisionEnv.file, 'database/postgres.ts'],
	{ env: reprovisionEnv.env, stdout: 'pipe', stderr: 'pipe' }
);
const reprovisionStatus = await reprovision.exited;
const reprovisionOut = await new Response(reprovision.stdout).text();
check(
	'a second provisioning run reports no work and exits clean',
	reprovisionStatus === 0 &&
		/0 area\(s\) created, 0 index\(es\) created/.test(reprovisionOut),
	reprovisionOut.trim().split('\n').at(-1) ?? ''
);

/* ---- 7. no row anywhere holds a jsonb string ------------------------------------------------ */

/*
 * The whole-database sweep, and the reason it exists rather than the spot check above.
 *
 * Section 2 asks whether the rows *provisioning* wrote are jsonb objects, which is where the defect
 * was first seen. That is not the same question as "does every write site in this codebase pass an
 * object", and the difference is not academic: re-introducing the bug in `userBucketStore.create`
 * was invisible to section 2, because the row it writes is created later in this file than the check
 * that would have caught it. A check whose coverage depends on statement order is a check that will
 * be wrong again.
 *
 * So this runs last, over every table the run has touched, and asks the question of all of them at
 * once. It is the check that actually holds the contract `lib/adapters/postgres/json.ts` describes.
 */
const stringy: string[] = [];
for (const area of [...FIXED_AREAS, ...runtimeAreas]) {
	if (!(await tableExists(handle, area.name))) continue;

	const column = columnFor(area);
	const [bad] = await handle`
		SELECT count(*)::int AS held FROM ${handle(area.name)}
		WHERE ${handle(column)} IS NOT NULL AND jsonb_typeof(${handle(column)}) <> 'object'
	`;
	const held = (bad as { held: number }).held;
	if (held > 0) stringy.push(`${area.name}×${held}`);
}
check(
	'every document column in every area holds an object, not a jsonb string',
	stringy.length === 0,
	stringy.join(', ')
);

/* ---- 8. the declared divergences, observed against a real database ------------------------- */

/*
 * What makes the register a gate rather than a document: each entry that claims something about
 * this backend is checked against what the backend actually does, so an entry that stops being true
 * fails here instead of quietly misleading the next reader.
 *
 * The register's own well-formedness — unique ids, a reason and an observable in words — needs no
 * database and lives in `test/storage_contract/divergence_register.spec.ts`, where it runs on every
 * commit rather than only when somebody points this script at PostgreSQL.
 */

function declared(id: string): boolean {
	return STORAGE_DIVERGENCES.some((d) => d.id === id);
}

/*
 * Deliberately does what production never does: `Client` is `reaped: null` and receives no ttl from
 * any call site, which is the invariant `test/storage_contract/ttl_pairing.spec.ts` holds and the
 * reason the difference below is unobservable. Reproducing the case by hand is the only way to see
 * what it would do, and a scratch database is the only place it is allowed.
 */
const untimed = 'fidelity-untimed';
await adapter('Client').upsert(untimed, { clientId: untimed }, 3600);
await adapter('Client').upsert(untimed, { clientId: untimed });
const afterUntimed = (
	await handle<{ expires_at: Date | null }[]>`
	SELECT expires_at FROM ${handle('Client')} WHERE id = ${untimed}
`
).at(0);
check(
	"'stale-expiry-on-untimed-upsert' still describes what this backend does",
	declared('stale-expiry-on-untimed-upsert') &&
		afterUntimed?.expires_at === null,
	`expires_at ${String(afterUntimed?.expires_at)}`
);

let refusedWrite = false;
try {
	await handle`INSERT INTO ${handle('fidelityNoSuchArea')} (id) VALUES ('x')`;
} catch {
	refusedWrite = true;
}
check(
	"'unprovisioned-area-on-first-write' still describes what this backend does",
	declared('unprovisioned-area-on-first-write') && refusedWrite
);

/* Spec 148: verification-only public keys, atomic user create with federated + totp, duplicate _id, password CAS. */
{
	const migStamp = Date.now();
	const migBucket = `fidelity-mig-${migStamp}`;
	const migExpires = new Date(Date.now() + 86_400_000);
	const {
		keys: [migMaterial]
	} = await generateJWKS('RS256');
	const migPubChecked = verifyPublicJWK(
		toPublicJwk({
			...migMaterial,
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

	const migUserId = `mig-user-${migStamp}`;
	const migEmail = `mig-${migStamp}@fidelity.invalid`;
	const createdUser = await runtimeUsers.create(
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
		await runtimeUsers.create(
			`mig-dup-${migStamp}@fidelity.invalid`,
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

	const swappedOk = await runtimeUsers.compareAndSwapPassword(
		migUserId,
		'old-hash',
		'new-hash'
	);
	const swappedStale = await runtimeUsers.compareAndSwapPassword(
		migUserId,
		'old-hash',
		'stale-overwrite'
	);
	check(
		'UserStore.compareAndSwapPassword swaps only when expectedHash matches',
		swappedOk &&
			!swappedStale &&
			(await runtimeUsers.find(migUserId))?.password === 'new-hash'
	);
}

/* ---- 9. a server whose datastore is unreachable does not start ------------------------------ */

/*
 * The other half of the probe pair, and the half a script can actually assert.
 *
 * A lazily connecting handle is what keeps the module graph clean (research D1), and it is also what
 * would let this server come up happily against a dead PostgreSQL and start answering — the failure
 * an eagerly connecting MongoDB never had. The startup gate closes that, and this is the check that
 * it stays closed: boot the app with the connection string pointed at a port nothing listens on, and
 * the process must die rather than serve.
 *
 * The complementary case — stopping the datastore *under* a running server and watching liveness hold
 * at 200 while readiness turns 503 and recovers unaided — needs control of the database process, so
 * it stays a hand-run step in the quickstart rather than being faked here.
 */

const dead = new URL(url);
dead.hostname = '127.0.0.1';
dead.port = '1';

const bootEnv = await childEnv(dead.toString());
const boot = Bun.spawn(
	['bun', '--env-file', bootEnv.file, '-e', "await import('./lib/index.ts')"],
	{ env: bootEnv.env, stdout: 'pipe', stderr: 'pipe' }
);

const bootTimeout = setTimeout(() => boot.kill(), 60_000);
const bootStatus = await boot.exited;
clearTimeout(bootTimeout);
const bootOutput = await new Response(boot.stderr).text();

check(
	'a server whose datastore is unreachable refuses to start',
	bootStatus !== 0,
	`exit ${bootStatus}`
);
check(
	'and says which datastore it could not reach',
	/*
	 * Naming the datastore is necessary and nowhere near sufficient, and this assertion learned that
	 * the hard way: it passed against the two-connection-strings refusal, whose text also says
	 * PostgreSQL. It has to be a *connection* failure — the child tried to reach the database and
	 * could not, rather than being turned away before it looked.
	 */
	!/both/i.test(bootOutput) &&
		/PostgresError|ERR_POSTGRES_CONNECTION_REFUSED/.test(bootOutput),
	/* The first line that is a message rather than a frame of the code that raised it. */
	bootOutput
		.split('\n')
		.map((line) => line.trim())
		.filter((line) => !/^[0-9]+ \|/.test(line))
		.find((line) => /^[A-Za-z]*Error|^error:/.test(line)) ??
		bootOutput.slice(0, 120)
);

console.log(
	`\n${failures === 0 ? 'all fidelity checks passed' : `${failures} check(s) FAILED`}`
);

for (const file of childFiles) await unlink(file).catch(() => undefined);

await close();
process.exit(failures === 0 ? 0 : 1);
