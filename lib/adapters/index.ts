import {
	MemoryAdapter,
	UserStore as MemoryUser,
	GroupStore as MemoryGroupStore,
	GroupInvitationStore as MemoryGroupInvitationStore,
	ProtectedResourceStore as MemoryProtectedResourceStore,
	ProvisioningConnectionStore as MemoryProvisioningConnectionStore,
	ProvisioningRefusalStore as MemoryProvisioningRefusalStore,
	PersonActivityStore as MemoryPersonActivityStore,
	OutsideAuthorizationServerStore as MemoryOutsideAuthorizationServerStore,
	BehindProxyAppStore as MemoryBehindProxyAppStore,
	ConnectedAccountStore as MemoryConnectedAccountStore,
	PasskeyStore as MemoryPasskeyStore,
	BucketGroupStore as MemoryBucketGroupStore,
	ContainerOwnershipStore as MemoryContainerOwnershipStore,
	ActivityStore as MemoryActivityStore,
	BucketKeysStore as MemoryBucketKeysStore,
	McpClientPermissionStore as MemoryMcpClientPermissionStore,
	McpBlockedAttemptStore as MemoryMcpBlockedAttemptStore,
	MigrationJobStore as MemoryMigrationJobStore,
	UserBucketStore as MemoryUserBucketStore,
	AdminSessionStore as MemoryAdminSessionStore,
	AdminAuditStore as MemoryAdminAuditStore,
	ErrorStore as MemoryErrorStore,
	McpConfirmationStore as MemoryMcpConfirmationStore,
	SmtpSettingsStore as MemorySmtpSettingsStore,
	PlanCatalogueStore as MemoryPlanCatalogueStore,
	SingletonSecretStore as MemorySingletonSecretStore,
	SchemaMigrationStore as MemorySchemaMigrationStore,
	MigrationLeaseStore as MemoryMigrationLeaseStore,
	TelemetryStateStore as MemoryTelemetryStateStore,
	KeyringStateStore as MemoryKeyringStateStore,
	SealingStore as MemorySealingStore,
	configStore as memoryConfig
} from './memory/index.js';
import type {
	ActivityStoreConstructor,
	ActivityStoreInstance,
	AdapterConfigStore,
	AdminAuditStoreConstructor,
	AdminAuditStoreInstance,
	ErrorStoreConstructor,
	ErrorStoreInstance,
	GroupStoreConstructor,
	GroupStoreInstance,
	GroupInvitationStoreConstructor,
	GroupInvitationStoreInstance,
	AdminSessionStoreConstructor,
	AdminSessionStoreInstance,
	McpConfirmationStoreConstructor,
	McpConfirmationStoreInstance,
	ModelAdapter,
	ModelAdapterConstructor,
	ProtectedResourceStoreConstructor,
	ProvisioningConnectionStoreConstructor,
	ProvisioningConnectionStoreInstance,
	ProvisioningRefusalStoreConstructor,
	ProvisioningRefusalStoreInstance,
	PersonActivityStoreConstructor,
	PersonActivityStoreInstance,
	OutsideAuthorizationServerStoreConstructor,
	OutsideAuthorizationServerStoreInstance,
	BehindProxyAppStoreConstructor,
	BehindProxyAppStoreInstance,
	ConnectedAccountStoreConstructor,
	ConnectedAccountStoreInstance,
	PasskeyStoreConstructor,
	PasskeyStoreInstance,
	BucketGroupStoreConstructor,
	BucketGroupStoreInstance,
	ContainerOwnershipStoreConstructor,
	ContainerOwnershipStoreInstance,
	BucketKeysStoreConstructor,
	BucketKeysStoreInstance,
	ProtectedResourceStoreInstance,
	McpClientPermissionStoreConstructor,
	McpClientPermissionStoreInstance,
	McpBlockedAttemptStoreConstructor,
	McpBlockedAttemptStoreInstance,
	MigrationJobStoreConstructor,
	MigrationJobStoreInstance,
	MigrationLeaseStoreConstructor,
	MigrationLeaseStoreInstance,
	SchemaMigrationStoreConstructor,
	SchemaMigrationStoreInstance,
	SecretStoreConstructor,
	SecretStoreInstance,
	TelemetryStateStoreConstructor,
	TelemetryStateStoreInstance,
	SmtpSettingsStoreConstructor,
	SmtpSettingsStoreInstance,
	PlanCatalogueStoreConstructor,
	PlanCatalogueStoreInstance,
	UserBucketStoreConstructor,
	UserBucketStoreInstance,
	UserStoreConstructor,
	UserStoreInstance,
	KeyringStateStoreConstructor,
	KeyringStateStoreInstance,
	SealingStoreInstance
} from './types.js';
import {
	sealedBucketKeysStore,
	sealedBucketStore,
	sealedClientAdapter,
	sealedConnectedAccountStore,
	sealedFederationStateAdapter,
	sealedMigrationJobStore,
	sealedSecretStore,
	sealedSmtpSettingsStore,
	sealedTotpEnrollmentAdapter,
	sealedUserStore
} from '../sealing/decorators.js';
import {
	resetKeyringCheckForTests,
	useKeyringStateStore
} from '../sealing/startup.js';
import type { SingletonSecretKind } from '../consts/sealed_fields.js';
import { selectBackend } from './selectBackend.js';
import type { Static, TObject } from '@sinclair/typebox';
import { documentOf } from './documents.js';
import { withDeadline } from '../helpers/deadline.js';

let Adapter: ModelAdapterConstructor = MemoryAdapter;
let UserStore: UserStoreConstructor = MemoryUser;
let GroupStoreClass: GroupStoreConstructor = MemoryGroupStore;
let GroupInvitationStoreClass: GroupInvitationStoreConstructor =
	MemoryGroupInvitationStore;
let ProtectedResourceStoreClass: ProtectedResourceStoreConstructor =
	MemoryProtectedResourceStore;
let ProvisioningConnectionStoreClass: ProvisioningConnectionStoreConstructor =
	MemoryProvisioningConnectionStore;
let ProvisioningRefusalStoreClass: ProvisioningRefusalStoreConstructor =
	MemoryProvisioningRefusalStore;
let PersonActivityStoreClass: PersonActivityStoreConstructor =
	MemoryPersonActivityStore;
let OutsideAuthorizationServerStoreClass: OutsideAuthorizationServerStoreConstructor =
	MemoryOutsideAuthorizationServerStore;
let BehindProxyAppStoreClass: BehindProxyAppStoreConstructor =
	MemoryBehindProxyAppStore;
let ConnectedAccountStoreClass: ConnectedAccountStoreConstructor =
	MemoryConnectedAccountStore;
let PasskeyStoreClass: PasskeyStoreConstructor = MemoryPasskeyStore;
let BucketGroupStoreClass: BucketGroupStoreConstructor = MemoryBucketGroupStore;
let BucketKeysStoreClass: BucketKeysStoreConstructor = MemoryBucketKeysStore;
let ContainerOwnershipStoreClass: ContainerOwnershipStoreConstructor =
	MemoryContainerOwnershipStore;
let McpClientPermissionStoreClass: McpClientPermissionStoreConstructor =
	MemoryMcpClientPermissionStore;
let McpBlockedAttemptStoreClass: McpBlockedAttemptStoreConstructor =
	MemoryMcpBlockedAttemptStore;
let MigrationJobStoreClass: MigrationJobStoreConstructor =
	MemoryMigrationJobStore;
let ActivityStoreClass: ActivityStoreConstructor = MemoryActivityStore;
let BucketStoreClass: UserBucketStoreConstructor = MemoryUserBucketStore;
let AdminSessionStoreClass: AdminSessionStoreConstructor =
	MemoryAdminSessionStore;
let AdminAuditStoreClass: AdminAuditStoreConstructor = MemoryAdminAuditStore;
let ErrorStoreClass: ErrorStoreConstructor = MemoryErrorStore;
let McpConfirmationStoreClass: McpConfirmationStoreConstructor =
	MemoryMcpConfirmationStore;
let SmtpSettingsStoreClass: SmtpSettingsStoreConstructor =
	MemorySmtpSettingsStore;
let PlanCatalogueStoreClass: PlanCatalogueStoreConstructor =
	MemoryPlanCatalogueStore;
let SecretStoreClass: SecretStoreConstructor = MemorySingletonSecretStore;
let SchemaMigrationStoreClass: SchemaMigrationStoreConstructor =
	MemorySchemaMigrationStore;
let MigrationLeaseStoreClass: MigrationLeaseStoreConstructor =
	MemoryMigrationLeaseStore;
let TelemetryStateStoreClass: TelemetryStateStoreConstructor =
	MemoryTelemetryStateStore;
let KeyringStateStoreClass: KeyringStateStoreConstructor =
	MemoryKeyringStateStore;
/* A factory rather than a class: the in-memory one reads through the undecorated stores this module holds. */
let sealingStoreFactory: () => SealingStoreInstance = () =>
	new MemorySealingStore({
		buckets: rawBucketStore,
		users: rawUserStore,
		keys: rawBucketKeysStore,
		smtp: rawSmtpSettingsStore,
		connectedAccounts: () => {
			const store = rawConnectedAccountStore();
			/* Only the memory store is built here: this factory is replaced for both persistent backends. */
			if (!(store instanceof MemoryConnectedAccountStore)) {
				throw new Error(
					'MemorySealingStore requires MemoryConnectedAccountStore'
				);
			}
			return store;
		},
		migrationJobs: () => {
			const store = rawMigrationJobStore();
			if (!(store instanceof MemoryMigrationJobStore)) {
				throw new Error('MemorySealingStore requires MemoryMigrationJobStore');
			}
			return store;
		},
		secret: (kind) => rawSecretStores[kind]
	});
export let configStore: AdapterConfigStore = memoryConfig;

/*
 * Decided before anything is constructed, so a deployment that configured two datastores is refused
 * here rather than discovered later by whichever store happened to be built first. The decision is a
 * pure function of the environment (selectBackend.ts) precisely so it can be tested without importing
 * this module, which builds every store as a side effect.
 */
const backend = selectBackend(process.env);

if (backend === 'postgres') {
	const postgres = await import('./postgres/index.js');
	Adapter = postgres.SqlAdapter;
	configStore = postgres.configStore;
	UserStore = postgres.UserStore;
	GroupStoreClass = postgres.GroupStore;
	GroupInvitationStoreClass = postgres.GroupInvitationStore;
	ProtectedResourceStoreClass = postgres.ProtectedResourceStore;
	ProvisioningConnectionStoreClass = postgres.ProvisioningConnectionStore;
	ProvisioningRefusalStoreClass = postgres.ProvisioningRefusalStore;
	PersonActivityStoreClass = postgres.PersonActivityStore;
	OutsideAuthorizationServerStoreClass =
		postgres.OutsideAuthorizationServerStore;
	BehindProxyAppStoreClass = postgres.BehindProxyAppStore;
	ConnectedAccountStoreClass = postgres.ConnectedAccountStore;
	PasskeyStoreClass = postgres.PasskeyStore;
	BucketGroupStoreClass = postgres.BucketGroupStore;
	ContainerOwnershipStoreClass = postgres.ContainerOwnershipStore;
	ActivityStoreClass = postgres.ActivityStore;
	BucketKeysStoreClass = postgres.BucketKeysStore;
	McpClientPermissionStoreClass = postgres.McpClientPermissionStore;
	McpBlockedAttemptStoreClass = postgres.McpBlockedAttemptStore;
	MigrationJobStoreClass = postgres.MigrationJobStore;
	BucketStoreClass = postgres.UserBucketStore;
	AdminSessionStoreClass = postgres.AdminSessionStore;
	AdminAuditStoreClass = postgres.AdminAuditStore;
	ErrorStoreClass = postgres.ErrorStore;
	McpConfirmationStoreClass = postgres.McpConfirmationStore;
	SmtpSettingsStoreClass = postgres.SmtpSettingsStore;
	PlanCatalogueStoreClass = postgres.PlanCatalogueStore;
	SecretStoreClass = postgres.SingletonSecretStore;
	SchemaMigrationStoreClass = postgres.SchemaMigrationStore;
	MigrationLeaseStoreClass = postgres.MigrationLeaseStore;
	TelemetryStateStoreClass = postgres.TelemetryStateStore;
	KeyringStateStoreClass = postgres.KeyringStateStore;
	sealingStoreFactory = () => new postgres.SealingStore();

	/*
	 * Started here rather than left to a caller, because MongoDB gets the equivalent from its server
	 * for free. A PostgreSQL deployment whose sweeper was never started would reclaim nothing, ever,
	 * and the only symptom would be storage that grows — no error, no failing request. The timer is
	 * unreferenced, so it cannot hold a process open.
	 */
	postgres.startSweeper();
}

if (backend === 'mongodb') {
	const mongodb = await import('./mongodb/index.js');
	Adapter = mongodb.MongoAdapter;
	configStore = mongodb.configStore;
	UserStore = mongodb.UserStore;
	GroupStoreClass = mongodb.GroupStore;
	GroupInvitationStoreClass = mongodb.GroupInvitationStore;
	ProtectedResourceStoreClass = mongodb.ProtectedResourceStore;
	ProvisioningConnectionStoreClass = mongodb.ProvisioningConnectionStore;
	ProvisioningRefusalStoreClass = mongodb.ProvisioningRefusalStore;
	PersonActivityStoreClass = mongodb.PersonActivityStore;
	OutsideAuthorizationServerStoreClass =
		mongodb.OutsideAuthorizationServerStore;
	BehindProxyAppStoreClass = mongodb.BehindProxyAppStore;
	ConnectedAccountStoreClass = mongodb.ConnectedAccountStore;
	PasskeyStoreClass = mongodb.PasskeyStore;
	BucketGroupStoreClass = mongodb.BucketGroupStore;
	ContainerOwnershipStoreClass = mongodb.ContainerOwnershipStore;
	ActivityStoreClass = mongodb.ActivityStore;
	BucketKeysStoreClass = mongodb.BucketKeysStore;
	McpClientPermissionStoreClass = mongodb.McpClientPermissionStore;
	McpBlockedAttemptStoreClass = mongodb.McpBlockedAttemptStore;
	MigrationJobStoreClass = mongodb.MigrationJobStore;
	BucketStoreClass = mongodb.UserBucketStore;
	AdminSessionStoreClass = mongodb.AdminSessionStore;
	AdminAuditStoreClass = mongodb.AdminAuditStore;
	ErrorStoreClass = mongodb.ErrorStore;
	McpConfirmationStoreClass = mongodb.McpConfirmationStore;
	SmtpSettingsStoreClass = mongodb.SmtpSettingsStore;
	PlanCatalogueStoreClass = mongodb.PlanCatalogueStore;
	SecretStoreClass = mongodb.SingletonSecretStore;
	SchemaMigrationStoreClass = mongodb.SchemaMigrationStore;
	MigrationLeaseStoreClass = mongodb.MigrationLeaseStore;
	TelemetryStateStoreClass = mongodb.TelemetryStateStore;
	KeyringStateStoreClass = mongodb.KeyringStateStore;
	sealingStoreFactory = () => new mongodb.SealingStore();
}

if (process.env.NODE_ENV === 'test') {
	Adapter = (await import('../../test/models.js')).TestAdapter;
}

/*
 * `let` only so resetStoresForTests() below can hand every spec file empty ones; nothing else assigns
 * them, and an importer sees the replacement through the live binding.
 */
export let adminSessionStore: AdminSessionStoreInstance =
	new AdminSessionStoreClass();
export let adminAuditStore: AdminAuditStoreInstance =
	new AdminAuditStoreClass();
export let mcpConfirmationStore: McpConfirmationStoreInstance =
	new McpConfirmationStoreClass();
/*
 * Which client identities may reach the administrative MCP plane. Eager like the stores above rather
 * than a lazy getter, because it is read on the request path of every administrative MCP call — that
 * live read is what makes a withdrawal take effect on the agent's next call instead of when its token
 * expires.
 */
export let mcpClientPermissionStore: McpClientPermissionStoreInstance =
	new McpClientPermissionStoreClass();
export let mcpBlockedAttemptStore: McpBlockedAttemptStoreInstance =
	new McpBlockedAttemptStoreClass();
let rawMigrationJobStoreSingleton: MigrationJobStoreInstance | null = null;
function rawMigrationJobStore(): MigrationJobStoreInstance {
	rawMigrationJobStoreSingleton ??= new MigrationJobStoreClass();
	return rawMigrationJobStoreSingleton;
}
export let migrationJobStore: MigrationJobStoreInstance =
	sealedMigrationJobStore(rawMigrationJobStore());
export let errorStore: ErrorStoreInstance = new ErrorStoreClass();
/* Eagerly constructed like the stores above, because both secrets are resolved at module scope —
 * configs/application.ts for the nonce secret, configs/pairwiseSalt.ts for the salt — before any
 * request, and a lazy getter would only defer that by one call.
 *
 * Two instances of one class, and the string is the whole distinction: it derives the document each
 * owns inside the shared serviceConfig area. Changing either string orphans that secret and silently
 * provisions a new one, which for the salt means reassigning every relying party's account key. */
const rawDpopNonceSecretStore: SecretStoreInstance = new SecretStoreClass(
	'dpopNonceSecret'
);
/* Sealed with the keyring (specs/116); the pairwise salt below deliberately is not, for the reason sealed_fields.ts gives. */
export const dpopNonceSecretStore: SecretStoreInstance = sealedSecretStore(
	rawDpopNonceSecretStore,
	'dpopNonceSecret'
);
export const pairwiseSaltStore: SecretStoreInstance = new SecretStoreClass(
	'pairwiseSalt'
);

/*
 * Keys the anonymized form of a caller's origin in the error store. A per-deployment secret, because
 * the requirement has two halves that pull against each other: the stored value must not be reversible
 * to the address, and two requests from one origin must still land on the same value. An unkeyed hash
 * of an address space that small is reversible by enumeration; a per-record salt would break the
 * second half.
 *
 * Shares the serviceConfig area's permanence for the reason the salt beside it does: a regenerated key
 * would silently stop correlating, and every record written before it would read as a different origin.
 */
const rawErrorOriginSaltStore: SecretStoreInstance = new SecretStoreClass(
	'errorOriginSalt'
);
export const errorOriginSaltStore: SecretStoreInstance = sealedSecretStore(
	rawErrorOriginSaltStore,
	'errorOriginSalt'
);

/*
 * The private half of this instance's key pair and the key FoxTrust issued it (specs/136 research R2, R3), sealed
 * like the two above. Created once and adopted on a lost race, as every singleton secret is; the instance key is
 * never replaced, which lib/address_lookup/instance_key.ts, its only writer, keeps. `let` only so that
 * resetStoresForTests() can give each spec file an instance that has neither yet.
 */
let rawInstanceSigningKeyStore: SecretStoreInstance = new SecretStoreClass(
	'instanceSigningKey'
);
export let instanceSigningKeyStore: SecretStoreInstance = sealedSecretStore(
	rawInstanceSigningKeyStore,
	'instanceSigningKey'
);
let rawFoxtrustKeyStore: SecretStoreInstance = new SecretStoreClass(
	'foxtrustKey'
);
export let foxtrustKeyStore: SecretStoreInstance = sealedSecretStore(
	rawFoxtrustKeyStore,
	'foxtrustKey'
);

const rawSecretStores: Record<SingletonSecretKind, SecretStoreInstance> = {
	dpopNonceSecret: rawDpopNonceSecretStore,
	errorOriginSalt: rawErrorOriginSaltStore,
	instanceSigningKey: rawInstanceSigningKeyStore,
	foxtrustKey: rawFoxtrustKeyStore
};

function resetInstanceSecretsForTests(): void {
	rawInstanceSigningKeyStore = new SecretStoreClass('instanceSigningKey');
	instanceSigningKeyStore = sealedSecretStore(
		rawInstanceSigningKeyStore,
		'instanceSigningKey'
	);
	rawFoxtrustKeyStore = new SecretStoreClass('foxtrustKey');
	foxtrustKeyStore = sealedSecretStore(rawFoxtrustKeyStore, 'foxtrustKey');
	rawSecretStores.instanceSigningKey = rawInstanceSigningKeyStore;
	rawSecretStores.foxtrustKey = rawFoxtrustKeyStore;
}

export const cache = new Map<string, ModelAdapter<StoredRecord>>();

/*
 * Whether the selected datastore answers.
 *
 * One function rather than a store method, because the question is about the backend and not about
 * any area — and because the in-memory case has to answer without there being anything to ask.
 *
 * Resolved lazily per call rather than captured at selection time: the probe is used by the startup
 * check and by the readiness endpoint, and binding it during module evaluation would mean importing
 * a driver on a path that has none.
 */
/*
 * How long a probe may take before it counts as a failure.
 *
 * A driver's own timeout bounds *establishing* a connection, not a query issued on one it already
 * holds — and the case that matters is the second: a database that is up, connected, and no longer
 * answering. Measured against a paused PostgreSQL container, an unbounded probe took 30 seconds to
 * come back, which is three orchestrator probe intervals spent holding a request open. Both drivers
 * behave that way, so the deadline lives here, at the seam both backends pass through, rather than
 * being written twice with two chances to be forgotten.
 *
 * Five seconds is long enough that a merely slow database is not called unreachable, and short
 * enough to answer inside a probe interval. The losing query is not cancellable — it finishes into
 * nothing — which is why `lib/actions/ready.ts` also refuses to start a second probe while one is
 * still in flight.
 */
const PING_TIMEOUT_MS = 5_000;

export async function storagePing(
	timeoutMs: number = PING_TIMEOUT_MS
): Promise<void> {
	await withDeadline(probe(), timeoutMs, 'storage');
}

async function probe(): Promise<void> {
	if (backend === 'postgres') {
		await (await import('./postgres/index.js')).ping();
		return;
	}
	if (backend === 'mongodb') {
		await (await import('./mongodb/db.js')).ping();
		return;
	}
	/* Nothing to reach. An in-memory deployment is reachable exactly as long as the process is, which
	 * is what the liveness endpoint already answers. */
}
type StoredRecord = Record<string, unknown>;

/*
 * A model area's records as the backend holds them: objects. Which area's payload a record is, is its
 * reader's to establish — a model class checks it in BaseModel.fromStored, and an area read directly
 * goes through `checkedAdapter` below. Presenting a record as a typed payload here would be a claim no
 * backend checks.
 */
export function adapter(name: string): ModelAdapter<StoredRecord> {
	let found = cache.get(name);
	if (!found) {
		found = sealedModelAdapter(name, new Adapter(name));
		cache.set(name, found);
	}
	return found;
}

/* The model areas that hold a sealed leaf (lib/consts/sealed_fields.ts). */
function sealedModelAdapter(
	name: string,
	raw: ModelAdapter<StoredRecord>
): ModelAdapter<StoredRecord> {
	if (name === 'Client') return sealedClientAdapter(raw);
	if (name === 'TotpEnrollment') return sealedTotpEnrollmentAdapter(raw);
	if (name === 'FederationState') return sealedFederationStateAdapter(raw);
	return raw;
}

/*
 * An area read directly rather than through a model class, typed by its own schema and checked by it on
 * every read (`documentOf`). A record the schema refuses is a defect and throws, as a store document
 * does — not "not found", which for these areas would fail open: a login throttle or a resend window
 * that reads as absent is a fresh allowance, and a challenge that reads as absent can be re-issued.
 */
export function checkedAdapter<S extends TObject>(
	name: string,
	schema: S
): ModelAdapter<Static<S>> {
	const raw = adapter(name);
	const checked = (record: StoredRecord | undefined): Static<S> | undefined =>
		record === undefined ? undefined : documentOf(name, schema, record);
	return {
		upsert: (id, payload, expiresIn) => raw.upsert(id, payload, expiresIn),
		find: async (id) => checked(await raw.find(id)),
		findByUserCode: async (userCode) =>
			checked(await raw.findByUserCode(userCode)),
		findByUid: async (uid) => checked(await raw.findByUid(uid)),
		destroy: (id) => raw.destroy(id),
		revokeByGrantId: (grantId) => raw.revokeByGrantId(grantId),
		consume: (id) => raw.consume(id),
		create: (id, payload, expiresIn) => raw.create(id, payload, expiresIn),
		increment: (id, field, expiresIn) => raw.increment(id, field, expiresIn),
		destroyByOwner: (field, value) => raw.destroyByOwner(field, value),
		findByOwner: async (field, value) =>
			(await raw.findByOwner(field, value)).map((record) =>
				documentOf(name, schema, record)
			),
		findByIndexed: async (field, value) =>
			(await raw.findByIndexed(field, value)).map((record) =>
				documentOf(name, schema, record)
			),
		destroyUnusedSince: (markerField, usedField, ageField, before) =>
			raw.destroyUnusedSince(markerField, usedField, ageField, before)
	};
}

export type {
	KnownModelName,
	ModelPayloadByName,
	PayloadForModel
} from './modelTypes.js';

const userStores = new Map<string, UserStoreInstance>();
const rawUserStores = new Map<string, UserStoreInstance>();
function rawUserStore(area: string): UserStoreInstance {
	let store = rawUserStores.get(area);
	if (!store) {
		store = new UserStore(area);
		rawUserStores.set(area, store);
	}
	return store;
}
export function getUserStore(area = 'redfox'): UserStoreInstance {
	let store = userStores.get(area);
	if (!store) {
		store = sealedUserStore(rawUserStore(area), area);
		userStores.set(area, store);
	}
	return store;
}

let groupStoreSingleton: GroupStoreInstance | null = null;
export function getGroupStore(): GroupStoreInstance {
	if (!groupStoreSingleton) {
		groupStoreSingleton = new GroupStoreClass();
	}
	return groupStoreSingleton;
}

let groupInvitationStoreSingleton: GroupInvitationStoreInstance | null = null;
export function getGroupInvitationStore(): GroupInvitationStoreInstance {
	if (!groupInvitationStoreSingleton) {
		groupInvitationStoreSingleton = new GroupInvitationStoreClass();
	}
	return groupInvitationStoreSingleton;
}

/*
 * Declared protected resources. There is deliberately no memo in front of this store: it is read on
 * every token request carrying a `resource`, and a deleted declaration has to stop issuance on the
 * very next request — which a cache would defer. Same reasoning as `tryFindClient` reading the
 * adapter every time.
 */
let protectedResourceStoreSingleton: ProtectedResourceStoreInstance | null =
	null;
export function getProtectedResourceStore(): ProtectedResourceStoreInstance {
	if (!protectedResourceStoreSingleton) {
		protectedResourceStoreSingleton = new ProtectedResourceStoreClass();
	}
	return protectedResourceStoreSingleton;
}

/*
 * SCIM provisioning connections. No memo in front of it, for the reason the protected-resource store has
 * none: it is read on every SCIM request and every connection-client token request, and a disabled or
 * deleted connection has to stop working on the very next one.
 */
let provisioningConnectionStoreSingleton: ProvisioningConnectionStoreInstance | null =
	null;
export function getProvisioningConnectionStore(): ProvisioningConnectionStoreInstance {
	if (!provisioningConnectionStoreSingleton) {
		provisioningConnectionStoreSingleton =
			new ProvisioningConnectionStoreClass();
	}
	return provisioningConnectionStoreSingleton;
}

/*
 * Outside authorization server connections (specs/108). No memo in front of it, for the reason the
 * protected-resource store has none: a removed connection must stop new ID-JAGs on the very next request.
 */
let outsideAuthorizationServerStoreSingleton: OutsideAuthorizationServerStoreInstance | null =
	null;
export function getOutsideAuthorizationServerStore(): OutsideAuthorizationServerStoreInstance {
	if (!outsideAuthorizationServerStoreSingleton) {
		outsideAuthorizationServerStoreSingleton =
			new OutsideAuthorizationServerStoreClass();
	}
	return outsideAuthorizationServerStoreSingleton;
}

/*
 * Apps behind a proxy (specs/122). No memo in front of it, for the reason the outside-server store has none:
 * a removed app or a changed rule must take effect on the very next check.
 */
let behindProxyAppStoreSingleton: BehindProxyAppStoreInstance | null = null;
export function getBehindProxyAppStore(): BehindProxyAppStoreInstance {
	if (!behindProxyAppStoreSingleton) {
		behindProxyAppStoreSingleton = new BehindProxyAppStoreClass();
	}
	return behindProxyAppStoreSingleton;
}

/*
 * People's accounts at connected services (specs/117), behind the decorator that seals both tokens and refuses
 * a write while no keyring is in use. The raw store is what the in-memory encryption pass reads.
 */
let rawConnectedAccountStoreSingleton: ConnectedAccountStoreInstance | null =
	null;
let connectedAccountStoreSingleton: ConnectedAccountStoreInstance | null = null;
function rawConnectedAccountStore(): ConnectedAccountStoreInstance {
	rawConnectedAccountStoreSingleton ??= new ConnectedAccountStoreClass();
	return rawConnectedAccountStoreSingleton;
}
export function getConnectedAccountStore(): ConnectedAccountStoreInstance {
	connectedAccountStoreSingleton ??= sealedConnectedAccountStore(
		rawConnectedAccountStore()
	);
	return connectedAccountStoreSingleton;
}
/* Test-only: the records as stored, for asserting what a copy of the database would hold. */
export function rawConnectedAccountStoreForTests(): ConnectedAccountStoreInstance {
	return rawConnectedAccountStore();
}

/*
 * The removals a held connection was refused (specs/084 R2). Written by a held SCIM request, read by the
 * console's hold panel, cleared by release.
 */
let provisioningRefusalStoreSingleton: ProvisioningRefusalStoreInstance | null =
	null;
export function getProvisioningRefusalStore(): ProvisioningRefusalStoreInstance {
	provisioningRefusalStoreSingleton ??= new ProvisioningRefusalStoreClass();
	return provisioningRefusalStoreSingleton;
}

/*
 * A person's activity (specs/133): written only by the flush of lib/person_activity/, read by the person's page.
 */
/*
 * People's passkeys (specs/139). Not sealed: a passkey record holds a public key, which grants nothing to whoever
 * reads it (lib/consts/sealed_fields.ts), and the "This wasn't me" secret only as a digest.
 */
let passkeyStoreSingleton: PasskeyStoreInstance | null = null;
export function getPasskeyStore(): PasskeyStoreInstance {
	passkeyStoreSingleton ??= new PasskeyStoreClass();
	return passkeyStoreSingleton;
}

let personActivityStoreSingleton: PersonActivityStoreInstance | null = null;
export function getPersonActivityStore(): PersonActivityStoreInstance {
	personActivityStoreSingleton ??= new PersonActivityStoreClass();
	return personActivityStoreSingleton;
}

let bucketGroupStoreSingleton: BucketGroupStoreInstance | null = null;
export function getBucketGroupStore(): BucketGroupStoreInstance {
	if (!bucketGroupStoreSingleton) {
		bucketGroupStoreSingleton = new BucketGroupStoreClass();
	}
	return bucketGroupStoreSingleton;
}

/*
 * Addressable buckets' own signing keys. Read through the per-instance cache in lib/keys/issuer_keys.ts
 * rather than on every signature.
 */
let bucketKeysStoreSingleton: BucketKeysStoreInstance | null = null;
let rawBucketKeysStoreSingleton: BucketKeysStoreInstance | null = null;
function rawBucketKeysStore(): BucketKeysStoreInstance {
	rawBucketKeysStoreSingleton ??= new BucketKeysStoreClass();
	return rawBucketKeysStoreSingleton;
}
export function getBucketKeysStore(): BucketKeysStoreInstance {
	bucketKeysStoreSingleton ??= sealedBucketKeysStore(rawBucketKeysStore());
	return bucketKeysStoreSingleton;
}

/*
 * The one writer of a bucket's group after creation (specs/075). Built over the bucket store so the memory
 * backend can move the record that instance holds.
 */
let containerOwnershipStoreSingleton: ContainerOwnershipStoreInstance | null =
	null;
export function getContainerOwnershipStore(): ContainerOwnershipStoreInstance {
	containerOwnershipStoreSingleton ??= new ContainerOwnershipStoreClass({
		buckets: getBucketStore()
	});
	return containerOwnershipStoreSingleton;
}

/*
 * Monthly and daily active users per bucket (specs/076). Written fire-and-forget from every successful user
 * grant, read by the activity admin routes and the closer.
 */
let activityStoreSingleton: ActivityStoreInstance | null = null;
export function getActivityStore(): ActivityStoreInstance {
	activityStoreSingleton ??= new ActivityStoreClass();
	return activityStoreSingleton;
}

/* Test-only: a fresh in-memory activity store, so a spec that counts from zero is not given another's marks. */
export function resetActivityStore(): void {
	activityStoreSingleton = null;
}

let bucketStoreSingleton: UserBucketStoreInstance | null = null;
let rawBucketStoreSingleton: UserBucketStoreInstance | null = null;
function rawBucketStore(): UserBucketStoreInstance {
	rawBucketStoreSingleton ??= new BucketStoreClass();
	return rawBucketStoreSingleton;
}
export function getBucketStore(): UserBucketStoreInstance {
	bucketStoreSingleton ??= sealedBucketStore(rawBucketStore());
	return bucketStoreSingleton;
}

/*
 * The record of applied schema migrations. Lazy, unlike the stores above it: it is read once by the
 * startup gate and once per migration run, never on a request path, so there is nothing to gain by
 * building it at import time and something to lose — this module is imported by the test suite, which
 * has no migrations to check.
 */
let schemaMigrationStoreSingleton: SchemaMigrationStoreInstance | null = null;
export function getSchemaMigrationStore(): SchemaMigrationStoreInstance {
	if (!schemaMigrationStoreSingleton) {
		schemaMigrationStoreSingleton = new SchemaMigrationStoreClass();
	}
	return schemaMigrationStoreSingleton;
}

/* Lazy for the same reason the record store beside it is: read once per migration run and once at
 * startup, never on a request path. */
let migrationLeaseStoreSingleton: MigrationLeaseStoreInstance | null = null;
export function getMigrationLeaseStore(): MigrationLeaseStoreInstance {
	if (!migrationLeaseStoreSingleton) {
		migrationLeaseStoreSingleton = new MigrationLeaseStoreClass();
	}
	return migrationLeaseStoreSingleton;
}

let smtpSettingsStoreSingleton: SmtpSettingsStoreInstance | null = null;
let rawSmtpSettingsStoreSingleton: SmtpSettingsStoreInstance | null = null;
function rawSmtpSettingsStore(): SmtpSettingsStoreInstance {
	rawSmtpSettingsStoreSingleton ??= new SmtpSettingsStoreClass();
	return rawSmtpSettingsStoreSingleton;
}
export function getSmtpSettingsStore(): SmtpSettingsStoreInstance {
	smtpSettingsStoreSingleton ??= sealedSmtpSettingsStore(
		rawSmtpSettingsStore()
	);
	return smtpSettingsStoreSingleton;
}

/* The keyring's state in serviceConfig (specs/116). Read before the first value is sealed or opened. */
let keyringStateStoreSingleton: KeyringStateStoreInstance | null = null;
export function getKeyringStateStore(): KeyringStateStoreInstance {
	keyringStateStoreSingleton ??= new KeyringStateStoreClass();
	return keyringStateStoreSingleton;
}
useKeyringStateStore(getKeyringStateStore);

/*
 * The encryption pass's own access (lib/sealing/pass.ts): stored values as they are, and a compare-and-set
 * of one leaf. Nothing else may use it; every other reader goes through the decorated stores.
 */
export function getSealingStore(): SealingStoreInstance {
	return sealingStoreFactory();
}

let telemetryStateStoreSingleton: TelemetryStateStoreInstance | null = null;
export function getTelemetryStateStore(): TelemetryStateStoreInstance {
	if (!telemetryStateStoreSingleton) {
		telemetryStateStoreSingleton = new TelemetryStateStoreClass();
	}
	return telemetryStateStoreSingleton;
}

let planCatalogueStoreSingleton: PlanCatalogueStoreInstance | null = null;
export function getPlanCatalogueStore(): PlanCatalogueStoreInstance {
	if (!planCatalogueStoreSingleton) {
		planCatalogueStoreSingleton = new PlanCatalogueStoreClass();
	}
	return planCatalogueStoreSingleton;
}

// Test-only: drop the cached admin store singletons so a spec that requires a
// clean admin bucket (e.g. first-run setup, the UI shell) is not
// contaminated by users/buckets another spec seeded earlier in the same
// process. The memory stores hold state in-instance; for the mongo stores this
// only drops stateless wrapper caches, so it is safe in any mode.
export function resetAdminMemoryStores(): void {
	userStores.clear();
	rawUserStores.clear();
	bucketStoreSingleton = null;
	rawBucketStoreSingleton = null;
	groupStoreSingleton = null;
	groupInvitationStoreSingleton = null;
	provisioningConnectionStoreSingleton = null;
	// Built over the two stores above, so it must not outlive them.
	containerOwnershipStoreSingleton = null;
}

/*
 * Test-only: every store this module builds, empty again — what test/test_helper.ts bootstrap() gives
 * each spec file, so a record one file left behind (a bucket's slug, a declared audience, an audit
 * entry, a recorded fault) is never what the next file finds. Order-dependent cases came from exactly
 * that leftover, and which file ran first differs between Windows and CI.
 *
 * The three serviceConfig secrets and `configStore` are left alone: the secrets are read once at module
 * scope and a fresh one would orphan what was derived from them, and bootstrap() empties `configStore`
 * itself.
 */
export function resetStoresForTests(): void {
	resetAdminMemoryStores();
	protectedResourceStoreSingleton = null;
	provisioningRefusalStoreSingleton = null;
	personActivityStoreSingleton = null;
	outsideAuthorizationServerStoreSingleton = null;
	passkeyStoreSingleton = null;
	behindProxyAppStoreSingleton = null;
	rawConnectedAccountStoreSingleton = null;
	connectedAccountStoreSingleton = null;
	bucketGroupStoreSingleton = null;
	bucketKeysStoreSingleton = null;
	rawBucketKeysStoreSingleton = null;
	activityStoreSingleton = null;
	schemaMigrationStoreSingleton = null;
	migrationLeaseStoreSingleton = null;
	telemetryStateStoreSingleton = null;
	resetInstanceSecretsForTests();
	smtpSettingsStoreSingleton = null;
	rawSmtpSettingsStoreSingleton = null;
	keyringStateStoreSingleton = null;
	resetKeyringCheckForTests();
	planCatalogueStoreSingleton = null;
	adminSessionStore = new AdminSessionStoreClass();
	adminAuditStore = new AdminAuditStoreClass();
	mcpConfirmationStore = new McpConfirmationStoreClass();
	mcpClientPermissionStore = new McpClientPermissionStoreClass();
	mcpBlockedAttemptStore = new McpBlockedAttemptStoreClass();
	rawMigrationJobStoreSingleton = null;
	migrationJobStore = sealedMigrationJobStore(rawMigrationJobStore());
	errorStore = new ErrorStoreClass();
}
