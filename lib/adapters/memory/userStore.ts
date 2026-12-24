import { entriesOf } from '../../helpers/_/object.js';
import { lastActivePeriods } from '../activity_records.js';
import type { LastActiveFilter } from '../types.js';
import {
	clampPage,
	derivedKeysOf,
	FIELD_OF_KEY,
	matchesConsoleFilter,
	matchesStored,
	storedFilterOf,
	storedPatchOf,
	uniqueValuesAfter,
	withCreateFields
} from '../end_user_keys.js';
import {
	DuplicateEndUserError,
	MAX_END_USER_PAGE,
	type EndUserCreateFields,
	type EndUserFilter,
	type EndUserOrder,
	type EndUserPage,
	type EndUserPatch,
	type EndUserQueryResult,
	type EndUserTally,
	type EndUserTallyOptions,
	type User,
	type UserStoreInstance
} from '../types.js';

/* The accounts a "Last active" filter is about, and whether it wants them or the rest. */
async function markedFor(
	bucketId: string,
	filter: LastActiveFilter
): Promise<{ marked: Set<string>; has: boolean }> {
	const now = new Date();
	const { periods, has } = lastActivePeriods(filter, now);
	const marked = await (
		await import('../index.js')
	)
		.getActivityStore()
		.accountsMarkedIn(bucketId, periods, now);
	return { marked: new Set(marked), has };
}

export class UserStore implements UserStoreInstance {
	private users = new Map<string, User>();
	name = 'redfox';

	constructor(name?: string) {
		if (name) {
			this.name = name;
		}
	}

	async find(_id: string): Promise<User | null> {
		return this.users.get(_id) || null;
	}

	// Test/dev seed: insert or overwrite a user with a caller-chosen id. Unlike
	// create(), it neither allocates an id nor enforces email uniqueness, so the
	// test harness can make the DB-backed findAccount resolve a session's
	// accountId. Not part of UserStoreInstance; only the in-memory store has it.
	seed(user: { _id: string } & Partial<Omit<User, '_id'>>): User {
		const now = new Date();
		const full: User = {
			_id: user._id,
			/* Lower-cased as create() and every other store write it, so a seeded account is found as a created one is. */
			email: (user.email ?? `${user._id}@example.com`).toLowerCase(),
			verified: user.verified ?? true,
			password: user.password ?? 'seeded',
			active: user.active ?? true,
			createdAt: user.createdAt ?? now,
			updatedAt: user.updatedAt ?? now,
			lastLoginAt: user.lastLoginAt ?? null,
			claims: user.claims,
			// Seeding a link is how a federation spec sets up "this account already signed in through that
			// provider once" without driving a whole round trip to establish it.
			federated: user.federated,
			// And seeding an enrolment is how a spec sets up "this account already holds an
			// authenticator" without driving the enrolment flow — which is what lets the operator-side
			// specs (clearing an enrolment) run without the interaction-side ones existing.
			totp: user.totp,
			userName: user.userName,
			externalId: user.externalId,
			provisionedBy: user.provisionedBy,
			profile: user.profile,
			lockedLocally: user.lockedLocally,
			passwordSet: user.passwordSet
		};
		Object.assign(full, derivedKeysOf(full));
		for (const [field, value] of entriesOf(full)) {
			if (value === undefined) Reflect.deleteProperty(full, field);
		}
		this.users.set(full._id, full);
		return full;
	}

	/*
	 * The unique indexes the other two stores declare, enforced by scan. Checked in the order a caller
	 * most wants to hear about: the email is the login.
	 */
	private duplicateOf(
		candidate: Pick<User, 'email' | 'userNameKey' | 'externalIdKey'>,
		excludeId?: string
	): DuplicateEndUserError | null {
		for (const field of ['email', 'userNameKey', 'externalIdKey'] as const) {
			const value = candidate[field];
			if (value === undefined) continue;
			for (const user of this.users.values()) {
				if (user._id !== excludeId && user[field] === value) {
					return new DuplicateEndUserError(FIELD_OF_KEY[field]);
				}
			}
		}
		return null;
	}

	async query(
		filter: EndUserFilter,
		page: EndUserPage,
		order: EndUserOrder = 'id'
	): Promise<EndUserQueryResult> {
		const stored = storedFilterOf(filter);
		const { offset, limit } = clampPage(page, MAX_END_USER_PAGE);
		/*
		 * A member of one bucket group (specs/089). Read through the store registry at call time: the registry
		 * imports this module, so a static import back would be a cycle.
		 */
		const members =
			filter.memberOf === undefined
				? null
				: new Set(
						await (
							await import('../index.js')
						)
							.getBucketGroupStore()
							.memberIds(filter.memberOf)
					);
		/*
		 * Marked active, or not, in the periods a "Last active" filter names (specs/134 research R5), read from the
		 * marks the same way.
		 */
		const lastActive =
			filter.lastActive === undefined
				? null
				: await markedFor(this.name, filter.lastActive);
		/* Code-unit order, which is the byte order the other two stores sort in for these ASCII-heavy keys. */
		const key = (user: User) => (order === 'email' ? user.email : user._id);
		const matches = [...this.users.values()]
			.filter(
				(user) =>
					matchesStored(user, stored) &&
					matchesConsoleFilter(user, filter) &&
					(members === null || members.has(user._id)) &&
					(lastActive === null ||
						lastActive.marked.has(user._id) === lastActive.has)
			)
			.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
		return {
			users: matches.slice(offset, offset + limit),
			totalResults: matches.length
		};
	}

	async findMany(ids: string[]): Promise<User[]> {
		return ids
			.slice(0, MAX_END_USER_PAGE)
			.map((id) => this.users.get(id))
			.filter((user): user is User => user !== undefined);
	}

	async findByEmail(email: string): Promise<User | null> {
		for (const user of this.users.values()) {
			if (user.email.toLowerCase() === email.toLowerCase()) {
				return user;
			}
		}
		return null;
	}

	/*
	 * The upstream-identity lookup. A scan here and a point read in MongoDB, which is what the per-bucket
	 * `{ 'federated.providerId': 1, 'federated.sub': 1 }` index exists for.
	 *
	 * Both values are compared exactly: `sub` is an opaque identifier chosen by the upstream provider, so
	 * case-folding or trimming it would merge two subjects the IdP considers distinct.
	 */
	async findByFederatedIdentity(
		providerId: string,
		sub: string
	): Promise<User | null> {
		for (const user of this.users.values()) {
			const linked = user.federated?.some(
				(link) => link.providerId === providerId && link.sub === sub
			);
			if (linked) {
				return user;
			}
		}
		return null;
	}

	async findLinkedTo(providerId: string, limit?: number): Promise<User[]> {
		const linked: User[] = [];
		for (const user of this.users.values()) {
			if (user.federated?.some((link) => link.providerId === providerId)) {
				linked.push(user);
				if (limit !== undefined && linked.length >= limit) break;
			}
		}
		return linked;
	}

	async countLinkedTo(providerId: string): Promise<number> {
		let count = 0;
		for (const user of this.users.values()) {
			if (user.federated?.some((link) => link.providerId === providerId)) {
				count += 1;
			}
		}
		return count;
	}

	async tally(options?: EndUserTallyOptions): Promise<EndUserTally> {
		const enabled = new Set(options?.enabledProviderIds ?? []);
		const counted: EndUserTally = {
			total: 0,
			unverified: 0,
			withoutAuthenticator: 0,
			withoutLinkedIdentity: 0,
			withoutEnabledLink: 0,
			passwordWithoutAuthenticator: 0
		};
		for (const user of this.users.values()) {
			counted.total += 1;
			if (!user.verified) counted.unverified += 1;
			if (!user.totp) counted.withoutAuthenticator += 1;
			if (!user.federated?.length) counted.withoutLinkedIdentity += 1;
			if (!user.federated?.some((link) => enabled.has(link.providerId))) {
				counted.withoutEnabledLink += 1;
			}
			if (!user.totp && user.passwordSet !== false) {
				counted.passwordWithoutAuthenticator += 1;
			}
		}
		return counted;
	}

	async create(
		email: string,
		password: string,
		verified = false,
		id?: string,
		fields?: EndUserCreateFields
	): Promise<User> {
		if (await this.findByEmail(email)) {
			throw new DuplicateEndUserError('email');
		}
		const now = new Date();
		const user: User = withCreateFields(
			{
				// Caller-supplied when the account's audit entry has to name the id before the account
				// exists; generated here otherwise, as it always was.
				_id: id ?? crypto.randomUUID(),
				/*
				 * Normalised on write, matching the MongoDB store. The two disagreed until now — that one
				 * lower-cases here, this one kept whatever case it was given — and because `findByEmail`
				 * lower-cases both sides, sign-in behaved identically and the difference stayed invisible.
				 * It was not invisible to anything reading the *stored* value: the end-user delete route
				 * built its email-scoped cascade id from `user.email`, so under this adapter a mixed-case
				 * account's throttle and resend records were skipped, in silence, with the cascade
				 * reporting success. Constitution III.3 requires such a divergence to be converged or
				 * declared; this is the convergence.
				 */
				email: email.toLowerCase(),
				verified,
				password,
				active: true,
				createdAt: now,
				updatedAt: now,
				lastLoginAt: null
			},
			fields
		);
		const duplicate = this.duplicateOf(user);
		if (duplicate) throw duplicate;
		if (this.users.has(user._id)) throw new DuplicateEndUserError('id');
		this.users.set(user._id, user);
		return user;
	}

	async list(): Promise<User[]> {
		return [...this.users.values()];
	}

	async update(_id: string, patch: EndUserPatch): Promise<User | null> {
		const user = this.users.get(_id);
		if (!user) return null;
		const effective = await storedPatchOf(patch, async () => user);
		/* Refused before anything is written, as a unique index refuses the whole write. */
		const duplicate = this.duplicateOf(uniqueValuesAfter(user, effective), _id);
		if (duplicate) throw duplicate;

		Object.assign(user, effective, { updatedAt: new Date() });
		// Converged with the MongoDB store, which translates the same shape into `$unset`: a key present
		// with an undefined value means remove the field, not store an undefined one. Leaving the key
		// behind here would make the two adapters disagree about what a cleared enrolment looks like.
		for (const [field, value] of entriesOf(effective)) {
			if (value === undefined) {
				Reflect.deleteProperty(user, field);
			}
		}
		return user;
	}

	async compareAndSwapPassword(
		id: string,
		expectedHash: string,
		nextHash: string
	): Promise<boolean> {
		const user = this.users.get(id);
		if (!user || user.password !== expectedHash) return false;
		user.password = nextHash;
		user.updatedAt = new Date();
		return true;
	}

	async completeLazyPasswordUpgrade(
		id: string,
		expectedHash: string,
		nextHash: string,
		migratedAt: Date = new Date()
	): Promise<boolean> {
		const user = this.users.get(id);
		if (
			!user ||
			user.password !== expectedHash ||
			user.lazyPasswordPending !== true
		) {
			return false;
		}
		user.password = nextHash;
		user.passwordSet = true;
		user.lazyPasswordMigratedAt = migratedAt;
		Reflect.deleteProperty(user, 'lazyPasswordPending');
		user.updatedAt = new Date();
		return true;
	}

	async countLazyPasswordMigration(): Promise<{
		pending: number;
		migrated: number;
	}> {
		let pending = 0;
		let migrated = 0;
		for (const user of this.users.values()) {
			if (user.lazyPasswordPending === true) pending += 1;
			if (user.lazyPasswordMigratedAt !== undefined) migrated += 1;
		}
		return { pending, migrated };
	}

	async listLazyPasswordPending(limit: number): Promise<User[]> {
		if (limit <= 0) return [];
		return [...this.users.values()]
			.filter((user) => user.lazyPasswordPending === true)
			.sort((a, b) => (a._id < b._id ? -1 : a._id > b._id ? 1 : 0))
			.slice(0, limit);
	}

	async clearLazyPasswordPending(): Promise<number> {
		let cleared = 0;
		const now = new Date();
		for (const user of this.users.values()) {
			if (user.lazyPasswordPending === true) {
				Reflect.deleteProperty(user, 'lazyPasswordPending');
				user.updatedAt = now;
				cleared += 1;
			}
		}
		return cleared;
	}

	async destroy(_id: string): Promise<void> {
		this.users.delete(_id);
	}

	/*
	 * Not a no-op just because there is no collection to drop: this store is cached per bucket id
	 * (getUserStore), so a bucket re-created under a deleted bucket's id would inherit its users.
	 */
	async destroyArea(): Promise<void> {
		this.users.clear();
	}
}
