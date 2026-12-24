import { getPasskeyStore, getUserStore } from '../adapters/index.js';
import {
	DuplicateEndUserError,
	PASSKEY_TRANSPORTS,
	type EndUserProfile,
	type Passkey,
	type User,
	type UserBucket
} from '../adapters/types.js';
import { ADMIN_BUCKET_ID } from '../admin/consts.js';
import { RESERVED_CLAIMS } from '../consts/reserved_claims.js';
import { isMaskedSecret } from '../helpers/masked_secret.js';
import nanoid from '../helpers/nanoid.js';
import { validatePasswordHash } from '../helpers/password.js';
import { unusablePassword } from '../helpers/unusable_password.js';
import { rpIdFor } from '../passkeys/relying_party.js';
import { decodeBase32 } from '../totp/base32.js';
import { validateProfile } from './profile_validation.js';
import { EndUserError, type RecordChange } from './service.js';

export type ImportPasskeyTransport = (typeof PASSKEY_TRANSPORTS)[number];

export interface ImportPasskeyInput {
	credentialId: string;
	publicKey: string;
	rpId: string;
	counter: number;
	backupEligible: boolean;
	backedUp: boolean;
	transports: readonly ImportPasskeyTransport[];
	aaguid: string;
	name?: string;
	createdAt?: Date;
}

export interface ImportEndUserInput {
	id: string;
	email: string;
	verified?: boolean;
	active?: boolean;
	passwordHash?: string;
	/* Pre-seeded account awaiting first legacy password verification (specs/153). */
	lazyPasswordPending?: boolean;
	userName?: string;
	profile?: EndUserProfile;
	claims?: Record<string, unknown>;
	federated?: ReadonlyArray<{
		providerId: string;
		sub: string;
		linkedAt?: Date;
	}>;
	totp?: {
		secret: string;
		enrolledAt?: Date;
		lastStep?: number;
		via?: 'self' | 'sign-in';
	};
	webauthnUserId?: string;
	passkeys?: readonly ImportPasskeyInput[];
}

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const BASE32_PATTERN = /^[A-Z2-7]{16,}$/;
const WEBAUTHN_USER_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const UUID_PATTERN =
	/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const TRANSPORT_SET = new Set<string>(PASSKEY_TRANSPORTS);

function normalizeTotpSecret(raw: string): string {
	if (typeof raw !== 'string' || raw.trim() === '' || isMaskedSecret(raw)) {
		throw new EndUserError(
			422,
			'totp.secret is empty or looks like a masked placeholder',
			'totp.secret'
		);
	}
	const clean = raw
		.replace(/[\s-]+/g, '')
		.replace(/=+$/, '')
		.toUpperCase();
	if (!BASE32_PATTERN.test(clean)) {
		throw new EndUserError(
			422,
			'totp.secret must be valid RFC 4648 Base32 of at least 16 characters',
			'totp.secret'
		);
	}
	try {
		decodeBase32(clean);
	} catch {
		throw new EndUserError(
			422,
			'totp.secret must be valid RFC 4648 Base32',
			'totp.secret'
		);
	}
	return clean;
}

function validateFederated(
	entries: ImportEndUserInput['federated']
): Array<{ providerId: string; sub: string; linkedAt: Date }> | undefined {
	if (!entries || entries.length === 0) return undefined;
	const seen = new Set<string>();
	const result: Array<{ providerId: string; sub: string; linkedAt: Date }> = [];
	for (const entry of entries) {
		const providerId = entry.providerId.trim();
		const sub = entry.sub.trim();
		if (providerId === '' || sub === '') {
			throw new EndUserError(
				422,
				'federated identity links require non-empty providerId and sub',
				'federated'
			);
		}
		const key = `${providerId}\0${sub}`;
		if (seen.has(key)) {
			throw new EndUserError(
				422,
				'duplicate federated identity link in import record',
				'federated'
			);
		}
		seen.add(key);
		result.push({
			providerId,
			sub,
			linkedAt: entry.linkedAt ?? new Date()
		});
	}
	return result;
}

function validatePasskeys(
	bucket: UserBucket,
	accountId: string,
	webauthnUserId: string | undefined,
	passkeys: ImportEndUserInput['passkeys']
): Passkey[] {
	if (!passkeys || passkeys.length === 0) return [];
	if (!webauthnUserId || !WEBAUTHN_USER_ID_PATTERN.test(webauthnUserId)) {
		throw new EndUserError(
			422,
			'webauthnUserId must be a 43-character base64url handle when importing passkeys',
			'webauthnUserId'
		);
	}
	const expectedRpId = rpIdFor(bucket);
	const seen = new Set<string>();
	const now = new Date();
	return passkeys.map((pk) => {
		if (pk.rpId !== expectedRpId) {
			throw new EndUserError(
				422,
				`passkey rpId '${pk.rpId}' does not match project relying-party domain '${expectedRpId}'`,
				'passkeys'
			);
		}
		if (
			pk.credentialId.length < 1 ||
			pk.credentialId.length > 1366 ||
			!BASE64URL_PATTERN.test(pk.credentialId)
		) {
			throw new EndUserError(
				422,
				'invalid passkey credentialId format',
				'passkeys'
			);
		}
		if (seen.has(pk.credentialId)) {
			throw new EndUserError(
				422,
				'duplicate passkey credentialId in import record',
				'passkeys'
			);
		}
		seen.add(pk.credentialId);
		if (
			pk.publicKey.length < 1 ||
			pk.publicKey.length > 4096 ||
			!BASE64URL_PATTERN.test(pk.publicKey)
		) {
			throw new EndUserError(
				422,
				'invalid passkey publicKey format',
				'passkeys'
			);
		}
		if (!Number.isInteger(pk.counter) || pk.counter < 0) {
			throw new EndUserError(
				422,
				'passkey counter must be a non-negative integer',
				'passkeys'
			);
		}
		if (
			pk.transports.length > 8 ||
			pk.transports.some((transport) => !TRANSPORT_SET.has(transport))
		) {
			throw new EndUserError(422, 'invalid passkey transports', 'passkeys');
		}
		if (!UUID_PATTERN.test(pk.aaguid)) {
			throw new EndUserError(
				422,
				'passkey aaguid must be a valid UUID',
				'passkeys'
			);
		}
		return {
			_id: nanoid(),
			bucketId: bucket._id,
			accountId,
			credentialId: pk.credentialId,
			publicKey: pk.publicKey,
			rpId: pk.rpId,
			counter: pk.counter,
			backupEligible: pk.backupEligible,
			backedUp: pk.backedUp,
			transports: [...pk.transports],
			aaguid: pk.aaguid,
			createdAt: pk.createdAt ?? now,
			createdVia: 'migration',
			createdOn: { browser: 'other', system: 'other' },
			...(pk.name !== undefined ? { name: pk.name } : {})
		};
	});
}

function duplicateAsError(error: unknown): never {
	if (error instanceof DuplicateEndUserError) {
		throw new EndUserError(409, `${error.field} already exists`, error.field);
	}
	throw error;
}

/*
 * Imports a complete end-user account preserving its original `sub`, honest verification status,
 * pre-hashed password (or password-less marker), federated links, keyring-sealed TOTP secret, and
 * RP-ID-matched passkeys (specs/148). Uses a single atomic user insert plus compensating rollback if
 * any passkey insert collides or fails.
 */
export async function importEndUser(
	bucket: UserBucket,
	input: ImportEndUserInput,
	record: RecordChange
): Promise<User> {
	if (bucket._id === ADMIN_BUCKET_ID) {
		throw new EndUserError(
			403,
			"the administrators' project cannot be imported into"
		);
	}
	if (bucket.deletion !== undefined) {
		throw new EndUserError(409, 'this project is scheduled for deletion');
	}

	const id = typeof input.id === 'string' ? input.id.trim() : '';
	if (id === '' || /[\s\p{Cc}]/u.test(id)) {
		throw new EndUserError(
			422,
			'id (sub) must be a non-empty string without whitespace',
			'id'
		);
	}

	const email =
		typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
	if (email === '' || !EMAIL_PATTERN.test(email)) {
		throw new EndUserError(422, 'email must be a valid email address', 'email');
	}

	if (input.claims) {
		const reserved = Object.keys(input.claims).filter((name) =>
			RESERVED_CLAIMS.includes(name)
		);
		if (reserved.length > 0) {
			throw new EndUserError(
				422,
				`claims the server derives cannot be set on an account: ${reserved.join(', ')}`,
				'claims'
			);
		}
	}

	if (input.profile !== undefined) {
		const refused = validateProfile(input.profile);
		if (refused) throw new EndUserError(422, refused.message, refused.field);
	}

	let storedPassword: string;
	let passwordSet: boolean;
	if (input.lazyPasswordPending === true && input.passwordHash !== undefined) {
		throw new EndUserError(
			422,
			'cannot set lazyPasswordPending when passwordHash is provided',
			'lazyPasswordPending'
		);
	}
	if (input.passwordHash !== undefined) {
		const checked = validatePasswordHash(input.passwordHash);
		if (!checked.ok) {
			throw new EndUserError(422, checked.reason, 'passwordHash');
		}
		storedPassword = input.passwordHash;
		passwordSet = true;
	} else {
		storedPassword = await unusablePassword();
		passwordSet = false;
	}

	const federated = validateFederated(input.federated);
	const totp =
		input.totp !== undefined
			? {
					secret: normalizeTotpSecret(input.totp.secret),
					enrolledAt: input.totp.enrolledAt ?? new Date(),
					lastStep: input.totp.lastStep ?? 0,
					via: input.totp.via ?? 'sign-in'
				}
			: undefined;

	if (
		input.webauthnUserId !== undefined &&
		!WEBAUTHN_USER_ID_PATTERN.test(input.webauthnUserId)
	) {
		throw new EndUserError(
			422,
			'webauthnUserId must be a 43-character base64url handle',
			'webauthnUserId'
		);
	}
	const passkeys = validatePasskeys(
		bucket,
		id,
		input.webauthnUserId,
		input.passkeys
	);

	const store = getUserStore(bucket._id);
	const passkeyStore = getPasskeyStore();

	if (await store.find(id)) {
		throw new EndUserError(409, 'id already exists', 'id');
	}
	if (await store.findByEmail(email)) {
		throw new EndUserError(409, 'email already exists', 'email');
	}
	if (input.userName !== undefined) {
		const { users } = await store.query(
			{ userName: input.userName },
			{ startIndex: 1, count: 1 }
		);
		if (users.length > 0) {
			throw new EndUserError(409, 'userName already exists', 'userName');
		}
	}
	for (const pk of passkeys) {
		if (await passkeyStore.findByCredential(bucket._id, pk.credentialId)) {
			throw new EndUserError(
				409,
				'passkey credentialId already exists',
				'passkeys'
			);
		}
	}

	await record();

	const created = await store
		.create(email, storedPassword, input.verified === true, id, {
			active: input.active ?? true,
			passwordSet,
			...(input.lazyPasswordPending === true
				? { lazyPasswordPending: true as const }
				: {}),
			userName: input.userName,
			profile: input.profile,
			claims: input.claims,
			federated,
			totp,
			webauthnUserId: input.webauthnUserId
		})
		.catch(duplicateAsError);

	const insertedPasskeys: Passkey[] = [];
	try {
		for (const pk of passkeys) {
			const result = await passkeyStore.create(pk);
			if (result === 'exists') {
				throw new EndUserError(
					409,
					'passkey credentialId already exists',
					'passkeys'
				);
			}
			insertedPasskeys.push(pk);
		}
	} catch (error) {
		for (const pk of insertedPasskeys) {
			await passkeyStore.remove(bucket._id, created._id, pk._id);
		}
		await store.destroy(created._id);
		throw error;
	}

	return created;
}
