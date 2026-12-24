import { getBucketKeysStore } from '../adapters/index.js';
import type { BucketKey, UserBucket } from '../adapters/types.js';
import { isAddressable } from '../admin/auth/bucketAddress.js';
import { ADMIN_BUCKET_ID } from '../admin/consts.js';
import {
	DEFAULT_VERIFICATION_KEY_RETENTION_HOURS,
	KeyActionRefused,
	MAX_VERIFICATION_KEY_RETENTION_HOURS,
	MAX_VERIFICATION_KEYS,
	MIN_VERIFICATION_KEY_RETENTION_HOURS,
	type KeyView
} from '../admin/key_lifecycle.js';
import { verifyPublicJWK } from '../configs/verifyJWKs.js';
import { ensureBucketKey, invalidateBucketKeys } from './issuer_keys.js';

export interface ImportVerificationKeyInput {
	jwk: unknown;
	retentionHours?: number;
	sourceIssuer?: string;
}

export type VerificationKeyAudit = (
	kid: string,
	detail: { expiresAt: string; sourceIssuer?: string }
) => Promise<unknown>;

function viewOf(key: BucketKey): KeyView {
	return {
		kid: key.kid,
		kty: key.jwk.kty,
		alg: key.alg,
		use: 'sig',
		state: key.state,
		createdAt: key.createdAt,
		stateChangedAt: key.stateChangedAt,
		...(key.expiresAt ? { expiresAt: key.expiresAt } : {}),
		...(key.sourceIssuer ? { sourceIssuer: key.sourceIssuer } : {})
	};
}

/*
 * Imports a public verification-only signature key from a former issuer for a bounded migration window
 * (specs/148). Private material is rejected outright; the key can never sign or be promoted, expires
 * automatically at `expiresAt`, and is capped independently from native signing keys.
 */
export async function importVerificationKey(
	bucket: UserBucket,
	input: ImportVerificationKeyInput,
	audit: VerificationKeyAudit
): Promise<KeyView> {
	if (bucket._id === ADMIN_BUCKET_ID) {
		throw new KeyActionRefused(
			403,
			"the administrators' project cannot import verification keys",
			{ reason: 'admin_bucket_forbidden' }
		);
	}
	if (!isAddressable(bucket)) {
		throw new KeyActionRefused(
			409,
			'root-served projects share instance keys and cannot import per-project verification keys',
			{ reason: 'not_addressable' }
		);
	}
	if (bucket.deletion !== undefined) {
		throw new KeyActionRefused(409, 'this project is scheduled for deletion', {
			reason: 'project_scheduled_for_deletion'
		});
	}

	const checked = verifyPublicJWK(input.jwk);
	if (!checked.ok) {
		throw new KeyActionRefused(422, checked.message, {
			reason: checked.reason
		});
	}

	const retentionHours =
		input.retentionHours ?? DEFAULT_VERIFICATION_KEY_RETENTION_HOURS;
	if (
		typeof retentionHours !== 'number' ||
		!Number.isFinite(retentionHours) ||
		retentionHours < MIN_VERIFICATION_KEY_RETENTION_HOURS ||
		retentionHours > MAX_VERIFICATION_KEY_RETENTION_HOURS
	) {
		throw new KeyActionRefused(
			422,
			`retentionHours must be between ${String(MIN_VERIFICATION_KEY_RETENTION_HOURS)} and ${String(MAX_VERIFICATION_KEY_RETENTION_HOURS)}`,
			{ reason: 'invalid_retention' }
		);
	}

	const sourceIssuer =
		input.sourceIssuer !== undefined && input.sourceIssuer.trim() !== ''
			? input.sourceIssuer.trim()
			: undefined;

	const store = getBucketKeysStore();
	const existing = await store.listByBucket(bucket._id);
	if (existing.some((key) => key.kid === checked.key.kid)) {
		throw new KeyActionRefused(
			409,
			`a key with kid '${checked.key.kid}' already exists in this project`,
			{ reason: 'kid_exists' }
		);
	}

	const now = Date.now();
	const activeVerificationKeys = existing.filter(
		(key) =>
			key.state === 'verify_only' &&
			key.expiresAt !== undefined &&
			now < key.expiresAt.getTime()
	).length;
	if (activeVerificationKeys >= MAX_VERIFICATION_KEYS) {
		throw new KeyActionRefused(
			409,
			`${String(MAX_VERIFICATION_KEYS)} active verification keys are already held`,
			{ reason: 'verification_key_limit' }
		);
	}

	if (!existing.some((key) => key.state !== 'verify_only')) {
		await ensureBucketKey(bucket._id);
	}

	const createdAt = new Date(now);
	const expiresAt = new Date(now + retentionHours * 3_600_000);
	await audit(checked.key.kid, {
		expiresAt: expiresAt.toISOString(),
		...(sourceIssuer ? { sourceIssuer } : {})
	});

	const record: BucketKey = {
		_id: `${bucket._id} ${checked.key.kid}`,
		bucketId: bucket._id,
		kid: checked.key.kid,
		jwk: checked.key,
		alg: checked.key.alg,
		use: 'sig',
		state: 'verify_only',
		createdAt,
		stateChangedAt: createdAt,
		expiresAt,
		...(sourceIssuer ? { sourceIssuer } : {})
	};
	const inserted = await store.createIfAbsent(record);
	if (!inserted) {
		throw new KeyActionRefused(
			409,
			`a key with kid '${checked.key.kid}' already exists in this project`,
			{ reason: 'kid_exists' }
		);
	}
	invalidateBucketKeys(bucket._id);
	return viewOf(record);
}
