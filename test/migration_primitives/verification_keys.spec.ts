import {
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
	spyOn
} from 'bun:test';
import crypto from 'node:crypto';
import * as jose from 'jose';

import bootstrap from '../test_helper.js';
import { elysia } from 'lib/index.ts';
import { getBucketKeysStore, getBucketStore } from 'lib/adapters/index.ts';
import type { UserBucket } from 'lib/adapters/types.ts';
import { ADMIN_BUCKET_ID } from 'lib/admin/consts.ts';
import {
	generateKey,
	KeyActionRefused,
	listKeys,
	MAX_VERIFICATION_KEYS,
	promoteKey,
	retireKey,
	revokeKey,
	rotateKey,
	type KeyOwner
} from 'lib/admin/key_lifecycle.ts';
import {
	forgetIssuerKeys,
	invalidateBucketKeys,
	keysFor
} from 'lib/keys/issuer_keys.ts';
import { importVerificationKey } from 'lib/keys/verification_import.ts';
import { present } from '../shape.ts';

function ownerFor(
	bucket: UserBucket,
	audits: Array<{ verb: string; kid: string; keys?: Record<string, string> }>
): KeyOwner {
	return {
		id: bucket._id,
		audit: async (verb, kid, keys) => {
			audits.push({ verb, kid, ...(keys ? { keys } : {}) });
		},
		invalidate: () => invalidateBucketKeys(bucket._id)
	};
}

/**
 * @proves Imported verification-only public keys are published in a project's JWKS and validate external JWTs
 * for their bounded retention window (1–168 h), never sign or promote, expire automatically, revoke immediately
 * without generating a replacement signer, and keep their own 12-key capacity independent of native signing keys.
 */
describe('verification-only public keys', () => {
	let nowSpy: ReturnType<typeof spyOn<typeof Date, 'now'>> | undefined;
	let bucket: UserBucket;
	let rootBucket: UserBucket;
	let adminBucket: UserBucket;
	let audits: Array<{
		verb: string;
		kid: string;
		keys?: Record<string, string>;
	}>;

	beforeAll(async () => {
		await bootstrap(import.meta.url, {
			config: 'verification_keys'
		});
	});

	beforeEach(async () => {
		audits = [];
		const suffix = crypto.randomUUID().slice(0, 8);
		bucket = await getBucketStore().create({
			name: `Migration ${suffix}`,
			slug: `mig-${suffix}`,
			ownerGroupId: 'grp-mig'
		});
		rootBucket = await getBucketStore().create({
			name: `Root ${suffix}`,
			ownerGroupId: 'grp-mig'
		});
		adminBucket =
			(await getBucketStore().find(ADMIN_BUCKET_ID)) ??
			(await getBucketStore().create({
				_id: ADMIN_BUCKET_ID,
				name: 'Administrators',
				ownerGroupId: 'system'
			}));
	});

	afterEach(() => {
		nowSpy?.mockRestore();
		nowSpy = undefined;
		forgetIssuerKeys();
	});

	it('publishes imported RSA, EC, and OKP public keys in JWKS and verifies external JWTs while keeping signing on native keys', async () => {
		const rsa = await jose.generateKeyPair('RS256', {
			modulusLength: 2048,
			extractable: true
		});
		const ec = await jose.generateKeyPair('ES256', { extractable: true });
		const okp = await jose.generateKeyPair('EdDSA', {
			crv: 'Ed25519',
			extractable: true
		});

		const rsaPub = {
			...(await jose.exportJWK(rsa.publicKey)),
			kid: 'old-rsa-1',
			alg: 'RS256'
		};
		const ecPub = {
			...(await jose.exportJWK(ec.publicKey)),
			kid: 'old-ec-1',
			alg: 'ES256'
		};
		const okpPub = {
			...(await jose.exportJWK(okp.publicKey)),
			kid: 'old-okp-1',
			alg: 'EdDSA'
		};

		for (const [jwk, sourceIssuer] of [
			[rsaPub, 'https://old.example.com'],
			[ecPub, 'https://old.example.com'],
			[okpPub, 'https://old.example.com']
		] as const) {
			const view = await importVerificationKey(
				bucket,
				{ jwk, retentionHours: 12, sourceIssuer },
				async (kid, detail) => {
					audits.push({
						verb: 'import',
						kid,
						keys: {
							expiresAt: detail.expiresAt,
							...(detail.sourceIssuer
								? { sourceIssuer: detail.sourceIssuer }
								: {})
						}
					});
				}
			);
			expect(view.state).toBe('verify_only');
			expect(view.sourceIssuer).toBe(sourceIssuer);
			expect(view.expiresAt).toBeInstanceOf(Date);
		}

		expect(audits.map((a) => a.kid)).toEqual([
			'old-rsa-1',
			'old-ec-1',
			'old-okp-1'
		]);

		const response = await elysia.handle(
			new Request(`http://localhost:3000/${bucket.slug ?? ''}/jwks`)
		);
		expect(response.status).toBe(200);
		const jwks = (await response.json()) as {
			keys: Array<{ kid: string; d?: string; p?: string }>;
		};
		const kids = jwks.keys.map((k) => k.kid);
		expect(kids).toContain('old-rsa-1');
		expect(kids).toContain('old-ec-1');
		expect(kids).toContain('old-okp-1');
		expect(jwks.keys.every((k) => k.d === undefined && k.p === undefined)).toBe(
			true
		);

		const issuerKeys = await keysFor(bucket);
		// Native signer was auto-created even though verify_only keys were imported first.
		const signers = issuerKeys.signing.selectForSign({ alg: 'RS256' });
		expect(signers.length).toBeGreaterThanOrEqual(1);
		expect(
			signers.some((k) =>
				['old-rsa-1', 'old-ec-1', 'old-okp-1'].includes(k.kid ?? '')
			)
		).toBe(false);
		expect(
			issuerKeys.verification.selectForVerify({
				kid: 'old-rsa-1',
				alg: 'RS256'
			}).length
		).toBe(1);
		expect(
			issuerKeys.verification.selectForVerify({
				kid: 'old-ec-1',
				alg: 'ES256'
			}).length
		).toBe(1);
		expect(
			issuerKeys.verification.selectForVerify({
				kid: 'old-okp-1',
				alg: 'EdDSA'
			}).length
		).toBe(1);

		const jwksSet = jose.createLocalJWKSet(jwks);
		for (const [priv, alg, kid] of [
			[rsa.privateKey, 'RS256', 'old-rsa-1'],
			[ec.privateKey, 'ES256', 'old-ec-1'],
			[okp.privateKey, 'EdDSA', 'old-okp-1']
		] as const) {
			const jwt = await new jose.SignJWT({ sub: 'alice' })
				.setProtectedHeader({ alg, kid })
				.setIssuer('https://old.example.com')
				.setIssuedAt()
				.setExpirationTime('1h')
				.sign(priv);
			const verified = await jose.jwtVerify(jwt, jwksSet);
			expect(verified.payload.sub).toBe('alice');
		}
	});

	it('refuses private key material, weak RSA keys, invalid retention bounds, and duplicate kids', async () => {
		const rsa = await jose.generateKeyPair('RS256', {
			modulusLength: 2048,
			extractable: true
		});
		const rsaPriv = {
			...(await jose.exportJWK(rsa.privateKey)),
			kid: 'priv-rsa',
			alg: 'RS256'
		};
		const rsaPub = {
			...(await jose.exportJWK(rsa.publicKey)),
			kid: 'dup-rsa',
			alg: 'RS256'
		};

		await expect(
			importVerificationKey(bucket, { jwk: rsaPriv }, async () => {})
		).rejects.toMatchObject({ detail: { reason: 'private_key_forbidden' } });

		for (const badRetention of [
			0,
			0.5,
			-1,
			169,
			Number.NaN,
			Number.POSITIVE_INFINITY
		]) {
			await expect(
				importVerificationKey(
					bucket,
					{ jwk: rsaPub, retentionHours: badRetention },
					async () => {}
				)
			).rejects.toMatchObject({ detail: { reason: 'invalid_retention' } });
		}

		await importVerificationKey(bucket, { jwk: rsaPub }, async () => {});
		await expect(
			importVerificationKey(bucket, { jwk: rsaPub }, async () => {})
		).rejects.toMatchObject({ detail: { reason: 'kid_exists' } });

		const shortRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
		const shortPub = {
			...shortRsa.publicKey.export({ format: 'jwk' }),
			kid: 'weak-rsa',
			alg: 'RS256'
		};
		await expect(
			importVerificationKey(bucket, { jwk: shortPub }, async () => {})
		).rejects.toMatchObject({ detail: { reason: 'invalid_public_jwk' } });
	});

	it('refuses importing into the administrators project, root-served projects, or projects scheduled for deletion', async () => {
		const ec = await jose.generateKeyPair('ES256', { extractable: true });
		const ecPub = {
			...(await jose.exportJWK(ec.publicKey)),
			kid: 'target-check',
			alg: 'ES256'
		};

		await expect(
			importVerificationKey(adminBucket, { jwk: ecPub }, async () => {})
		).rejects.toMatchObject({ status: 403 });

		await expect(
			importVerificationKey(rootBucket, { jwk: ecPub }, async () => {})
		).rejects.toMatchObject({ status: 409 });

		const deleting: UserBucket = {
			...bucket,
			deletion: {
				scheduledAt: new Date(),
				purgeAt: new Date(Date.now() + 86_400_000),
				scheduledBy: { userId: 'admin-1', email: 'admin@example.com' }
			}
		};
		await expect(
			importVerificationKey(deleting, { jwk: ecPub }, async () => {})
		).rejects.toMatchObject({ status: 409 });
	});

	it('refuses promote and retire on a verify-only key, expires it automatically, and revokes immediately without generating a replacement signer', async () => {
		let fakeNow = Date.now();
		nowSpy = spyOn(Date, 'now').mockImplementation(() => fakeNow);
		const ec = await jose.generateKeyPair('ES256', { extractable: true });
		const ecPub = {
			...(await jose.exportJWK(ec.publicKey)),
			kid: 'expiring-ec',
			alg: 'ES256'
		};
		const owner = ownerFor(bucket, audits);

		await importVerificationKey(
			bucket,
			{ jwk: ecPub, retentionHours: 1 },
			async () => {}
		);

		await expect(promoteKey(owner, 'expiring-ec')).rejects.toMatchObject({
			detail: { reason: 'not_promotable' }
		});
		await expect(
			retireKey(owner, 'expiring-ec', 'expiring-ec')
		).rejects.toMatchObject({
			detail: { reason: 'use_revoke' }
		});

		const revoked = await revokeKey(owner, 'expiring-ec', 'expiring-ec');
		expect(revoked.state).toBe('revoked');
		expect(revoked.replacementGenerated).toBe(false);
		expect(
			(await listKeys(owner)).keys.some((k) => k.kid === 'expiring-ec')
		).toBe(false);

		// A revoked kid stays reserved and cannot be re-imported.
		await expect(
			importVerificationKey(bucket, { jwk: ecPub }, async () => {})
		).rejects.toMatchObject({ detail: { reason: 'kid_exists' } });

		const ec2 = await jose.generateKeyPair('ES256', { extractable: true });
		const ec2Pub = {
			...(await jose.exportJWK(ec2.publicKey)),
			kid: 'auto-expire-ec',
			alg: 'ES256'
		};
		await importVerificationKey(
			bucket,
			{ jwk: ec2Pub, retentionHours: 1 },
			async () => {}
		);
		expect(
			(await keysFor(bucket)).publicJWKS.keys.some(
				(k) => k.kid === 'auto-expire-ec'
			)
		).toBe(true);

		fakeNow += 3_600_000 + 1000;
		forgetIssuerKeys();
		const afterExpiry = await keysFor(bucket);
		expect(
			afterExpiry.publicJWKS.keys.some((k) => k.kid === 'auto-expire-ec')
		).toBe(false);
		expect(
			(await listKeys(owner)).keys.some((k) => k.kid === 'auto-expire-ec')
		).toBe(false);
	});

	it('enforces an independent 12-key verification limit without reducing native signing-key capacity', async () => {
		const owner = ownerFor(bucket, audits);
		for (let i = 0; i < MAX_VERIFICATION_KEYS; i++) {
			const pair = await jose.generateKeyPair('ES256', { extractable: true });
			const jwk = {
				...(await jose.exportJWK(pair.publicKey)),
				kid: `vk-${String(i)}`,
				alg: 'ES256'
			};
			await importVerificationKey(bucket, { jwk }, async () => {});
		}

		const overflow = await jose.generateKeyPair('ES256', { extractable: true });
		const overflowJwk = {
			...(await jose.exportJWK(overflow.publicKey)),
			kid: 'vk-overflow',
			alg: 'ES256'
		};
		await expect(
			importVerificationKey(bucket, { jwk: overflowJwk }, async () => {})
		).rejects.toBeInstanceOf(KeyActionRefused);

		// Native signing-key generation and rotation remain unaffected despite 12 active verify-only keys.
		const generated = await generateKey(owner, 'RS256');
		expect(generated.state).toBe('published');
		const rotated = await rotateKey(owner, 'ES256');
		expect(present(rotated.generated, 'generated kid')).toBeTruthy();

		const stored = await getBucketKeysStore().listByBucket(bucket._id);
		expect(stored.filter((k) => k.state === 'verify_only').length).toBe(
			MAX_VERIFICATION_KEYS
		);
	});
});
