import { beforeAll, describe, expect, it, spyOn } from 'bun:test';
import crypto from 'node:crypto';

import bootstrap from '../test_helper.js';
import {
	getBucketStore,
	getPasskeyStore,
	getSealingStore,
	getUserStore
} from 'lib/adapters/index.ts';
import type { UserBucket } from 'lib/adapters/types.ts';
import { ADMIN_BUCKET_ID } from 'lib/admin/consts.ts';
import { presentUser } from 'lib/admin/users-end/routes.ts';
import { bindingOf } from 'lib/consts/sealed_fields.ts';
import { importEndUser } from 'lib/end_users/import.ts';
import { hashPassword } from 'lib/helpers/password.ts';
import { rpIdFor } from 'lib/passkeys/relying_party.ts';
import { SEALED_PREFIX } from 'lib/sealing/seal.ts';
import { encodeBase32 } from 'lib/totp/base32.ts';
import { hotp, stepFor } from 'lib/totp/code.ts';
import { verifyForAccount } from 'lib/totp/verify.ts';
import { decodeProtectedHeader } from 'jose';

function randomHandle(): string {
	return crypto.randomBytes(32).toString('base64url');
}

function validPasskey(rpId: string, credentialId?: string) {
	return {
		credentialId: credentialId ?? crypto.randomBytes(24).toString('base64url'),
		publicKey: crypto.randomBytes(64).toString('base64url'),
		rpId,
		counter: 0,
		backupEligible: true,
		backedUp: false,
		transports: ['internal'] as const,
		aaguid: '00000000-0000-0000-0000-000000000000',
		name: 'Laptop Passkey'
	};
}

/**
 * @proves Importing an end user preserves its exact sub, keeps email verification honest (default false),
 * accepts pre-hashed passwords or marks password-less accounts explicitly, preserves federated links and
 * sealed Base32 TOTP factors (never exposed on reads), admits passkeys only when rpId matches the project,
 * and rolls back atomically on collisions, reserved claims, or forbidden project targets.
 */
describe('end-user import primitive', () => {
	let bucket: UserBucket;
	let adminBucket: UserBucket;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'end_user_import' });
		bucket = await getBucketStore().create({
			name: 'End User Import Project',
			slug: `eu-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-eu'
		});
		adminBucket =
			(await getBucketStore().find(ADMIN_BUCKET_ID)) ??
			(await getBucketStore().create({
				_id: ADMIN_BUCKET_ID,
				name: 'Administrators',
				ownerGroupId: 'system'
			}));
	});

	it('preserves sub, profile, claims, federated link, and sealed TOTP secret while defaulting verified to false', async () => {
		const sub = `legacy-sub-${crypto.randomUUID().slice(0, 8)}`;
		const email = `Alice-${crypto.randomUUID().slice(0, 6)}@Example.COM`;
		const rawBytes = crypto.randomBytes(20);
		const rawSecret = encodeBase32(rawBytes);
		const hash = await hashPassword('ImportedPass123!');
		let recorded = 0;

		const created = await importEndUser(
			bucket,
			{
				id: sub,
				email,
				passwordHash: hash,
				userName: `alice_${crypto.randomUUID().slice(0, 6)}`,
				profile: { displayName: 'Alice Imported' },
				claims: { department: 'platform' },
				federated: [{ providerId: 'google', sub: 'g-12345' }],
				totp: { secret: rawSecret, via: 'self' }
			},
			async () => {
				recorded += 1;
			}
		);

		expect(recorded).toBe(1);
		expect(created._id).toBe(sub);
		expect(created.email).toBe(email.toLowerCase());
		expect(created.verified).toBe(false);
		expect(created.passwordSet).toBe(true);
		expect(created.claims).toEqual({ department: 'platform' });

		const linked = await getUserStore(bucket._id).findByFederatedIdentity(
			'google',
			'g-12345'
		);
		expect(linked?._id).toBe(sub);

		// Verify raw stored totp.secret is sealed and AAD-bound to this exact bucket and userId.
		const leaves = (await getSealingStore().scan('totpSecret')).filter(
			(leaf) =>
				leaf.target.kind === 'totpSecret' &&
				leaf.target.bucketId === bucket._id &&
				leaf.target.userId === sub
		);
		expect(leaves.length).toBe(1);
		const rawStored = String(leaves[0].value);
		expect(rawStored.startsWith(SEALED_PREFIX)).toBe(true);
		expect(rawStored).not.toContain(rawSecret);
		const header = decodeProtectedHeader(rawStored.slice(SEALED_PREFIX.length));
		expect(header.bnd).toBe(bindingOf(leaves[0].target));

		// Verify TOTP verification succeeds using the imported secret (opened transparently on read).
		const currentCode = hotp(rawBytes, stepFor(Math.floor(Date.now() / 1000)));
		const verified = await verifyForAccount(bucket._id, sub, currentCode);
		expect(verified.ok).toBe(true);

		// Verify read projection strips password, totp.secret, and webauthnUserId.
		const projected = JSON.stringify(presentUser(created));
		expect(projected).not.toContain(rawSecret);
		expect(projected).not.toContain(hash);
		expect(presentUser(created).totpEnrolled).toBe(true);
	});

	it('marks accounts without passwordHash as password-less and honors explicit verified true', async () => {
		const sub = `nopw-${crypto.randomUUID().slice(0, 8)}`;
		const created = await importEndUser(
			bucket,
			{
				id: sub,
				email: `${sub}@example.com`,
				verified: true
			},
			async () => {}
		);
		expect(created.verified).toBe(true);
		expect(created.passwordSet).toBe(false);
	});

	it('imports passkeys when rpId matches the project domain and refuses mismatches', async () => {
		const rpId = rpIdFor(bucket);
		const sub = `pk-${crypto.randomUUID().slice(0, 8)}`;
		const pk = validPasskey(rpId);
		const handle = randomHandle();

		await importEndUser(
			bucket,
			{
				id: sub,
				email: `${sub}@example.com`,
				webauthnUserId: handle,
				passkeys: [pk]
			},
			async () => {}
		);

		const storedPasskeys = await getPasskeyStore().listOf(bucket._id, sub);
		expect(storedPasskeys.length).toBe(1);
		expect(storedPasskeys[0].credentialId).toBe(pk.credentialId);
		expect(storedPasskeys[0].createdVia).toBe('migration');

		const mismatchSub = `pk-bad-${crypto.randomUUID().slice(0, 8)}`;
		await expect(
			importEndUser(
				bucket,
				{
					id: mismatchSub,
					email: `${mismatchSub}@example.com`,
					webauthnUserId: randomHandle(),
					passkeys: [validPasskey('other.example.com')]
				},
				async () => {}
			)
		).rejects.toMatchObject({ status: 422, field: 'passkeys' });
		expect(await getUserStore(bucket._id).find(mismatchSub)).toBeNull();
	});

	it('rolls back atomically when a passkey insert collides after user creation', async () => {
		const rpId = rpIdFor(bucket);
		const sub = `rb-${crypto.randomUUID().slice(0, 8)}`;
		const pk1 = validPasskey(rpId);
		const pk2 = validPasskey(rpId);
		const passkeyStore = getPasskeyStore();
		const createSpy = spyOn(passkeyStore, 'create')
			.mockResolvedValueOnce('created')
			.mockResolvedValueOnce('exists');

		try {
			await expect(
				importEndUser(
					bucket,
					{
						id: sub,
						email: `${sub}@example.com`,
						webauthnUserId: randomHandle(),
						passkeys: [pk1, pk2]
					},
					async () => {}
				)
			).rejects.toMatchObject({ status: 409, field: 'passkeys' });
		} finally {
			createSpy.mockRestore();
		}

		expect(await getUserStore(bucket._id).find(sub)).toBeNull();
		expect(await passkeyStore.listOf(bucket._id, sub)).toEqual([]);
	});

	it('refuses reserved claims, duplicate sub/email, masked totp secret, and administrators project before recording audit', async () => {
		const existingSub = `dup-${crypto.randomUUID().slice(0, 8)}`;
		const existingEmail = `${existingSub}@example.com`;
		await importEndUser(
			bucket,
			{ id: existingSub, email: existingEmail },
			async () => {}
		);

		let recorded = 0;
		const record = async () => {
			recorded += 1;
		};

		await expect(
			importEndUser(
				bucket,
				{ id: existingSub, email: `other-${existingEmail}` },
				record
			)
		).rejects.toMatchObject({ status: 409, field: 'id' });

		await expect(
			importEndUser(
				bucket,
				{ id: `other-${existingSub}`, email: existingEmail },
				record
			)
		).rejects.toMatchObject({ status: 409, field: 'email' });

		await expect(
			importEndUser(
				bucket,
				{
					id: `res-${crypto.randomUUID().slice(0, 6)}`,
					email: `res-${crypto.randomUUID().slice(0, 6)}@example.com`,
					claims: { sub: 'spoofed' }
				},
				record
			)
		).rejects.toMatchObject({ status: 422, field: 'claims' });

		await expect(
			importEndUser(
				bucket,
				{
					id: `mask-${crypto.randomUUID().slice(0, 6)}`,
					email: `mask-${crypto.randomUUID().slice(0, 6)}@example.com`,
					totp: { secret: '********' }
				},
				record
			)
		).rejects.toMatchObject({ status: 422, field: 'totp.secret' });

		await expect(
			importEndUser(
				adminBucket,
				{
					id: `adm-${crypto.randomUUID().slice(0, 6)}`,
					email: `adm-${crypto.randomUUID().slice(0, 6)}@example.com`
				},
				record
			)
		).rejects.toMatchObject({ status: 403 });

		expect(recorded).toBe(0);
	});
});
