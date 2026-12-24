import { beforeAll, describe, expect, it, spyOn } from 'bun:test';
import crypto from 'node:crypto';

import bootstrap, { agent } from '../test_helper.js';
import { getBucketStore, getUserStore } from 'lib/adapters/index.ts';
import type { UserBucket } from 'lib/adapters/types.ts';
import {
	hashPassword,
	validatePasswordHash,
	verifyPassword
} from 'lib/helpers/password.ts';
import { AuthorizationRequest } from '../AuthorizationRequest.ts';
import { elysia } from 'lib/index.ts';

function makePbkdf2Hash(
	plain: string,
	digest: 'sha256' | 'sha512',
	iterations = 10_000
): string {
	const salt = crypto.randomBytes(16);
	const key = crypto.pbkdf2Sync(plain, salt, iterations, 32, digest);
	return `$pbkdf2-${digest}$i=${String(iterations)}$${salt.toString('base64')}$${key.toString('base64')}`;
}

function makeScryptHash(plain: string, ln = 12, r = 8, p = 1): string {
	const salt = crypto.randomBytes(16);
	const key = crypto.scryptSync(plain, salt, 32, { N: 2 ** ln, r, p });
	return `$scrypt$ln=${String(ln)},r=${String(r)},p=${String(p)}$${salt.toString('base64')}$${key.toString('base64')}`;
}

function makeFirebaseScryptHash(
	plain: string,
	rounds = 8,
	memCost = 10
): string {
	const signerKey = crypto.randomBytes(32);
	const saltSep = Buffer.from('Bw==', 'base64');
	const salt = crypto.randomBytes(12);
	const derivedKey = crypto.scryptSync(
		plain,
		Buffer.concat([salt, saltSep]),
		32,
		{ N: 2 ** memCost, r: rounds, p: 1 }
	);
	const cipher = crypto.createCipheriv(
		'aes-256-ctr',
		derivedKey,
		Buffer.alloc(16, 0)
	);
	const digest = Buffer.concat([cipher.update(signerKey), cipher.final()]);
	return `$firebase-scrypt$r=${String(rounds)},m=${String(memCost)},sk=${signerKey.toString('base64')},ss=${saltSep.toString('base64')}$${salt.toString('base64')}$${digest.toString('base64')}`;
}

async function signInWithPassword(
	email: string,
	password: string
): Promise<Response> {
	const verifier = crypto.randomBytes(32).toString('base64url');
	const challenge = crypto
		.createHash('sha256')
		.update(verifier)
		.digest('base64url');
	const auth = new AuthorizationRequest({
		client_id: 'pw-migration-client',
		redirect_uri: 'https://app.example.com/callback',
		scope: 'openid',
		response_type: 'code',
		code_challenge: challenge,
		code_challenge_method: 'S256'
	});
	const authResult = await agent.auth.get({ query: auth.params });
	const authRes = authResult.response;
	const location = authRes.headers.get('location');
	if (!location) {
		throw new Error(
			`expected location header from /auth, got ${String(authRes.status)}: data=${JSON.stringify(authResult.data)} error=${JSON.stringify(authResult.error)}`
		);
	}
	const cookie = authRes.headers
		.getSetCookie()
		.map((c) => c.split(';')[0])
		.join('; ');
	const uidMatch = /\/(?:interaction|ui)\/([^/?]+)/.exec(location);
	const uid = uidMatch?.[1] ?? '';
	if (!uid) {
		throw new Error(
			`expected interaction redirect, got ${String(authRes.status)} location=${location}`
		);
	}
	return elysia.handle(
		new Request(`http://e.ly/ui/${uid}/login`, {
			method: 'POST',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				cookie
			},
			body: new URLSearchParams({ username: email, password }).toString(),
			redirect: 'manual'
		})
	);
}

/**
 * @proves Imported passwords across Argon2, bcrypt, PBKDF2-SHA256/512, scrypt, and Firebase scrypt
 * authenticate users immediately without resets, transparently upgrade non-native hashes to native
 * Argon2id on first success, reject weak/malformed/out-of-bounds hashes, survive transient upgrade
 * write failures, and never overwrite a concurrently reset password.
 */
describe('multi-format imported password verification', () => {
	let defaultBucket: UserBucket;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'password_verification' });
		defaultBucket =
			(await getBucketStore().find('redfox')) ??
			(await getBucketStore().create({
				_id: 'redfox',
				name: 'Default',
				ownerGroupId: 'grp-default'
			}));
	});

	it('accepts valid passwords and rejects wrong passwords across all five modern hash families', async () => {
		const secret = 'correct horse battery staple!';
		const hashes: Array<[string, string, boolean]> = [
			['argon2id-native', await hashPassword(secret), false],
			[
				'argon2i',
				await Bun.password.hash(secret, { algorithm: 'argon2i' }),
				true
			],
			[
				'argon2d',
				await Bun.password.hash(secret, { algorithm: 'argon2d' }),
				true
			],
			[
				'bcrypt-2b',
				await Bun.password.hash(secret, { algorithm: 'bcrypt', cost: 10 }),
				true
			],
			['pbkdf2-sha256', makePbkdf2Hash(secret, 'sha256'), true],
			['pbkdf2-sha512', makePbkdf2Hash(secret, 'sha512'), true],
			['scrypt', makeScryptHash(secret), true],
			['firebase-scrypt', makeFirebaseScryptHash(secret), true]
		];

		for (const [_name, hash, expectRehash] of hashes) {
			const ok = await verifyPassword(secret, hash);
			expect(ok.valid).toBe(true);
			expect(ok.needsRehash).toBe(expectRehash);

			const bad = await verifyPassword('wrong-password', hash);
			expect(bad.valid).toBe(false);
			expect(bad.needsRehash).toBe(false);
		}
	});

	it('rejects weak legacy hashes, uppercase markers, reordered parameters, masked secrets, and unsafe cost bounds', () => {
		const rejected = [
			'',
			'plaintext-password',
			'********',
			'REDACTED',
			'$md5$salt$deadbeef',
			'$sha1$salt$deadbeef',
			'$sha256$salt$deadbeef',
			'$PBKDF2-SHA256$i=10000$AAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
			'$pbkdf2-sha256$i=100$AAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
			'$scrypt$r=8,ln=12,p=1$AAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
			'$scrypt$ln=20,r=8,p=1$AAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
			'$2b$04$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy',
			'$2b$18$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy',
			'$argon2id$v=19$m=999999,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNo'
		];
		for (const hash of rejected) {
			expect(validatePasswordHash(hash).ok).toBe(false);
		}
	});

	it('upgrades a non-native imported hash to native Argon2id on first valid sign-in', async () => {
		const email = `upgrade-${crypto.randomUUID().slice(0, 6)}@example.com`;
		const secret = 'MigrationPass123!';
		const oldHash = makePbkdf2Hash(secret, 'sha256');
		const store = getUserStore(defaultBucket._id);
		const user = await store.create(email, oldHash, true, undefined, {
			passwordSet: true
		});

		const first = await signInWithPassword(email, secret);
		expect(first.status).toBe(303);
		expect(first.headers.get('location')).toBeTruthy();

		const after = await store.find(user._id);
		expect(after?.password).not.toBe(oldHash);
		expect(after?.password.startsWith('$argon2id$')).toBe(true);

		const second = await signInWithPassword(email, secret);
		expect(second.status).toBe(303);
		expect(second.headers.get('location')).toBeTruthy();
	});

	it('completes sign-in without corrupting the stored hash when transparent upgrade fails transiently', async () => {
		const email = `transient-${crypto.randomUUID().slice(0, 6)}@example.com`;
		const secret = 'TransientPass123!';
		const oldHash = makeScryptHash(secret);
		const store = getUserStore(defaultBucket._id);
		const user = await store.create(email, oldHash, true, undefined, {
			passwordSet: true
		});

		const casSpy = spyOn(store, 'compareAndSwapPassword').mockRejectedValueOnce(
			new Error('db write unavailable')
		);
		try {
			const res = await signInWithPassword(email, secret);
			expect(res.status).toBe(303);
			expect(res.headers.get('location')).toBeTruthy();
		} finally {
			casSpy.mockRestore();
		}

		expect((await store.find(user._id))?.password).toBe(oldHash);
	});

	it('preserves a concurrently reset password instead of overwriting it during hash upgrade', async () => {
		const store = getUserStore(defaultBucket._id);
		const email = `cas-${crypto.randomUUID().slice(0, 6)}@example.com`;
		const imported = makePbkdf2Hash('OldPass123!', 'sha256');
		const reset = await hashPassword('NewResetPass456!');
		const user = await store.create(email, imported, true, undefined, {
			passwordSet: true
		});

		await store.update(user._id, { password: reset });
		const swapped = await store.compareAndSwapPassword(
			user._id,
			imported,
			await hashPassword('OldPass123!')
		);
		expect(swapped).toBe(false);
		expect((await store.find(user._id))?.password).toBe(reset);
	});
});
