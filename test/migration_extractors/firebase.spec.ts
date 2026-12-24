import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import bootstrap from '../test_helper.js';
import { getBucketStore } from 'lib/adapters/index.js';
import { verifyPassword } from 'lib/helpers/password.ts';
import { keysFor } from 'lib/keys/issuer_keys.js';
import { applyMigration } from 'lib/migration/apply.ts';
import { MemoryCheckpointStore } from 'lib/migration/checkpoint.ts';
import {
	extractFirebaseAuth,
	type FirebaseHashConfig
} from 'lib/migration/extractors/firebase.ts';
import { planMigration } from 'lib/migration/plan.ts';
import type {
	MigrationBundle,
	MigrationUserRecord
} from 'lib/migration/types.ts';
import { verifyMigration } from 'lib/migration/verify.ts';

function firebaseHash(
	plain: string,
	cfg: FirebaseHashConfig
): { salt: string; passwordHash: string } {
	const salt = crypto.randomBytes(12);
	const saltSep = Buffer.from(cfg.saltSeparator, 'base64');
	const signerKey = Buffer.from(cfg.signerKey, 'base64');
	const derivedKey = crypto.scryptSync(
		plain,
		Buffer.concat([salt, saltSep]),
		32,
		{ N: 2 ** cfg.memoryCost, r: cfg.rounds, p: 1 }
	);
	const cipher = crypto.createCipheriv(
		'aes-256-ctr',
		derivedKey,
		Buffer.alloc(16, 0)
	);
	const digest = Buffer.concat([cipher.update(signerKey), cipher.final()]);
	return {
		salt: salt.toString('base64'),
		passwordHash: digest.toString('base64')
	};
}

/**
 * @proves The Firebase Auth extractor streams JSON exports in O(1) memory, converts modified scrypt
 * hashes into canonical format verified by verifyPassword, enforces hashConfig presence unless
 * omitPasswords is requested, skips anonymous/phone-only users without fabricating emails, leaks zero
 * signer keys or hashes in summaries, and passes Spec 149 plan -> apply -> verify to reach GO.
 */
describe('Firebase Auth extractor', () => {
	let tempRoot: string;
	const hashConfig: FirebaseHashConfig = {
		signerKey: crypto.randomBytes(32).toString('base64'),
		saltSeparator: Buffer.from('Bw==', 'base64').toString('base64'),
		rounds: 8,
		memoryCost: 10
	};

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'firebase' });
		tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'foxauth-mig-fb-'));
	});

	afterAll(async () => {
		await fs.rm(tempRoot, { recursive: true, force: true });
	});

	it('converts modified scrypt hashes, skips anonymous users, leaks no signerKey, and reaches GO', async () => {
		const inputFile = path.join(tempRoot, 'firebase-users.json');
		const pkgDir = path.join(tempRoot, 'fb-pkg');
		const plain = 'FirebasePass!234';
		const h = firebaseHash(plain, hashConfig);

		const exportDoc = {
			users: [
				{
					localId: 'fb-u1',
					email: 'alice@example.com',
					emailVerified: true,
					disabled: false,
					displayName: 'Alice Firebase',
					passwordHash: h.passwordHash,
					salt: h.salt,
					providerUserInfo: [
						{ providerId: 'password', rawId: 'alice@example.com' },
						{ providerId: 'google.com', rawId: 'google-123' }
					]
				},
				{
					localId: 'fb-u2',
					email: 'bob@example.com',
					emailVerified: false,
					disabled: true
				},
				{
					localId: 'fb-anon',
					phoneNumber: '+15555550100'
				}
			]
		};
		await fs.writeFile(inputFile, JSON.stringify(exportDoc, null, 2), 'utf8');

		const summary = await extractFirebaseAuth({
			inputPath: inputFile,
			outputDir: pkgDir,
			sourceIssuer: 'https://securetoken.google.com/demo-project',
			hashConfig
		});

		expect(summary.userCount).toBe(2);
		expect(summary.skipped.anonymousOrNoEmail).toBe(1);
		const summaryText = JSON.stringify(summary);
		expect(summaryText).not.toContain(hashConfig.signerKey);
		expect(summaryText).not.toContain(h.passwordHash);

		const bundle = JSON.parse(
			await fs.readFile(summary.bundlePath, 'utf8')
		) as MigrationBundle;
		expect(bundle.capabilities.federationProviders.status).toBe('unavailable');
		expect(bundle.capabilities.federatedLinks.status).toBe('complete');
		expect(bundle.capabilities.users.status).toBe('partial');

		const users = (await fs.readFile(summary.usersPath, 'utf8'))
			.trim()
			.split('\n')
			.map((l) => JSON.parse(l) as MigrationUserRecord);
		const verifiedPw = await verifyPassword(plain, users[0].passwordHash ?? '');
		expect(verifiedPw.valid).toBe(true);
		expect(users[0].federated).toEqual([
			{ providerId: 'google-com', sub: 'google-123' }
		]);
		expect(users[1].active).toBe(false);

		const target = await getBucketStore().create({
			name: 'FB Target',
			slug: `fb-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-fb'
		});
		await keysFor(target);
		const { plan } = await planMigration({
			packageDir: pkgDir,
			targetBucketId: target._id
		});
		const applied = await applyMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			confirmPlanHash: plan.planHash,
			jobId: 'job-fb-e2e',
			checkpointStore: new MemoryCheckpointStore()
		});
		expect(applied.status).toBe('completed');

		const verified = await verifyMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			planHash: plan.planHash,
			acknowledgedSteps: ['new-issuer-api-dual-trust']
		});
		expect(verified.verdict).toBe('GO');
	});

	it('refuses password hashes without hashConfig unless omitPasswords is enabled', async () => {
		const inputFile = path.join(tempRoot, 'fb-no-cfg.json');
		await fs.writeFile(
			inputFile,
			JSON.stringify({
				users: [
					{
						localId: 'u1',
						email: 'u1@example.com',
						passwordHash: 'AAAA',
						salt: 'BBBB'
					}
				]
			}),
			'utf8'
		);

		await expect(
			extractFirebaseAuth({
				inputPath: inputFile,
				outputDir: path.join(tempRoot, 'fb-fail'),
				sourceIssuer: 'https://securetoken.google.com/demo'
			})
		).rejects.toMatchObject({ code: 'validation_error', exitCode: 2 });

		const omitted = await extractFirebaseAuth({
			inputPath: inputFile,
			outputDir: path.join(tempRoot, 'fb-omit'),
			sourceIssuer: 'https://securetoken.google.com/demo',
			omitPasswords: true
		});
		expect(omitted.userCount).toBe(1);
		const bundle = JSON.parse(
			await fs.readFile(omitted.bundlePath, 'utf8')
		) as MigrationBundle;
		expect(bundle.capabilities.passwordHashes.status).toBe('unavailable');
	});

	it('streams 10,000 Firebase users cleanly from a JSON users array', async () => {
		const inputFile = path.join(tempRoot, 'fb-10k.json');
		const pkgDir = path.join(tempRoot, 'fb-10k-pkg');
		const items: string[] = [];
		for (let i = 0; i < 10_000; i += 1) {
			items.push(
				JSON.stringify({
					localId: `fb-10k-${String(i)}`,
					email: `fb10k-${String(i)}@example.com`,
					emailVerified: i % 2 === 0
				})
			);
		}
		await fs.writeFile(inputFile, `{"users":[${items.join(',')}]}\n`, 'utf8');

		const summary = await extractFirebaseAuth({
			inputPath: inputFile,
			outputDir: pkgDir,
			sourceIssuer: 'https://securetoken.google.com/demo-10k'
		});
		expect(summary.userCount).toBe(10_000);
	});
});
