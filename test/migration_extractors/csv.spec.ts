import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import bootstrap from '../test_helper.js';
import { getBucketStore } from 'lib/adapters/index.js';
import { verifyPassword } from 'lib/helpers/password.ts';
import { keysFor } from 'lib/keys/issuer_keys.js';
import { applyMigration } from 'lib/migration/apply.ts';
import { MemoryCheckpointStore } from 'lib/migration/checkpoint.ts';
import { extractCsvUsers } from 'lib/migration/extractors/csv.ts';
import { planMigration } from 'lib/migration/plan.ts';
import type {
	MigrationBundle,
	MigrationUserRecord
} from 'lib/migration/types.ts';
import { verifyMigration } from 'lib/migration/verify.ts';

/**
 * @proves The generic CSV extractor streams RFC 4180 UTF-8 files (BOM, CRLF, quoted commas/escapes)
 * with default header aliases or explicit column mappings, defaults email verification strictly to
 * false, validates supported password hashes while omitting weak legacy hashes, maps groups and
 * memberships, handles 10,000+ rows cleanly, leaks zero secrets in summaries, and passes Spec 149
 * plan -> apply -> verify to reach GO.
 */
describe('CSV user extractor', () => {
	let tempRoot: string;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'csv' });
		tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'foxauth-mig-csv-'));
	});

	afterAll(async () => {
		await fs.rm(tempRoot, { recursive: true, force: true });
	});

	it('handles BOM/CRLF/quoted fields, strict verified defaults, modern vs legacy hashes, groups, and reaches GO', async () => {
		const csvFile = path.join(tempRoot, 'users.csv');
		const pkgDir = path.join(tempRoot, 'csv-pkg');
		const plain = 'CsvStrongPass!1';
		const argonHash = await Bun.password.hash(plain);
		const bcryptHash = await Bun.password.hash(plain, {
			algorithm: 'bcrypt',
			cost: 10
		});

		const csv =
			'\uFEFFid,email,email_verified,active,password_hash,first_name,last_name,groups\r\n' +
			`c-1,alice@example.com,yes,true,"${argonHash}","Alice, ""A.""",Smith,"eng;ops"\r\n` +
			`c-2,bob@example.com,,false,"${bcryptHash}",Bob,Jones,eng\r\n` +
			`c-3,carol@example.com,maybe,true,"$md5$salt$deadbeef",Carol,Weak,\r\n`;
		await fs.writeFile(csvFile, csv, 'utf8');

		const summary = await extractCsvUsers({
			inputPath: csvFile,
			outputDir: pkgDir,
			sourceIssuer: 'https://legacy-db.example.com'
		});

		expect(summary.userCount).toBe(3);
		expect(summary.skipped.unsupportedHashes).toBe(1);
		expect(JSON.stringify(summary)).not.toContain(argonHash);
		expect(JSON.stringify(summary)).not.toContain(bcryptHash);

		const bundle = JSON.parse(
			await fs.readFile(summary.bundlePath, 'utf8')
		) as MigrationBundle;
		expect(bundle.groups.map((g) => g.displayName)).toEqual(['eng', 'ops']);
		expect(bundle.capabilities.passwordHashes.status).toBe('partial');

		const users = (await fs.readFile(summary.usersPath, 'utf8'))
			.trim()
			.split('\n')
			.map((l) => JSON.parse(l) as MigrationUserRecord);
		expect(users[0].verified).toBe(true);
		expect(users[0].profile?.name?.givenName).toBe('Alice, "A."');
		expect(
			(await verifyPassword(plain, users[0].passwordHash ?? '')).valid
		).toBe(true);
		expect(users[1].verified).toBe(false);
		expect(users[1].active).toBe(false);
		expect(
			(await verifyPassword(plain, users[1].passwordHash ?? '')).valid
		).toBe(true);
		expect(users[2].verified).toBe(false);
		expect(users[2].passwordHash).toBeUndefined();

		const target = await getBucketStore().create({
			name: 'CSV Target',
			slug: `csv-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-csv'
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
			jobId: 'job-csv-e2e',
			checkpointStore: new MemoryCheckpointStore()
		});
		expect(applied.status).toBe('completed');
		expect(applied.counters.groups.created).toBe(2);
		expect(applied.counters.users.created).toBe(3);

		const verified = await verifyMigration({
			packageDir: pkgDir,
			targetBucketId: target._id,
			planHash: plan.planHash,
			acknowledgedSteps: ['new-issuer-api-dual-trust']
		});
		expect(verified.verdict).toBe('GO');
	});

	it('supports custom column mappings and streams 10,000 CSV rows cleanly', async () => {
		const csvFile = path.join(tempRoot, 'users-10k.csv');
		const pkgDir = path.join(tempRoot, 'csv-10k-pkg');
		const lines = ['user_uid;contact_email;is_disabled'];
		for (let i = 0; i < 10_000; i += 1) {
			lines.push(`uid-${String(i)};u${String(i)}@example.com;false`);
		}
		await fs.writeFile(csvFile, `${lines.join('\n')}\n`, 'utf8');

		const summary = await extractCsvUsers({
			inputPath: csvFile,
			outputDir: pkgDir,
			sourceIssuer: 'https://csv-10k.example.com',
			delimiter: ';',
			mapping: {
				id: 'user_uid',
				email: 'contact_email',
				disabled: 'is_disabled'
			}
		});
		expect(summary.userCount).toBe(10_000);
	});
});
