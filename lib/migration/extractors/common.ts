import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

import {
	MAX_VERIFICATION_KEY_RETENTION_HOURS,
	MIN_VERIFICATION_KEY_RETENTION_HOURS
} from '../../admin/key_lifecycle.js';
import { verifyPublicJWK } from '../../configs/verifyJWKs.js';
import { canonicalJson, sha256Hex } from '../canonical.js';
import { MigrationError } from '../errors.js';
import type {
	BundleVerificationKey,
	MigrationBundle,
	MigrationUserRecord
} from '../types.js';

export const PRIVATE_JWK_MEMBERS = [
	'd',
	'p',
	'q',
	'dp',
	'dq',
	'qi',
	'k',
	'oth'
] as const;

export const MAX_EXTRACTOR_WARNINGS = 50;

export interface ExtractionSummary {
	source: 'keycloak' | 'firebase' | 'csv' | 'auth0' | 'cognito' | 'clerk';
	bundlePath: string;
	usersPath: string;
	userCount: number;
	bundleSha256: string;
	usersSha256: string;
	exportMode?: 'full' | 'partial';
	skipped: Record<string, number>;
	warnings: string[];
	osPermissionWarning?: string;
}

export function pushWarning(warnings: string[], message: string): void {
	if (warnings.length < MAX_EXTRACTOR_WARNINGS) {
		warnings.push(message);
	}
}

export function assertValidIssuer(raw: string): string {
	const trimmed = raw.trim();
	try {
		const parsed = new URL(trimmed);
		if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
			throw new Error('unsupported protocol');
		}
		return trimmed;
	} catch {
		throw new MigrationError(
			'validation_error',
			`sourceIssuer must be an absolute HTTP/HTTPS URL: ${raw}`,
			2
		);
	}
}

export function assertValidRetentionHours(raw: number | undefined): number {
	const value = raw ?? 24;
	if (
		typeof value !== 'number' ||
		!Number.isFinite(value) ||
		value < MIN_VERIFICATION_KEY_RETENTION_HOURS ||
		value > MAX_VERIFICATION_KEY_RETENTION_HOURS
	) {
		throw new MigrationError(
			'validation_error',
			`retentionHours must be between ${String(MIN_VERIFICATION_KEY_RETENTION_HOURS)} and ${String(MAX_VERIFICATION_KEY_RETENTION_HOURS)}`,
			2
		);
	}
	return value;
}

/*
 * Unconditionally removes every private JWK member before validating a public verification key, so
 * source exports containing realm private keys can never leak private signing material into a bundle.
 */
export function stripPrivateJwkMembers(jwk: Record<string, unknown>): {
	clean: Record<string, unknown>;
	stripped: boolean;
} {
	const clean: Record<string, unknown> = {};
	let stripped = false;
	for (const [key, value] of Object.entries(jwk)) {
		if ((PRIVATE_JWK_MEMBERS as readonly string[]).includes(key)) {
			stripped = true;
			continue;
		}
		clean[key] = value;
	}
	return { clean, stripped };
}

const CANONICAL_PUBLIC_JWK_MEMBERS = new Set([
	'kty',
	'kid',
	'use',
	'alg',
	'n',
	'e',
	'crv',
	'x',
	'y'
]);

export function extractPublicVerificationKey(
	rawJwk: unknown,
	sourceIssuer: string,
	retentionHours: number
): { key?: BundleVerificationKey; stripped: boolean; warning?: string } {
	if (rawJwk === null || typeof rawJwk !== 'object' || Array.isArray(rawJwk)) {
		return { stripped: false, warning: 'skipped non-object JWK entry' };
	}
	const { clean, stripped } = stripPrivateJwkMembers(
		rawJwk as Record<string, unknown>
	);
	/* Standard OIDC JWKS endpoints publish encryption keys alongside signing keys. */
	if (clean.use === 'enc') {
		return { stripped };
	}
	/*
	 * Keep only canonical public JWK members so RFC 7517 certificate metadata (`x5c`, `x5t`,
	 * `x5t#S256`, `x5u`, `key_ops`, `ext`) emitted by Keycloak/Auth0/Okta/Entra ID passes FoxAuth's
	 * strict `{ additionalProperties: false }` public-JWK schema.
	 */
	const canonical: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(clean)) {
		if (CANONICAL_PUBLIC_JWK_MEMBERS.has(key)) {
			canonical[key] = value;
		}
	}
	const checked = verifyPublicJWK(canonical);
	if (!checked.ok) {
		return {
			stripped,
			warning: `skipped invalid verification key (${checked.reason}: ${checked.message})`
		};
	}
	return {
		key: {
			jwk: checked.key,
			sourceIssuer,
			retentionHours
		},
		stripped
	};
}

export async function loadPublicJwksFile(
	jwksPath: string,
	sourceIssuer: string,
	retentionHours: number
): Promise<{
	keys: BundleVerificationKey[];
	privateKeysStripped: number;
	warnings: string[];
}> {
	let rawText: string;
	try {
		rawText = await fs.readFile(jwksPath, 'utf8');
	} catch {
		throw new MigrationError(
			'validation_error',
			`JWKS file not found or unreadable: ${jwksPath}`,
			2
		);
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(rawText);
	} catch {
		throw new MigrationError(
			'validation_error',
			`JWKS file is not valid JSON: ${jwksPath}`,
			2
		);
	}
	const list =
		parsed !== null &&
		typeof parsed === 'object' &&
		'keys' in parsed &&
		Array.isArray((parsed as { keys?: unknown }).keys)
			? (parsed as { keys: unknown[] }).keys
			: Array.isArray(parsed)
				? parsed
				: null;
	if (!list) {
		throw new MigrationError(
			'validation_error',
			'JWKS file must be a JSON object with a "keys" array or a JWK array',
			2
		);
	}

	const keys: BundleVerificationKey[] = [];
	const warnings: string[] = [];
	let privateKeysStripped = 0;
	for (const entry of list) {
		const res = extractPublicVerificationKey(
			entry,
			sourceIssuer,
			retentionHours
		);
		if (res.stripped) privateKeysStripped += 1;
		if (res.key) {
			keys.push(res.key);
		} else if (res.warning) {
			pushWarning(warnings, res.warning);
		}
	}
	return { keys, privateKeysStripped, warnings };
}

export function windowsPermissionWarning(): string | undefined {
	return process.platform === 'win32'
		? 'Windows does not enforce POSIX 0600 mode bits; restrict host ACLs on generated migration files and delete them after cutover.'
		: undefined;
}

/*
 * Writes `users.ndjson` incrementally with mode `0o600` while maintaining exact raw-byte SHA-256 and
 * record counts in O(1) memory.
 */
export class StreamingUsersWriter {
	private readonly hash = crypto.createHash('sha256');
	private count = 0;
	private closed = false;

	private constructor(
		private readonly handle: fs.FileHandle,
		readonly usersPath: string
	) {}

	static async open(
		outputDir: string,
		usersFile = 'users.ndjson'
	): Promise<StreamingUsersWriter> {
		await fs.mkdir(outputDir, { recursive: true, mode: 0o700 });
		const usersPath = path.join(outputDir, usersFile);
		const handle = await fs.open(usersPath, 'w', 0o600);
		return new StreamingUsersWriter(handle, usersPath);
	}

	async write(record: MigrationUserRecord): Promise<void> {
		const line = `${JSON.stringify(record)}\n`;
		this.hash.update(line);
		await this.handle.writeFile(line, 'utf8');
		this.count += 1;
	}

	async close(): Promise<{
		usersPath: string;
		usersSha256: string;
		userCount: number;
	}> {
		if (!this.closed) {
			this.closed = true;
			await this.handle.close();
		}
		return {
			usersPath: this.usersPath,
			usersSha256: this.hash.digest('hex'),
			userCount: this.count
		};
	}
}

export async function writeBundleManifest(
	outputDir: string,
	bundle: MigrationBundle
): Promise<{
	bundlePath: string;
	bundleSha256: string;
	osPermissionWarning?: string;
}> {
	await fs.mkdir(outputDir, { recursive: true, mode: 0o700 });
	const bundlePath = path.join(outputDir, 'bundle.json');
	const handle = await fs.open(bundlePath, 'w', 0o600);
	try {
		await handle.writeFile(`${JSON.stringify(bundle, null, 2)}\n`, 'utf8');
	} finally {
		await handle.close();
	}
	const osPermissionWarning = windowsPermissionWarning();
	return {
		bundlePath,
		bundleSha256: sha256Hex(canonicalJson(bundle)),
		...(osPermissionWarning ? { osPermissionWarning } : {})
	};
}
