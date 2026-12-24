import fs from 'node:fs/promises';
import path from 'node:path';

import {
	MAX_VERIFICATION_KEY_RETENTION_HOURS,
	MIN_VERIFICATION_KEY_RETENTION_HOURS
} from '../admin/key_lifecycle.js';
import { verifyPublicJWK } from '../configs/verifyJWKs.js';
import { RESERVED_CLAIMS } from '../consts/reserved_claims.js';
import { isMaskedSecret } from '../helpers/masked_secret.js';
import { validatePasswordHash } from '../helpers/password.js';
import { decodeBase32 } from '../totp/base32.js';
import { canonicalJson, sha256Hex } from './canonical.js';
import { MigrationError } from './errors.js';
import { streamUsersNdjson } from './stream.js';
import {
	CAPABILITY_CATEGORIES,
	type MigrationBundle,
	type MigrationUserRecord
} from './types.js';

const DEFAULT_MAX_DIAGNOSTICS = 50;
const RESERVED_CLAIM_SET = new Set<string>(RESERVED_CLAIMS);
const SHA256_HEX = /^[0-9a-f]{64}$/;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const BASE32_PATTERN = /^[A-Z2-7]{16,}$/;
const WEBAUTHN_USER_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const VALID_CAPABILITY_STATUSES = new Set([
	'complete',
	'partial',
	'unavailable',
	'unsupported'
]);

export interface UserValidationIssue {
	line: number;
	id?: string;
	reason: string;
}

export interface ValidatePackageResult {
	ok: boolean;
	bundle: MigrationBundle;
	bundleSha256: string;
	usersSha256: string;
	userCount: number;
	invalidUsers: UserValidationIssue[];
	totalInvalidUsers: number;
	maskedClientSecrets: string[];
	maskedProviderSecrets: string[];
	unsupportedPasswordLines: UserValidationIssue[];
	passkeyRpIdCounts: Record<string, number>;
	danglingMembershipUserIds: string[];
	errors: Array<{ path: string; message: string }>;
}

function isSingleFilename(name: string): boolean {
	return (
		name.trim() !== '' &&
		name !== '.' &&
		name !== '..' &&
		!name.includes('/') &&
		!name.includes('\\') &&
		!name.includes('..')
	);
}

function isValidUrl(raw: string): boolean {
	try {
		const parsed = new URL(raw);
		return parsed.protocol === 'http:' || parsed.protocol === 'https:';
	} catch {
		return false;
	}
}

function isValidTotpBase32(raw: string): boolean {
	const clean = raw
		.replace(/[\s-]+/g, '')
		.replace(/=+$/, '')
		.toUpperCase();
	if (!BASE32_PATTERN.test(clean)) return false;
	try {
		decodeBase32(clean);
		return true;
	} catch {
		return false;
	}
}

function checkUserRecord(
	parsed: unknown,
	line: number
): {
	id?: string;
	invalidReason?: string;
	unsupportedPasswordReason?: string;
	passkeyRpIds: string[];
} {
	if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
		return { invalidReason: 'record must be a JSON object', passkeyRpIds: [] };
	}
	const rec = parsed as Partial<MigrationUserRecord>;
	const id = typeof rec.id === 'string' ? rec.id.trim() : '';
	if (id === '') {
		return { invalidReason: 'missing required non-empty id', passkeyRpIds: [] };
	}
	const email = typeof rec.email === 'string' ? rec.email.trim() : '';
	if (!EMAIL_PATTERN.test(email)) {
		return {
			id,
			invalidReason: 'invalid or missing email address',
			passkeyRpIds: []
		};
	}
	if (rec.claims !== undefined) {
		const rawClaims: unknown = rec.claims;
		if (
			rawClaims === null ||
			typeof rawClaims !== 'object' ||
			Array.isArray(rawClaims)
		) {
			return {
				id,
				invalidReason: 'claims must be an object',
				passkeyRpIds: []
			};
		}
		for (const claim of Object.keys(rawClaims)) {
			if (RESERVED_CLAIM_SET.has(claim)) {
				return {
					id,
					invalidReason: `reserved claim is forbidden: ${claim}`,
					passkeyRpIds: []
				};
			}
		}
	}
	if (rec.totp !== undefined) {
		const rawTotp: unknown = rec.totp;
		if (
			rawTotp === null ||
			typeof rawTotp !== 'object' ||
			typeof (rawTotp as { secret?: unknown }).secret !== 'string'
		) {
			return {
				id,
				invalidReason: 'totp.secret must be a string',
				passkeyRpIds: []
			};
		}
		const totpSecret = (rawTotp as { secret: string }).secret;
		if (totpSecret.trim() === '' || isMaskedSecret(totpSecret)) {
			return {
				id,
				invalidReason:
					'totp.secret is empty or looks like a masked placeholder',
				passkeyRpIds: []
			};
		}
		if (!isValidTotpBase32(totpSecret)) {
			return {
				id,
				invalidReason: 'totp.secret must be valid RFC 4648 Base32',
				passkeyRpIds: []
			};
		}
	}
	if (
		rec.webauthnUserId !== undefined &&
		(typeof rec.webauthnUserId !== 'string' ||
			!WEBAUTHN_USER_ID_PATTERN.test(rec.webauthnUserId))
	) {
		return {
			id,
			invalidReason: 'webauthnUserId must be 43 base64url characters',
			passkeyRpIds: []
		};
	}
	const passkeyRpIds: string[] = [];
	if (rec.passkeys !== undefined) {
		if (!Array.isArray(rec.passkeys)) {
			return {
				id,
				invalidReason: 'passkeys must be an array',
				passkeyRpIds: []
			};
		}
		for (const pk of rec.passkeys as unknown[]) {
			if (
				pk === null ||
				typeof pk !== 'object' ||
				typeof (pk as { credentialId?: unknown }).credentialId !== 'string' ||
				typeof (pk as { publicKey?: unknown }).publicKey !== 'string' ||
				typeof (pk as { rpId?: unknown }).rpId !== 'string' ||
				(pk as { rpId: string }).rpId.trim() === ''
			) {
				return {
					id,
					invalidReason: `line ${String(line)}: invalid passkey record`,
					passkeyRpIds: []
				};
			}
			passkeyRpIds.push((pk as { rpId: string }).rpId.trim());
		}
	}
	if (rec.passwordHash !== undefined) {
		if (typeof rec.passwordHash !== 'string') {
			return {
				id,
				invalidReason: 'passwordHash must be a string',
				passkeyRpIds
			};
		}
		const checked = validatePasswordHash(rec.passwordHash);
		if (!checked.ok) {
			return {
				id,
				unsupportedPasswordReason: checked.reason,
				passkeyRpIds
			};
		}
	}
	return { id, passkeyRpIds };
}

/*
 * Validates `bundle.json` and streams `users.ndjson` in O(1) memory (bounded diagnostic list plus
 * O(membership refs) dangling-user check). Throws only for unreadable/malformed package envelopes.
 */
export async function validateMigrationPackage(
	packageDir: string,
	options?: { maxDiagnostics?: number }
): Promise<ValidatePackageResult> {
	const maxDiagnostics = options?.maxDiagnostics ?? DEFAULT_MAX_DIAGNOSTICS;
	const bundlePath = path.join(packageDir, 'bundle.json');

	let rawBundleText: string;
	try {
		rawBundleText = await fs.readFile(bundlePath, 'utf8');
	} catch {
		throw new MigrationError(
			'validation_error',
			`bundle.json not found in ${packageDir}`,
			2
		);
	}

	let parsedBundle: unknown;
	try {
		parsedBundle = JSON.parse(rawBundleText);
	} catch {
		throw new MigrationError(
			'validation_error',
			'bundle.json is not valid JSON',
			2
		);
	}

	if (
		parsedBundle === null ||
		typeof parsedBundle !== 'object' ||
		Array.isArray(parsedBundle)
	) {
		throw new MigrationError(
			'validation_error',
			'bundle.json must be a JSON object',
			2
		);
	}

	const bundle = parsedBundle as MigrationBundle;
	const rawBundle = parsedBundle as Record<string, unknown>;
	const errors: Array<{ path: string; message: string }> = [];
	const pushError = (p: string, message: string) => {
		if (errors.length < maxDiagnostics) errors.push({ path: p, message });
	};

	if (rawBundle.version !== 1) {
		pushError('version', 'bundle version must be 1');
	}
	if (typeof bundle.source !== 'string' || bundle.source.trim() === '') {
		pushError('source', 'source must be a non-empty string');
	}
	if (
		typeof bundle.sourceIssuer !== 'string' ||
		!isValidUrl(bundle.sourceIssuer)
	) {
		pushError(
			'sourceIssuer',
			'sourceIssuer must be an absolute HTTP/HTTPS URL'
		);
	}
	if (
		typeof bundle.exportedAt !== 'string' ||
		Number.isNaN(Date.parse(bundle.exportedAt))
	) {
		pushError('exportedAt', 'exportedAt must be a valid ISO-8601 timestamp');
	}
	if (
		typeof bundle.usersFile !== 'string' ||
		!isSingleFilename(bundle.usersFile)
	) {
		throw new MigrationError(
			'validation_error',
			'usersFile must be a single relative filename without path separators',
			2
		);
	}
	if (
		typeof bundle.usersSha256 !== 'string' ||
		!SHA256_HEX.test(bundle.usersSha256)
	) {
		pushError(
			'usersSha256',
			'usersSha256 must be a 64-character lowercase hex SHA-256 digest'
		);
	}
	if (
		typeof bundle.userCount !== 'number' ||
		!Number.isInteger(bundle.userCount) ||
		bundle.userCount < 0
	) {
		pushError('userCount', 'userCount must be a non-negative integer');
	}

	if (
		rawBundle.capabilities === null ||
		typeof rawBundle.capabilities !== 'object' ||
		Array.isArray(rawBundle.capabilities)
	) {
		pushError('capabilities', 'capabilities object is required');
	} else {
		const rawCaps = rawBundle.capabilities as Record<string, unknown>;
		for (const cat of CAPABILITY_CATEGORIES) {
			const entry = rawCaps[cat];
			const status =
				entry !== null && typeof entry === 'object' && 'status' in entry
					? (entry as { status?: unknown }).status
					: undefined;
			if (
				typeof status !== 'string' ||
				!VALID_CAPABILITY_STATUSES.has(status)
			) {
				pushError(
					`capabilities.${cat}`,
					'capability entry must declare a valid status'
				);
			}
		}
	}

	if (!Array.isArray(rawBundle.verificationKeys)) {
		pushError('verificationKeys', 'verificationKeys must be an array');
	} else {
		const rawKeys = rawBundle.verificationKeys as unknown[];
		for (let i = 0; i < rawKeys.length; i += 1) {
			const entry =
				rawKeys[i] !== null && typeof rawKeys[i] === 'object'
					? (rawKeys[i] as { jwk?: unknown; retentionHours?: unknown })
					: undefined;
			const checked = verifyPublicJWK(entry?.jwk);
			if (!checked.ok) {
				pushError(
					`verificationKeys[${String(i)}].jwk`,
					`${checked.reason}: ${checked.message}`
				);
			}
			if (
				entry?.retentionHours !== undefined &&
				(typeof entry.retentionHours !== 'number' ||
					!Number.isFinite(entry.retentionHours) ||
					entry.retentionHours < MIN_VERIFICATION_KEY_RETENTION_HOURS ||
					entry.retentionHours > MAX_VERIFICATION_KEY_RETENTION_HOURS)
			) {
				pushError(
					`verificationKeys[${String(i)}].retentionHours`,
					`retentionHours must be between ${String(MIN_VERIFICATION_KEY_RETENTION_HOURS)} and ${String(MAX_VERIFICATION_KEY_RETENTION_HOURS)}`
				);
			}
		}
	}

	const maskedProviderSecrets: string[] = [];
	if (!Array.isArray(rawBundle.federationProviders)) {
		pushError('federationProviders', 'federationProviders must be an array');
	} else {
		const rawProviders = rawBundle.federationProviders as unknown[];
		for (let i = 0; i < rawProviders.length; i += 1) {
			const prov =
				rawProviders[i] !== null && typeof rawProviders[i] === 'object'
					? (rawProviders[i] as Record<string, unknown>)
					: undefined;
			if (!prov || typeof prov.id !== 'string' || prov.id.trim() === '') {
				pushError(
					`federationProviders[${String(i)}].id`,
					'provider id is required'
				);
				continue;
			}
			if (
				typeof prov.clientSecret === 'string' &&
				isMaskedSecret(prov.clientSecret)
			) {
				maskedProviderSecrets.push(prov.id);
			}
			if (
				typeof prov.signingKey === 'string' &&
				isMaskedSecret(prov.signingKey)
			) {
				if (!maskedProviderSecrets.includes(prov.id)) {
					maskedProviderSecrets.push(prov.id);
				}
			}
		}
	}

	const groupKeys = new Set<string>();
	if (!Array.isArray(rawBundle.groups)) {
		pushError('groups', 'groups must be an array');
	} else {
		const rawGroups = rawBundle.groups as unknown[];
		for (let i = 0; i < rawGroups.length; i += 1) {
			const group =
				rawGroups[i] !== null && typeof rawGroups[i] === 'object'
					? (rawGroups[i] as Record<string, unknown>)
					: undefined;
			if (!group || typeof group.key !== 'string' || group.key.trim() === '') {
				pushError(`groups[${String(i)}].key`, 'group key is required');
			} else if (groupKeys.has(group.key)) {
				pushError(
					`groups[${String(i)}].key`,
					`duplicate group key: ${group.key}`
				);
			} else {
				groupKeys.add(group.key);
			}
		}
	}

	if (!Array.isArray(rawBundle.resources)) {
		pushError('resources', 'resources must be an array');
	}

	const maskedClientSecrets: string[] = [];
	if (!Array.isArray(rawBundle.clients)) {
		pushError('clients', 'clients must be an array');
	} else {
		const rawClients = rawBundle.clients as unknown[];
		for (let i = 0; i < rawClients.length; i += 1) {
			const client =
				rawClients[i] !== null && typeof rawClients[i] === 'object'
					? (rawClients[i] as Record<string, unknown>)
					: undefined;
			if (
				!client ||
				typeof client.clientId !== 'string' ||
				client.clientId.trim() === ''
			) {
				pushError(`clients[${String(i)}].clientId`, 'clientId is required');
				continue;
			}
			if (
				typeof client.clientSecret === 'string' &&
				isMaskedSecret(client.clientSecret)
			) {
				maskedClientSecrets.push(client.clientId);
			}
		}
	}

	const missingMembershipUserIds = new Set<string>();
	if (!Array.isArray(rawBundle.groupMemberships)) {
		pushError('groupMemberships', 'groupMemberships must be an array');
	} else {
		const rawMemberships = rawBundle.groupMemberships as unknown[];
		for (let i = 0; i < rawMemberships.length; i += 1) {
			const mem =
				rawMemberships[i] !== null && typeof rawMemberships[i] === 'object'
					? (rawMemberships[i] as Record<string, unknown>)
					: undefined;
			const groupKey =
				typeof mem?.groupKey === 'string' ? mem.groupKey : undefined;
			if (groupKey === undefined || !groupKeys.has(groupKey)) {
				pushError(
					`groupMemberships[${String(i)}].groupKey`,
					`unknown group key: ${groupKey ?? 'missing'}`
				);
			}
			if (Array.isArray(mem?.userIds)) {
				for (const userId of mem.userIds) {
					if (typeof userId === 'string' && userId.trim() !== '') {
						missingMembershipUserIds.add(userId);
					}
				}
			}
		}
	}

	const usersPath = path.join(packageDir, bundle.usersFile);
	const invalidUsers: UserValidationIssue[] = [];
	const unsupportedPasswordLines: UserValidationIssue[] = [];
	const passkeyRpIdCounts: Record<string, number> = {};
	let totalInvalidUsers = 0;

	let streamResult: { usersSha256: string; userCount: number };
	try {
		streamResult = await streamUsersNdjson(usersPath, ({ lineNumber, raw }) => {
			let parsed: unknown;
			try {
				parsed = JSON.parse(raw);
			} catch {
				totalInvalidUsers += 1;
				if (invalidUsers.length < maxDiagnostics) {
					invalidUsers.push({ line: lineNumber, reason: 'invalid JSON' });
				}
				return;
			}
			const checked = checkUserRecord(parsed, lineNumber);
			if (checked.id) {
				missingMembershipUserIds.delete(checked.id);
			}
			for (const rpId of checked.passkeyRpIds) {
				passkeyRpIdCounts[rpId] = (passkeyRpIdCounts[rpId] ?? 0) + 1;
			}
			if (checked.invalidReason) {
				totalInvalidUsers += 1;
				if (invalidUsers.length < maxDiagnostics) {
					invalidUsers.push({
						line: lineNumber,
						...(checked.id ? { id: checked.id } : {}),
						reason: checked.invalidReason
					});
				}
			} else if (checked.unsupportedPasswordReason) {
				if (unsupportedPasswordLines.length < maxDiagnostics) {
					unsupportedPasswordLines.push({
						line: lineNumber,
						...(checked.id ? { id: checked.id } : {}),
						reason: checked.unsupportedPasswordReason
					});
				}
			}
		});
	} catch (error) {
		if (
			error &&
			typeof error === 'object' &&
			'code' in error &&
			error.code === 'ENOENT'
		) {
			throw new MigrationError(
				'validation_error',
				`users file not found or unreadable: ${bundle.usersFile}`,
				2
			);
		}
		throw error;
	}

	if (streamResult.usersSha256 !== bundle.usersSha256) {
		pushError(
			'usersSha256',
			`usersSha256 mismatch: expected ${bundle.usersSha256}, got ${streamResult.usersSha256}`
		);
	}
	if (streamResult.userCount !== bundle.userCount) {
		pushError(
			'userCount',
			`userCount mismatch: expected ${String(bundle.userCount)}, got ${String(streamResult.userCount)}`
		);
	}

	const danglingMembershipUserIds = [...missingMembershipUserIds].sort();
	for (const missingId of danglingMembershipUserIds.slice(0, maxDiagnostics)) {
		pushError(
			'groupMemberships',
			`membership references missing user id: ${missingId}`
		);
	}

	const ok =
		errors.length === 0 &&
		totalInvalidUsers === 0 &&
		unsupportedPasswordLines.length === 0;

	return {
		ok,
		bundle,
		bundleSha256: sha256Hex(canonicalJson(bundle)),
		usersSha256: streamResult.usersSha256,
		userCount: streamResult.userCount,
		invalidUsers,
		totalInvalidUsers,
		maskedClientSecrets,
		maskedProviderSecrets,
		unsupportedPasswordLines,
		passkeyRpIdCounts,
		danglingMembershipUserIds,
		errors
	};
}
