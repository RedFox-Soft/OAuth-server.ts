import fs from 'node:fs';
import path from 'node:path';

import { isMaskedSecret } from '../../helpers/masked_secret.js';
import { validatePasswordHash } from '../../helpers/password.js';
import { decodeBase32 } from '../../totp/base32.js';
import { MigrationError } from '../errors.js';
import type {
	BundleGroup,
	BundleGroupMembership,
	BundleVerificationKey,
	MigrationBundle,
	SourceCapabilities
} from '../types.js';
import {
	assertValidIssuer,
	assertValidRetentionHours,
	loadPublicJwksFile,
	pushWarning,
	StreamingUsersWriter,
	writeBundleManifest,
	type ExtractionSummary
} from './common.js';

export interface CsvColumnMapping {
	id?: string;
	email?: string;
	verified?: string;
	active?: string;
	disabled?: string;
	passwordHash?: string;
	userName?: string;
	givenName?: string;
	familyName?: string;
	groups?: string;
	totpSecret?: string;
}

export interface ExtractCsvInput {
	inputPath: string;
	outputDir: string;
	sourceIssuer: string;
	mapping?: CsvColumnMapping;
	delimiter?: string;
	groupSeparator?: string;
	generateMissingIds?: boolean;
	jwksPath?: string;
	retentionHours?: number;
}

const DEFAULT_ALIASES: Record<keyof CsvColumnMapping, readonly string[]> = {
	id: ['id', 'uid', 'user_id', 'sub'],
	email: ['email', 'mail'],
	verified: ['verified', 'email_verified'],
	active: ['active', 'enabled'],
	disabled: ['disabled'],
	passwordHash: ['passwordhash', 'password_hash', 'password'],
	userName: ['username', 'user_name', 'preferred_username'],
	givenName: ['givenname', 'given_name', 'first_name'],
	familyName: ['familyname', 'family_name', 'last_name'],
	groups: ['groups', 'group'],
	totpSecret: ['totpsecret', 'totp_secret']
};

const TRUTHY = new Set(['true', '1', 'yes']);
const FALSY = new Set(['false', '0', 'no']);
const BASE32_PATTERN = /^[A-Z2-7]{16,}$/;

function isValidBase32Totp(raw: string): string | null {
	const clean = raw
		.replace(/[\s-]+/g, '')
		.replace(/=+$/, '')
		.toUpperCase();
	if (!BASE32_PATTERN.test(clean)) return null;
	try {
		decodeBase32(clean);
		return clean;
	} catch {
		return null;
	}
}

/*
 * Zero-dependency streaming RFC 4180 CSV parser over `fs.createReadStream`. Handles UTF-8 BOM,
 * CRLF/LF/CR line endings, quoted fields with `""` escapes, and embedded delimiters/newlines.
 */
async function* streamCsvRows(
	filePath: string,
	delimiter: string
): AsyncGenerator<{ rowNumber: number; fields: string[] }> {
	const stream = fs.createReadStream(filePath, { encoding: 'utf8' });
	let firstChunk = true;
	let rowNumber = 0;
	let row: string[] = [];
	let field = '';
	let inQuotes = false;
	let pendingQuote = false;
	let pendingCR = false;

	const emitRow = (): { rowNumber: number; fields: string[] } | null => {
		const isBlank = row.length === 0 && field.trim() === '';
		row.push(field);
		field = '';
		const out = row;
		row = [];
		if (isBlank) return null;
		rowNumber += 1;
		return { rowNumber, fields: out };
	};

	try {
		for await (const rawChunk of stream as AsyncIterable<string | Buffer>) {
			let text =
				typeof rawChunk === 'string' ? rawChunk : rawChunk.toString('utf8');
			if (firstChunk) {
				firstChunk = false;
				if (text.startsWith('\uFEFF')) text = text.slice(1);
			}
			for (let i = 0; i < text.length; i += 1) {
				const ch = text[i];
				if (pendingCR) {
					pendingCR = false;
					if (ch === '\n') continue;
				}
				if (pendingQuote) {
					pendingQuote = false;
					if (ch === '"') {
						field += '"';
						continue;
					}
					inQuotes = false;
				}
				if (inQuotes) {
					if (ch === '"') {
						pendingQuote = true;
					} else {
						field += ch;
					}
					continue;
				}
				if (ch === '"' && field === '') {
					inQuotes = true;
				} else if (ch === delimiter) {
					row.push(field);
					field = '';
				} else if (ch === '\r') {
					pendingCR = true;
					const emitted = emitRow();
					if (emitted) yield emitted;
				} else if (ch === '\n') {
					const emitted = emitRow();
					if (emitted) yield emitted;
				} else {
					field += ch;
				}
			}
		}
		if (pendingQuote) {
			pendingQuote = false;
			inQuotes = false;
		}
		if (inQuotes) {
			throw new MigrationError(
				'validation_error',
				'unterminated quoted field in CSV file',
				2
			);
		}
		if (field !== '' || row.length > 0) {
			const emitted = emitRow();
			if (emitted) yield emitted;
		}
	} catch (error) {
		if (error instanceof MigrationError) throw error;
		if (
			error &&
			typeof error === 'object' &&
			'code' in error &&
			error.code === 'ENOENT'
		) {
			throw new MigrationError(
				'validation_error',
				`CSV file not found: ${filePath}`,
				2
			);
		}
		throw error;
	} finally {
		stream.destroy();
	}
}

function resolveColumns(
	headers: string[],
	mapping?: CsvColumnMapping
): Record<keyof CsvColumnMapping, number> {
	const indexByLower = new Map<string, number>();
	for (let i = 0; i < headers.length; i += 1) {
		indexByLower.set(headers[i].trim().toLowerCase(), i);
	}

	const result = {} as Record<keyof CsvColumnMapping, number>;
	for (const key of Object.keys(DEFAULT_ALIASES) as Array<
		keyof CsvColumnMapping
	>) {
		const explicit = mapping?.[key];
		if (explicit !== undefined && explicit.trim() !== '') {
			const idx = indexByLower.get(explicit.trim().toLowerCase()) ?? -1;
			if (idx === -1) {
				throw new MigrationError(
					'validation_error',
					`mapped CSV column "${explicit}" for field "${key}" not found in header`,
					2
				);
			}
			result[key] = idx;
			continue;
		}
		let found = -1;
		for (const alias of DEFAULT_ALIASES[key]) {
			const idx = indexByLower.get(alias);
			if (idx !== undefined) {
				found = idx;
				break;
			}
		}
		result[key] = found;
	}
	return result;
}

/*
 * Streams a UTF-8 RFC 4180 CSV user file into a canonical Spec 149 v1 migration package in O(1) memory,
 * defaulting email verification strictly to `false` unless explicitly true and validating password
 * hashes against the five supported modern families.
 */
export async function extractCsvUsers(
	input: ExtractCsvInput
): Promise<ExtractionSummary> {
	const sourceIssuer = assertValidIssuer(input.sourceIssuer);
	const retentionHours = assertValidRetentionHours(input.retentionHours);
	const delimiter = input.delimiter ?? ',';
	const groupSeparator = input.groupSeparator ?? ';';
	if (delimiter.length !== 1) {
		throw new MigrationError(
			'validation_error',
			'CSV delimiter must be a single character',
			2
		);
	}

	const warnings: string[] = [];
	const skipped: Record<string, number> = {
		invalidRows: 0,
		unsupportedHashes: 0,
		invalidTotp: 0,
		privateKeysStripped: 0
	};

	const verificationKeys: BundleVerificationKey[] = [];
	if (input.jwksPath) {
		const loaded = await loadPublicJwksFile(
			input.jwksPath,
			sourceIssuer,
			retentionHours
		);
		verificationKeys.push(...loaded.keys);
		skipped.privateKeysStripped += loaded.privateKeysStripped;
		for (const w of loaded.warnings) pushWarning(warnings, w);
	}

	const writer = await StreamingUsersWriter.open(input.outputDir);
	let cols: Record<keyof CsvColumnMapping, number> | null = null;
	const groupSet = new Set<string>();
	const memberships = new Map<string, Set<string>>();
	let hashesExported = 0;
	let totpExported = 0;

	const get = (fields: string[], idx: number): string =>
		idx >= 0 && idx < fields.length ? fields[idx].trim() : '';

	let closedStats: Awaited<ReturnType<StreamingUsersWriter['close']>>;
	try {
		for await (const { rowNumber, fields } of streamCsvRows(
			input.inputPath,
			delimiter
		)) {
			if (!cols) {
				cols = resolveColumns(fields, input.mapping);
				if (cols.email === -1) {
					throw new MigrationError(
						'validation_error',
						'CSV header is missing an email column',
						2
					);
				}
				continue;
			}

			const email = get(fields, cols.email);
			let id = get(fields, cols.id);
			if (email === '') {
				skipped.invalidRows += 1;
				pushWarning(warnings, `row ${String(rowNumber)}: missing email`);
				continue;
			}
			if (id === '') {
				if (input.generateMissingIds === true) {
					id = `csv-row-${String(rowNumber)}`;
				} else {
					skipped.invalidRows += 1;
					pushWarning(warnings, `row ${String(rowNumber)}: missing id`);
					continue;
				}
			}

			const verifiedRaw = get(fields, cols.verified).toLowerCase();
			const verified = TRUTHY.has(verifiedRaw);

			let active = true;
			if (cols.disabled !== -1) {
				const disabledRaw = get(fields, cols.disabled).toLowerCase();
				if (TRUTHY.has(disabledRaw)) active = false;
			} else if (cols.active !== -1) {
				const activeRaw = get(fields, cols.active).toLowerCase();
				if (FALSY.has(activeRaw)) active = false;
			}

			let passwordHash: string | undefined;
			const rawHash = get(fields, cols.passwordHash);
			if (rawHash !== '') {
				const checked = validatePasswordHash(rawHash);
				if (checked.ok) {
					passwordHash = rawHash;
					hashesExported += 1;
				} else {
					skipped.unsupportedHashes += 1;
					pushWarning(warnings, `row ${String(rowNumber)}: ${checked.reason}`);
				}
			}

			let totp: { secret: string } | undefined;
			const rawTotp = get(fields, cols.totpSecret);
			if (rawTotp !== '') {
				const clean = isMaskedSecret(rawTotp)
					? null
					: isValidBase32Totp(rawTotp);
				if (clean) {
					totp = { secret: clean };
					totpExported += 1;
				} else {
					skipped.invalidTotp += 1;
					pushWarning(
						warnings,
						`row ${String(rowNumber)}: invalid or masked TOTP secret skipped`
					);
				}
			}

			const userName = get(fields, cols.userName);
			const givenName = get(fields, cols.givenName);
			const familyName = get(fields, cols.familyName);

			await writer.write({
				id,
				email,
				verified,
				active,
				...(passwordHash ? { passwordHash } : {}),
				...(userName ? { userName } : {}),
				...(givenName || familyName
					? {
							profile: {
								name: {
									...(givenName ? { givenName } : {}),
									...(familyName ? { familyName } : {})
								}
							}
						}
					: {}),
				...(totp ? { totp } : {})
			});

			const rawGroups = get(fields, cols.groups);
			if (rawGroups !== '') {
				for (const part of rawGroups.split(groupSeparator)) {
					const name = part.trim();
					if (name === '') continue;
					groupSet.add(name);
					let members = memberships.get(name);
					if (!members) {
						members = new Set<string>();
						memberships.set(name, members);
					}
					members.add(id);
				}
			}
		}
	} finally {
		closedStats = await writer.close();
	}

	const { usersPath, usersSha256, userCount } = closedStats;

	const groups: BundleGroup[] = [...groupSet]
		.sort((a, b) => a.localeCompare(b))
		.map((name) => ({ key: name, displayName: name }));
	const groupMemberships: BundleGroupMembership[] = [...memberships.entries()]
		.sort(([a], [b]) => a.localeCompare(b))
		.map(([groupKey, set]) => ({
			groupKey,
			userIds: [...set].sort()
		}));

	const capabilities: SourceCapabilities = {
		verificationKeys:
			verificationKeys.length > 0
				? { status: 'complete' }
				: {
						status: 'unavailable',
						reason: 'No public JWKS keys were supplied.'
					},
		passwordHashes:
			skipped.unsupportedHashes > 0
				? {
						status: 'partial',
						reason: `${String(skipped.unsupportedHashes)} unsupported or malformed password hash(es) skipped.`
					}
				: hashesExported > 0
					? { status: 'complete' }
					: {
							status: 'unavailable',
							reason: 'No supported password hashes present in CSV.'
						},
		clientSecrets: {
			status: 'unavailable',
			reason: 'CSV user files do not contain OAuth client secrets.'
		},
		federationProviders: {
			status: 'unavailable',
			reason: 'CSV user files do not contain federation providers.'
		},
		federatedLinks: {
			status: 'unavailable',
			reason: 'CSV user files do not contain federated identity links.'
		},
		totpSecrets:
			skipped.invalidTotp > 0
				? {
						status: 'partial',
						reason: `${String(skipped.invalidTotp)} invalid or masked TOTP secret(s) skipped.`
					}
				: totpExported > 0
					? { status: 'complete' }
					: {
							status: 'unavailable',
							reason: 'No TOTP secrets present in CSV.'
						},
		passkeys: {
			status: 'unavailable',
			reason: 'CSV user files do not contain WebAuthn passkeys.'
		},
		groups:
			groups.length > 0
				? { status: 'complete' }
				: { status: 'unavailable', reason: 'No group column values found.' },
		resources: {
			status: 'unavailable',
			reason: 'CSV user files do not declare APIs.'
		},
		clients: {
			status: 'unavailable',
			reason: 'CSV user files do not contain OAuth clients.'
		},
		users:
			skipped.invalidRows > 0
				? {
						status: 'partial',
						reason: `${String(skipped.invalidRows)} row(s) skipped due to missing email or id.`
					}
				: { status: 'complete' }
	};

	const bundle: MigrationBundle = {
		version: 1,
		source: 'csv',
		sourceIssuer,
		exportedAt: new Date().toISOString(),
		capabilities,
		usersFile: path.basename(usersPath),
		usersSha256,
		userCount,
		verificationKeys,
		federationProviders: [],
		groups,
		resources: [],
		clients: [],
		groupMemberships
	};

	const manifest = await writeBundleManifest(input.outputDir, bundle);

	return {
		source: 'csv',
		bundlePath: manifest.bundlePath,
		usersPath,
		userCount,
		bundleSha256: manifest.bundleSha256,
		usersSha256,
		skipped,
		warnings,
		...(manifest.osPermissionWarning
			? { osPermissionWarning: manifest.osPermissionWarning }
			: {})
	};
}
