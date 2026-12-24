import fs from 'node:fs';
import path from 'node:path';

import { validatePasswordHash } from '../../helpers/password.js';
import { MigrationError } from '../errors.js';
import type {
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

export interface FirebaseHashConfig {
	signerKey: string;
	saltSeparator: string;
	rounds: number;
	memoryCost: number;
}

export interface ExtractFirebaseInput {
	inputPath: string;
	outputDir: string;
	sourceIssuer: string;
	hashConfig?: FirebaseHashConfig;
	omitPasswords?: boolean;
	jwksPath?: string;
	retentionHours?: number;
	providerIdMap?: Record<string, string>;
}

const MAX_SCRYPT_MEMORY_BYTES = 128 * 1024 * 1024;

function validateHashConfig(cfg: FirebaseHashConfig): void {
	if (typeof cfg.signerKey !== 'string' || cfg.signerKey.trim() === '') {
		throw new MigrationError(
			'validation_error',
			'Firebase hashConfig.signerKey must be a non-empty base64 string',
			2
		);
	}
	if (typeof cfg.saltSeparator !== 'string') {
		throw new MigrationError(
			'validation_error',
			'Firebase hashConfig.saltSeparator must be a string',
			2
		);
	}
	if (
		!Number.isInteger(cfg.rounds) ||
		cfg.rounds < 1 ||
		cfg.rounds > 16 ||
		!Number.isInteger(cfg.memoryCost) ||
		cfg.memoryCost < 8 ||
		cfg.memoryCost > 16 ||
		128 * 2 ** cfg.memoryCost * cfg.rounds > MAX_SCRYPT_MEMORY_BYTES
	) {
		throw new MigrationError(
			'validation_error',
			'Firebase hashConfig rounds (1..16) / memoryCost (8..16) exceed safe bounds (128 MiB max)',
			2
		);
	}
}

/*
 * Zero-dependency streaming reader for Firebase Auth JSON exports (`{ "users": [ ... ] }`) as well
 * as line-delimited JSON fallback. Emits one parsed object at a time in O(1) memory.
 */
async function* streamFirebaseUsers(filePath: string): AsyncGenerator {
	const stream = fs.createReadStream(filePath, { encoding: 'utf8' });
	let buffer = '';
	let mode: 'detect' | 'array' | 'ndjson' = 'detect';
	let inString = false;
	let escaped = false;
	let depth = 0;
	let objectStart = -1;
	const state = { arrayStarted: false, arrayEnded: false };

	const processArrayChunk = function* (data: string): Generator {
		for (let i = 0; i < data.length; i += 1) {
			if (state.arrayEnded) return;
			const ch = data[i];
			if (!state.arrayStarted) {
				if (ch === '[') {
					state.arrayStarted = true;
				}
				continue;
			}
			if (objectStart === -1) {
				if (ch === '{') {
					objectStart = i;
					depth = 1;
					inString = false;
					escaped = false;
				} else if (ch === ']') {
					state.arrayEnded = true;
					return;
				}
				continue;
			}
			if (inString) {
				if (escaped) {
					escaped = false;
				} else if (ch === '\\') {
					escaped = true;
				} else if (ch === '"') {
					inString = false;
				}
				continue;
			}
			if (ch === '"') {
				inString = true;
			} else if (ch === '{') {
				depth += 1;
			} else if (ch === '}') {
				depth -= 1;
				if (depth === 0) {
					const rawObj = data.slice(objectStart, i + 1);
					objectStart = -1;
					yield JSON.parse(rawObj);
				}
			}
		}
	};

	try {
		for await (const rawChunk of stream as AsyncIterable<string | Buffer>) {
			const text =
				typeof rawChunk === 'string' ? rawChunk : rawChunk.toString('utf8');
			if (mode === 'detect') {
				buffer += text;
				const trimmed = buffer.trimStart();
				if (trimmed.length === 0) continue;
				if (trimmed.startsWith('{') && /"users"\s*:/.test(trimmed)) {
					mode = 'array';
					const keyIdx = buffer.indexOf('"users"');
					const afterKey = buffer.slice(keyIdx + 7);
					for (const item of processArrayChunk(afterKey)) yield item;
					buffer = objectStart >= 0 ? afterKey.slice(objectStart) : '';
					if (objectStart >= 0) objectStart = 0;
				} else if (trimmed.length > 64 || trimmed.includes('\n')) {
					mode = 'ndjson';
					const lines = buffer.split(/\r?\n/);
					buffer = lines.pop() ?? '';
					for (const line of lines) {
						if (line.trim() !== '') yield JSON.parse(line);
					}
				}
				continue;
			}

			if (mode === 'ndjson') {
				buffer += text;
				const lines = buffer.split(/\r?\n/);
				buffer = lines.pop() ?? '';
				for (const line of lines) {
					if (line.trim() !== '') yield JSON.parse(line);
				}
				continue;
			}

			// array mode
			if (state.arrayEnded) continue;
			if (!state.arrayStarted) {
				buffer += text;
				const bracketIdx = buffer.indexOf('[');
				if (bracketIdx !== -1) {
					const rest = buffer.slice(bracketIdx);
					buffer = '';
					for (const item of processArrayChunk(rest)) yield item;
					if (objectStart >= 0) {
						buffer = rest.slice(objectStart);
						objectStart = 0;
					}
				}
				continue;
			}

			const yieldBuf = buffer + text;
			const startScan = objectStart === -1 ? 0 : buffer.length;
			let localDepth: number = depth;
			let localInStr: boolean = inString;
			let localEsc: boolean = escaped;
			let localStart: number = objectStart;

			for (let i = startScan; i < yieldBuf.length; i += 1) {
				const ch = yieldBuf[i];
				if (localStart === -1) {
					if (ch === '{') {
						localStart = i;
						localDepth = 1;
						localInStr = false;
						localEsc = false;
					} else if (ch === ']') {
						state.arrayEnded = true;
						break;
					}
					continue;
				}
				if (localInStr) {
					if (localEsc) {
						localEsc = false;
					} else if (ch === '\\') {
						localEsc = true;
					} else if (ch === '"') {
						localInStr = false;
					}
					continue;
				}
				if (ch === '"') {
					localInStr = true;
				} else if (ch === '{') {
					localDepth += 1;
				} else if (ch === '}') {
					localDepth -= 1;
					if (localDepth === 0) {
						const rawObj = yieldBuf.slice(localStart, i + 1);
						localStart = -1;
						yield JSON.parse(rawObj);
					}
				}
			}

			depth = localDepth;
			inString = localInStr;
			escaped = localEsc;
			if (localStart >= 0) {
				buffer = yieldBuf.slice(localStart);
				objectStart = 0;
			} else {
				buffer = '';
				objectStart = -1;
			}
		}

		if (mode === 'ndjson' && buffer.trim() !== '') {
			yield JSON.parse(buffer);
		} else if (mode === 'detect' && buffer.trim() !== '') {
			yield JSON.parse(buffer);
		}
	} catch (error) {
		if (
			error &&
			typeof error === 'object' &&
			'code' in error &&
			error.code === 'ENOENT'
		) {
			throw new MigrationError(
				'validation_error',
				`Firebase export file not found: ${filePath}`,
				2
			);
		}
		throw new MigrationError(
			'validation_error',
			'malformed JSON in Firebase export file',
			2
		);
	} finally {
		stream.destroy();
	}
}

/*
 * Converts a Firebase Auth user export into a canonical Spec 149 v1 migration package in O(1) memory,
 * preserving identifiers, explicit verification flags, disabled state, profiles, federated links, and
 * modified scrypt password hashes.
 */
export async function extractFirebaseAuth(
	input: ExtractFirebaseInput
): Promise<ExtractionSummary> {
	const sourceIssuer = assertValidIssuer(input.sourceIssuer);
	const retentionHours = assertValidRetentionHours(input.retentionHours);
	const omitPasswords = input.omitPasswords === true;

	if (input.hashConfig) {
		validateHashConfig(input.hashConfig);
	}

	const warnings: string[] = [];
	const skipped: Record<string, number> = {
		anonymousOrNoEmail: 0,
		invalidUsers: 0,
		unsupportedHashes: 0,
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
	let hashesExported = 0;
	let closedStats: Awaited<ReturnType<StreamingUsersWriter['close']>>;

	try {
		for await (const raw of streamFirebaseUsers(input.inputPath)) {
			if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
				skipped.invalidUsers += 1;
				continue;
			}
			const rec = raw as Record<string, unknown>;
			const id = typeof rec.localId === 'string' ? rec.localId.trim() : '';
			const email = typeof rec.email === 'string' ? rec.email.trim() : '';
			if (id === '') {
				skipped.invalidUsers += 1;
				continue;
			}
			if (email === '') {
				skipped.anonymousOrNoEmail += 1;
				continue;
			}

			let passwordHash: string | undefined;
			const rawHash =
				typeof rec.passwordHash === 'string' ? rec.passwordHash.trim() : '';
			const rawSalt = typeof rec.salt === 'string' ? rec.salt.trim() : '';
			if (rawHash !== '' && !omitPasswords) {
				if (!input.hashConfig) {
					throw new MigrationError(
						'validation_error',
						'Firebase export contains password hashes but no hashConfig was provided (pass --hash-config or --omit-passwords)',
						2
					);
				}
				if (rawSalt === '') {
					skipped.unsupportedHashes += 1;
					pushWarning(warnings, `user ${id}: missing salt for password hash`);
				} else {
					const formatted = `$firebase-scrypt$r=${String(input.hashConfig.rounds)},m=${String(input.hashConfig.memoryCost)},sk=${input.hashConfig.signerKey},ss=${input.hashConfig.saltSeparator}$${rawSalt}$${rawHash}`;
					const checked = validatePasswordHash(formatted);
					if (checked.ok) {
						passwordHash = formatted;
						hashesExported += 1;
					} else {
						skipped.unsupportedHashes += 1;
						pushWarning(warnings, `user ${id}: ${checked.reason}`);
					}
				}
			}

			const federated = Array.isArray(rec.providerUserInfo)
				? (rec.providerUserInfo as unknown[])
						.map((item) => {
							if (!item || typeof item !== 'object') return null;
							const info = item as Record<string, unknown>;
							const rawProv =
								typeof info.providerId === 'string'
									? info.providerId.trim()
									: '';
							const sub =
								typeof info.rawId === 'string' ? info.rawId.trim() : '';
							if (rawProv === '' || rawProv === 'password' || sub === '') {
								return null;
							}
							const mapped =
								input.providerIdMap?.[rawProv] ??
								rawProv.toLowerCase().replace(/[^a-z0-9-]/g, '-');
							return { providerId: mapped, sub };
						})
						.filter((x): x is { providerId: string; sub: string } => Boolean(x))
				: undefined;

			const displayName =
				typeof rec.displayName === 'string'
					? rec.displayName.trim()
					: undefined;

			await writer.write({
				id,
				email,
				verified: rec.emailVerified === true,
				active: rec.disabled !== true,
				...(passwordHash ? { passwordHash } : {}),
				...(displayName
					? { profile: { name: { formatted: displayName } } }
					: {}),
				...(federated && federated.length > 0 ? { federated } : {})
			});
		}
	} finally {
		closedStats = await writer.close();
	}

	const { usersPath, usersSha256, userCount } = closedStats;

	const capabilities: SourceCapabilities = {
		verificationKeys:
			verificationKeys.length > 0
				? { status: 'complete' }
				: {
						status: 'unavailable',
						reason: 'No public JWKS keys were supplied.'
					},
		passwordHashes: omitPasswords
			? {
					status: 'unavailable',
					reason: 'Password hashes were omitted per --omit-passwords.'
				}
			: skipped.unsupportedHashes > 0
				? {
						status: 'partial',
						reason: `${String(skipped.unsupportedHashes)} password hash(es) could not be converted.`
					}
				: hashesExported > 0
					? { status: 'complete' }
					: {
							status: 'unavailable',
							reason: 'No password hashes present in export.'
						},
		clientSecrets: {
			status: 'unavailable',
			reason: 'Firebase Auth exports do not contain OAuth client secrets.'
		},
		federationProviders: {
			status: 'unavailable',
			reason:
				'Firebase user exports do not include OAuth provider configurations.'
		},
		federatedLinks: { status: 'complete' },
		totpSecrets: {
			status: 'unavailable',
			reason: 'Firebase Auth user exports do not include portable TOTP seeds.'
		},
		passkeys: {
			status: 'unavailable',
			reason: 'Firebase Auth user exports do not include portable passkeys.'
		},
		groups: {
			status: 'unavailable',
			reason: 'Firebase Auth user exports do not define groups.'
		},
		resources: {
			status: 'unavailable',
			reason: 'Firebase Auth user exports do not declare APIs.'
		},
		clients: {
			status: 'unavailable',
			reason:
				'Firebase Auth user exports do not contain OAuth client definitions.'
		},
		users:
			skipped.anonymousOrNoEmail > 0 || skipped.invalidUsers > 0
				? {
						status: 'partial',
						reason: `${String(skipped.anonymousOrNoEmail)} email-less/anonymous and ${String(skipped.invalidUsers)} invalid user(s) skipped.`
					}
				: { status: 'complete' }
	};

	const bundle: MigrationBundle = {
		version: 1,
		source: 'firebase',
		sourceIssuer,
		exportedAt: new Date().toISOString(),
		capabilities,
		usersFile: path.basename(usersPath),
		usersSha256,
		userCount,
		verificationKeys,
		federationProviders: [],
		groups: [],
		resources: [],
		clients: [],
		groupMemberships: []
	};

	const manifest = await writeBundleManifest(input.outputDir, bundle);

	return {
		source: 'firebase',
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
