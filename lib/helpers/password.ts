import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { isMaskedSecret } from './masked_secret.js';

const pbkdf2Async = promisify(crypto.pbkdf2);

export type PasswordHashFamily =
	| 'argon2id'
	| 'argon2i'
	| 'argon2d'
	| 'bcrypt'
	| 'pbkdf2-sha256'
	| 'pbkdf2-sha512'
	| 'scrypt'
	| 'firebase-scrypt';

export type HashValidationResult =
	| { ok: true; family: PasswordHashFamily; needsRehash: boolean }
	| { ok: false; reason: string };

export interface PasswordVerifyResult {
	valid: boolean;
	needsRehash: boolean;
}

const MAX_MEMORY_BYTES = 128 * 1024 * 1024;
const MAX_ARGON2_MEMORY_KIB = 128 * 1024;
const NATIVE_ARGON2_MEMORY_KIB = 65_536;
const NATIVE_ARGON2_TIME = 2;

const ARGON2_PATTERN =
	/^\$(argon2id|argon2i|argon2d)\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/=_-]+)\$([A-Za-z0-9+/=_-]+)$/;
const BCRYPT_PATTERN = /^\$2[aby]\$(\d{2})\$[./A-Za-z0-9]{53}$/;
const PBKDF2_PATTERN =
	/^\$pbkdf2-(sha256|sha512)\$i=(\d+)\$([A-Za-z0-9+/=_-]+)\$([A-Za-z0-9+/=_-]+)$/;
const SCRYPT_PATTERN =
	/^\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$([A-Za-z0-9+/=_-]+)\$([A-Za-z0-9+/=_-]+)$/;
const FIREBASE_SCRYPT_PATTERN =
	/^\$firebase-scrypt\$r=(\d+),m=(\d+),sk=([A-Za-z0-9+/=_-]+),ss=([A-Za-z0-9+/=_-]*)\$([A-Za-z0-9+/=_-]+)\$([A-Za-z0-9+/=_-]+)$/;

function decodeBase64Flexible(input: string): Buffer | null {
	if (input === '') return Buffer.alloc(0);
	const isUrl = input.includes('-') || input.includes('_');
	const isStd = input.includes('+') || input.includes('/');
	if (isUrl && isStd) return null;
	try {
		const buf = Buffer.from(input, isUrl ? 'base64url' : 'base64');
		return buf;
	} catch {
		return null;
	}
}

function scryptAsync(
	password: string,
	salt: Buffer,
	keylen: number,
	options: crypto.ScryptOptions
): Promise<Buffer> {
	return new Promise((resolve, reject) => {
		crypto.scrypt(password, salt, keylen, options, (error, derived) => {
			if (error) reject(error);
			else resolve(derived);
		});
	});
}

function equalBytes(actual: Buffer, expected: Buffer): boolean {
	if (actual.length !== expected.length) return false;
	return crypto.timingSafeEqual(actual, expected);
}

function parseIntStrict(raw: string): number | null {
	if (!/^\d+$/.test(raw)) return null;
	const parsed = Number.parseInt(raw, 10);
	return Number.isSafeInteger(parsed) ? parsed : null;
}

/*
 * Validates an imported or stored password hash against the five supported modern families and strict
 * DoS bounds (specs/148). PBKDF2, scrypt, and Firebase scrypt accept canonical lowercase parameter
 * order only; weak legacy families (MD5, SHA-1, SHA-256/512) and placeholders are rejected outright.
 */
export function validatePasswordHash(hash: string): HashValidationResult {
	if (typeof hash !== 'string' || hash === '' || isMaskedSecret(hash)) {
		return { ok: false, reason: 'invalid or masked password hash' };
	}

	const argon2Match = ARGON2_PATTERN.exec(hash);
	if (argon2Match) {
		const algorithm = argon2Match[1] as 'argon2id' | 'argon2i' | 'argon2d';
		const memory = parseIntStrict(argon2Match[2]);
		const time = parseIntStrict(argon2Match[3]);
		const parallelism = parseIntStrict(argon2Match[4]);
		if (
			memory === null ||
			time === null ||
			parallelism === null ||
			memory < 1 ||
			memory > MAX_ARGON2_MEMORY_KIB ||
			time < 1 ||
			time > 10 ||
			parallelism < 1 ||
			parallelism > 8
		) {
			return { ok: false, reason: 'argon2 parameters out of safe bounds' };
		}
		const needsRehash =
			algorithm !== 'argon2id' ||
			memory < NATIVE_ARGON2_MEMORY_KIB ||
			time < NATIVE_ARGON2_TIME;
		return { ok: true, family: algorithm, needsRehash };
	}

	const bcryptMatch = BCRYPT_PATTERN.exec(hash);
	if (bcryptMatch) {
		const cost = parseIntStrict(bcryptMatch[1]);
		if (cost === null || cost < 8 || cost > 14) {
			return { ok: false, reason: 'bcrypt cost must be between 8 and 14' };
		}
		return { ok: true, family: 'bcrypt', needsRehash: true };
	}

	const pbkdf2Match = PBKDF2_PATTERN.exec(hash);
	if (pbkdf2Match) {
		const digest = pbkdf2Match[1] as 'sha256' | 'sha512';
		const iterations = parseIntStrict(pbkdf2Match[2]);
		const salt = decodeBase64Flexible(pbkdf2Match[3]);
		const key = decodeBase64Flexible(pbkdf2Match[4]);
		if (
			iterations === null ||
			iterations < 10_000 ||
			iterations > 1_000_000 ||
			!salt ||
			salt.length < 8 ||
			salt.length > 64 ||
			!key ||
			key.length < 16 ||
			key.length > 64
		) {
			return { ok: false, reason: 'pbkdf2 parameters out of safe bounds' };
		}
		return {
			ok: true,
			family: digest === 'sha256' ? 'pbkdf2-sha256' : 'pbkdf2-sha512',
			needsRehash: true
		};
	}

	const scryptMatch = SCRYPT_PATTERN.exec(hash);
	if (scryptMatch) {
		const ln = parseIntStrict(scryptMatch[1]);
		const r = parseIntStrict(scryptMatch[2]);
		const p = parseIntStrict(scryptMatch[3]);
		const salt = decodeBase64Flexible(scryptMatch[4]);
		const key = decodeBase64Flexible(scryptMatch[5]);
		if (
			ln === null ||
			r === null ||
			p === null ||
			ln < 12 ||
			ln > 17 ||
			r < 1 ||
			r > 16 ||
			p < 1 ||
			p > 8 ||
			128 * 2 ** ln * r > MAX_MEMORY_BYTES ||
			!salt ||
			salt.length < 8 ||
			salt.length > 64 ||
			!key ||
			key.length < 16 ||
			key.length > 64
		) {
			return { ok: false, reason: 'scrypt parameters out of safe bounds' };
		}
		return { ok: true, family: 'scrypt', needsRehash: true };
	}

	const firebaseMatch = FIREBASE_SCRYPT_PATTERN.exec(hash);
	if (firebaseMatch) {
		const rounds = parseIntStrict(firebaseMatch[1]);
		const memCost = parseIntStrict(firebaseMatch[2]);
		const signerKey = decodeBase64Flexible(firebaseMatch[3]);
		const saltSep = decodeBase64Flexible(firebaseMatch[4]);
		const salt = decodeBase64Flexible(firebaseMatch[5]);
		const expected = decodeBase64Flexible(firebaseMatch[6]);
		if (
			rounds === null ||
			memCost === null ||
			rounds < 1 ||
			rounds > 16 ||
			memCost < 8 ||
			memCost > 16 ||
			128 * 2 ** memCost * rounds > MAX_MEMORY_BYTES ||
			!signerKey ||
			signerKey.length < 1 ||
			signerKey.length > 128 ||
			!saltSep ||
			saltSep.length > 64 ||
			!salt ||
			salt.length < 1 ||
			salt.length > 64 ||
			!expected ||
			expected.length !== signerKey.length
		) {
			return {
				ok: false,
				reason: 'firebase-scrypt parameters out of safe bounds'
			};
		}
		return { ok: true, family: 'firebase-scrypt', needsRehash: true };
	}

	return { ok: false, reason: 'unsupported password hash format' };
}

export async function verifyPassword(
	plain: string,
	stored: string
): Promise<PasswordVerifyResult> {
	const checked = validatePasswordHash(stored);
	if (!checked.ok) {
		return { valid: false, needsRehash: false };
	}

	try {
		switch (checked.family) {
			case 'argon2id':
			case 'argon2i':
			case 'argon2d':
			case 'bcrypt': {
				const valid = await Bun.password.verify(plain, stored);
				return { valid, needsRehash: valid && checked.needsRehash };
			}
			case 'pbkdf2-sha256':
			case 'pbkdf2-sha512': {
				const match = PBKDF2_PATTERN.exec(stored);
				if (!match) return { valid: false, needsRehash: false };
				const digest = match[1];
				const iterations = Number.parseInt(match[2], 10);
				const salt = decodeBase64Flexible(match[3]);
				const expected = decodeBase64Flexible(match[4]);
				if (!salt || !expected) return { valid: false, needsRehash: false };
				const derived = await pbkdf2Async(
					plain,
					salt,
					iterations,
					expected.length,
					digest
				);
				const valid = equalBytes(derived, expected);
				return { valid, needsRehash: valid };
			}
			case 'scrypt': {
				const match = SCRYPT_PATTERN.exec(stored);
				if (!match) return { valid: false, needsRehash: false };
				const N = 2 ** Number.parseInt(match[1], 10);
				const r = Number.parseInt(match[2], 10);
				const p = Number.parseInt(match[3], 10);
				const salt = decodeBase64Flexible(match[4]);
				const expected = decodeBase64Flexible(match[5]);
				if (!salt || !expected) return { valid: false, needsRehash: false };
				const derived = await scryptAsync(plain, salt, expected.length, {
					N,
					r,
					p,
					maxmem: MAX_MEMORY_BYTES + 1024 * 1024
				});
				const valid = equalBytes(derived, expected);
				return { valid, needsRehash: valid };
			}
			case 'firebase-scrypt': {
				const match = FIREBASE_SCRYPT_PATTERN.exec(stored);
				if (!match) return { valid: false, needsRehash: false };
				const r = Number.parseInt(match[1], 10);
				const N = 2 ** Number.parseInt(match[2], 10);
				const signerKey = decodeBase64Flexible(match[3]);
				const saltSep = decodeBase64Flexible(match[4]);
				const salt = decodeBase64Flexible(match[5]);
				const expected = decodeBase64Flexible(match[6]);
				if (!signerKey || !saltSep || !salt || !expected) {
					return { valid: false, needsRehash: false };
				}
				const derivedKey = await scryptAsync(
					plain,
					Buffer.concat([salt, saltSep]),
					32,
					{ N, r, p: 1, maxmem: MAX_MEMORY_BYTES + 1024 * 1024 }
				);
				const cipher = crypto.createCipheriv(
					'aes-256-ctr',
					derivedKey,
					Buffer.alloc(16, 0)
				);
				const encrypted = Buffer.concat([
					cipher.update(signerKey),
					cipher.final()
				]);
				const valid = equalBytes(encrypted, expected);
				return { valid, needsRehash: valid };
			}
		}
	} catch {
		return { valid: false, needsRehash: false };
	}
}

export async function hashPassword(plain: string): Promise<string> {
	return Bun.password.hash(plain);
}
