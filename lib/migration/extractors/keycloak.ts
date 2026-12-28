import fs from 'node:fs/promises';
import path from 'node:path';

import { isMaskedSecret } from '../../helpers/masked_secret.js';
import { validatePasswordHash } from '../../helpers/password.js';
import { decodeBase32, encodeBase32 } from '../../totp/base32.js';
import { MigrationError } from '../errors.js';
import type {
	BundleClient,
	BundleFederationProvider,
	BundleGroup,
	BundleGroupMembership,
	BundleVerificationKey,
	MigrationBundle,
	MigrationUserRecord,
	SourceCapabilities
} from '../types.js';
import {
	assertValidIssuer,
	assertValidRetentionHours,
	extractPublicVerificationKey,
	loadPublicJwksFile,
	pushWarning,
	StreamingUsersWriter,
	writeBundleManifest,
	type ExtractionSummary
} from './common.js';

export interface ExtractKeycloakInput {
	inputPath: string;
	outputDir: string;
	sourceIssuer: string;
	jwksPath?: string;
	retentionHours?: number;
	includeSystemClients?: boolean;
}

const SYSTEM_CLIENTS = new Set([
	'account',
	'account-console',
	'admin-cli',
	'broker',
	'realm-management',
	'security-admin-console'
]);

const BASE32_PATTERN = /^[A-Z2-7]{16,}$/;

interface RawKcGroup {
	id?: unknown;
	name?: unknown;
	path?: unknown;
	subGroups?: unknown;
}

function unpadBase64(raw: string): string {
	return raw.replace(/=+$/, '');
}

function asStringArray(value: unknown): string[] {
	if (!Array.isArray(value)) return [];
	return value.filter((item): item is string => typeof item === 'string');
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
	if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
		return value as Record<string, unknown>;
	}
	return undefined;
}

function asString(value: unknown): string | undefined {
	return typeof value === 'string' ? value : undefined;
}

function asNumber(value: unknown): number | undefined {
	return typeof value === 'number' && Number.isFinite(value)
		? value
		: undefined;
}

function parseJsonObject(raw: unknown): Record<string, unknown> | undefined {
	if (typeof raw !== 'string') return undefined;
	try {
		return asRecord(JSON.parse(raw));
	} catch {
		return undefined;
	}
}

function normalizeKeycloakPasswordCredential(
	cred: Record<string, unknown>
): { ok: true; hash: string } | { ok: false; reason: string } {
	const secretData = parseJsonObject(cred.secretData);
	const credData = parseJsonObject(cred.credentialData);
	const algorithm = (asString(credData?.algorithm) ?? '').toLowerCase();
	const value = asString(secretData?.value);
	const salt = asString(secretData?.salt);

	if (!value) {
		return { ok: false, reason: 'missing password credential value' };
	}

	if (isMaskedSecret(value)) {
		return { ok: false, reason: 'password credential is masked' };
	}

	// Pass-through for bcrypt hashes already stored in PHC format.
	if (algorithm === 'bcrypt' || /^\$2[aby]\$/.test(value)) {
		const checked = validatePasswordHash(value);
		return checked.ok
			? { ok: true, hash: value }
			: { ok: false, reason: checked.reason };
	}

	// Pass-through for canonical Argon2 PHC strings.
	if (/^\$argon2(id|i|d)\$/.test(value)) {
		const checked = validatePasswordHash(value);
		return checked.ok
			? { ok: true, hash: value }
			: { ok: false, reason: checked.reason };
	}

	if (algorithm === 'argon2') {
		if (!salt) return { ok: false, reason: 'argon2 credential missing salt' };
		const params =
			asRecord(secretData?.additionalParameters) ??
			asRecord(credData?.additionalParameters) ??
			asRecord(credData?.algorithmData);
		const typeRaw =
			asString(Array.isArray(params?.type) ? params.type[0] : params?.type) ??
			'id';
		const argonType =
			typeRaw === 'i' || typeRaw === 'd' || typeRaw === 'id' ? typeRaw : 'id';
		const memRaw: unknown = Array.isArray(params?.memory)
			? params.memory[0]
			: params?.memory;
		const parRaw: unknown = Array.isArray(params?.parallelism)
			? params.parallelism[0]
			: params?.parallelism;
		const memory = Number(memRaw ?? 7168);
		const parallelism = Number(parRaw ?? 1);
		const iterations = asNumber(credData?.hashIterations) ?? 5;
		const phc = `$argon2${argonType}$v=19$m=${String(memory)},t=${String(iterations)},p=${String(parallelism)}$${unpadBase64(salt)}$${unpadBase64(value)}`;
		const checked = validatePasswordHash(phc);
		return checked.ok
			? { ok: true, hash: phc }
			: { ok: false, reason: checked.reason };
	}

	if (algorithm === 'pbkdf2-sha256' || algorithm === 'pbkdf2-sha512') {
		if (!salt) return { ok: false, reason: `${algorithm} missing salt` };
		const iterations = asNumber(credData?.hashIterations) ?? 0;
		const phc = `$${algorithm}$i=${String(iterations)}$${salt}$${value}`;
		const checked = validatePasswordHash(phc);
		return checked.ok
			? { ok: true, hash: phc }
			: { ok: false, reason: checked.reason };
	}

	return {
		ok: false,
		reason: `unsupported Keycloak password algorithm: ${algorithm || 'unknown'}`
	};
}

function normalizeKeycloakOtpCredential(
	cred: Record<string, unknown>
): { ok: true; secret: string } | { ok: false; reason: string } {
	const secretData = parseJsonObject(cred.secretData);
	const credData = parseJsonObject(cred.credentialData);
	const subType = (asString(credData?.subType) ?? 'totp').toLowerCase();
	const algorithm = (asString(credData?.algorithm) ?? 'HmacSHA1').toUpperCase();
	const digits = asNumber(credData?.digits) ?? 6;
	const period = asNumber(credData?.period) ?? 30;
	const rawSecret = asString(secretData?.value) ?? '';

	if (subType !== 'totp') {
		return { ok: false, reason: `unsupported OTP subType: ${subType}` };
	}
	if (algorithm !== 'HMACSHA1' || digits !== 6 || period !== 30) {
		return {
			ok: false,
			reason: `non-standard TOTP parameters (${algorithm}, ${String(digits)} digits, ${String(period)}s)`
		};
	}
	if (rawSecret.trim() === '' || isMaskedSecret(rawSecret)) {
		return { ok: false, reason: 'OTP secret is empty or masked' };
	}

	const candidate = rawSecret
		.replace(/[\s-]+/g, '')
		.replace(/=+$/, '')
		.toUpperCase();
	if (BASE32_PATTERN.test(candidate)) {
		try {
			decodeBase32(candidate);
			return { ok: true, secret: candidate };
		} catch {
			// Fall through to raw UTF-8 byte encoding.
		}
	}

	const encoded = encodeBase32(Buffer.from(rawSecret, 'utf8'));
	if (!BASE32_PATTERN.test(encoded)) {
		return { ok: false, reason: 'OTP secret too short after Base32 encoding' };
	}
	return { ok: true, secret: encoded };
}

function flattenGroups(
	nodes: unknown,
	groups: BundleGroup[],
	pathToKey: Map<string, string>,
	nameToKey: Map<string, string>,
	seenKeys: Set<string>
): void {
	if (!Array.isArray(nodes)) return;
	for (const raw of nodes) {
		const node = raw as RawKcGroup;
		const name = asString(node.name)?.trim() ?? '';
		const groupPath = asString(node.path)?.trim();
		const id = asString(node.id)?.trim();
		if (name === '') continue;
		const key = id || groupPath || name;
		if (!seenKeys.has(key)) {
			seenKeys.add(key);
			groups.push({ key, displayName: name });
		}
		if (groupPath) pathToKey.set(groupPath, key);
		if (!nameToKey.has(name)) nameToKey.set(name, key);
		flattenGroups(node.subGroups, groups, pathToKey, nameToKey, seenKeys);
	}
}

function numericChunkOrder(a: string, b: string): number {
	const ma = /-users-(\d+)\.json$/i.exec(a);
	const mb = /-users-(\d+)\.json$/i.exec(b);
	if (ma && mb) {
		return Number.parseInt(ma[1], 10) - Number.parseInt(mb[1], 10);
	}
	return a.localeCompare(b);
}

async function readKeycloakSources(inputPath: string): Promise<{
	realm: Record<string, unknown>;
	userFiles: string[];
}> {
	let rawFile: string | null = null;
	try {
		rawFile = await fs.readFile(inputPath, 'utf8');
	} catch (error) {
		const code = (error as NodeJS.ErrnoException | null)?.code;
		if (code === 'ENOENT') {
			throw new MigrationError(
				'validation_error',
				`Keycloak export path not found: ${inputPath}`,
				2
			);
		}
		if (code !== 'EISDIR') {
			throw new MigrationError(
				'validation_error',
				`Keycloak export path unreadable: ${inputPath}`,
				2
			);
		}
	}

	if (rawFile !== null) {
		let parsed: unknown;
		try {
			parsed = JSON.parse(rawFile);
		} catch {
			throw new MigrationError(
				'validation_error',
				`Keycloak realm file is not valid JSON: ${inputPath}`,
				2
			);
		}
		const realm = asRecord(parsed);
		if (!realm) {
			throw new MigrationError(
				'validation_error',
				'Keycloak realm file must be a JSON object',
				2
			);
		}
		return { realm, userFiles: [] };
	}

	const entries = await fs.readdir(inputPath);
	const realmFile =
		entries.find((e) => e === 'realm.json') ??
		entries.find((e) => /-realm\.json$/i.test(e));
	if (!realmFile) {
		throw new MigrationError(
			'validation_error',
			`no realm.json or *-realm.json found in directory: ${inputPath}`,
			2
		);
	}

	let parsedRealm: unknown;
	try {
		parsedRealm = JSON.parse(
			await fs.readFile(path.join(inputPath, realmFile), 'utf8')
		);
	} catch {
		throw new MigrationError(
			'validation_error',
			`invalid JSON in Keycloak realm file: ${realmFile}`,
			2
		);
	}
	const realm = asRecord(parsedRealm);
	if (!realm) {
		throw new MigrationError(
			'validation_error',
			`Keycloak realm file must be a JSON object: ${realmFile}`,
			2
		);
	}

	const userFiles = entries
		.filter((e) => /-users-\d+\.json$/i.test(e))
		.sort(numericChunkOrder)
		.map((e) => path.join(inputPath, e));

	return { realm, userFiles };
}

function isValidAbsoluteUri(raw: string): boolean {
	if (raw.includes('*')) return false;
	try {
		const parsed = new URL(raw);
		return parsed.protocol === 'http:' || parsed.protocol === 'https:';
	} catch {
		return false;
	}
}

/*
 * Converts a Keycloak realm export (single file or split directory with `*-users-*.json`) into a
 * canonical Spec 149 v1 migration package. Detects partial UI exports, skips system/SAML/bearerOnly
 * entries honestly, normalizes supported password hashes and standard TOTP seeds, and strips every
 * private key member unconditionally.
 */
export async function extractKeycloakRealm(
	input: ExtractKeycloakInput
): Promise<ExtractionSummary> {
	const sourceIssuer = assertValidIssuer(input.sourceIssuer);
	const retentionHours = assertValidRetentionHours(input.retentionHours);
	const includeSystemClients = input.includeSystemClients === true;

	const { realm, userFiles } = await readKeycloakSources(input.inputPath);
	const warnings: string[] = [];
	const skipped: Record<string, number> = {
		systemClients: 0,
		samlClients: 0,
		bearerOnlyClients: 0,
		wildcardRedirectUris: 0,
		samlProviders: 0,
		unsupportedHashes: 0,
		nonStandardOtp: 0,
		invalidUsers: 0,
		privateKeysStripped: 0
	};

	// 1. Verification keys (optional external JWKS + any embedded realm keys)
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
	if (Array.isArray(realm.keys)) {
		for (const entry of realm.keys) {
			const res = extractPublicVerificationKey(
				entry,
				sourceIssuer,
				retentionHours
			);
			if (res.stripped) skipped.privateKeysStripped += 1;
			if (res.key) verificationKeys.push(res.key);
		}
	}

	// 2. Clients
	let anyMaskedSecret = false;
	let anyUnavailableSecret = false;
	const clients: BundleClient[] = [];
	if (Array.isArray(realm.clients)) {
		for (const raw of realm.clients) {
			const kc = asRecord(raw);
			if (!kc) continue;
			const clientId = asString(kc.clientId)?.trim() ?? '';
			if (clientId === '') continue;

			if (!includeSystemClients && SYSTEM_CLIENTS.has(clientId)) {
				skipped.systemClients += 1;
				continue;
			}
			const protocol = (
				asString(kc.protocol) ?? 'openid-connect'
			).toLowerCase();
			if (protocol === 'saml') {
				skipped.samlClients += 1;
				pushWarning(warnings, `skipped SAML client: ${clientId}`);
				continue;
			}
			if (kc.bearerOnly === true) {
				skipped.bearerOnlyClients += 1;
				continue;
			}

			const publicClient = kc.publicClient === true;
			const rawRedirects = asStringArray(kc.redirectUris);
			const redirectUris: string[] = [];
			for (const uri of rawRedirects) {
				if (isValidAbsoluteUri(uri)) {
					redirectUris.push(uri);
				} else {
					skipped.wildcardRedirectUris += 1;
					pushWarning(
						warnings,
						`filtered wildcard or relative redirectUri on client ${clientId}`
					);
				}
			}
			const rawOrigins = asStringArray(kc.webOrigins);
			const corsOrigins = rawOrigins.filter(
				(o) => o !== '+' && o !== '*' && isValidAbsoluteUri(o)
			);

			const grantTypes: string[] = [];
			const responseTypes: string[] = [];
			if (kc.standardFlowEnabled !== false) {
				grantTypes.push('authorization_code');
				responseTypes.push('code');
			}
			if (kc.serviceAccountsEnabled === true && !publicClient) {
				grantTypes.push('client_credentials');
			}
			if (grantTypes.length === 0) {
				grantTypes.push('authorization_code');
				responseTypes.push('code');
			} else if (grantTypes.includes('authorization_code')) {
				grantTypes.push('refresh_token');
			}

			const rawSecret = asString(kc.secret);
			const isMasked = rawSecret !== undefined && isMaskedSecret(rawSecret);
			const secretUnavailable =
				!publicClient &&
				(isMasked || rawSecret === undefined || rawSecret.trim() === '');
			if (isMasked) anyMaskedSecret = true;
			if (secretUnavailable) anyUnavailableSecret = true;

			clients.push({
				clientId,
				...(asString(kc.name) ? { clientName: asString(kc.name) } : {}),
				applicationType: 'web',
				grantTypes,
				...(responseTypes.length > 0 ? { responseTypes } : {}),
				...(redirectUris.length > 0 ? { redirectUris } : {}),
				...(corsOrigins.length > 0 ? { corsOrigins } : {}),
				tokenEndpointAuthMethod: publicClient ? 'none' : 'client_secret_basic',
				...(!publicClient && !secretUnavailable && rawSecret !== undefined
					? { clientSecret: rawSecret }
					: {}),
				...(secretUnavailable ? { secretUnavailable: true } : {})
			});
		}
	}

	// 3. Identity providers
	const federationProviders: BundleFederationProvider[] = [];
	if (Array.isArray(realm.identityProviders)) {
		for (const raw of realm.identityProviders) {
			const idp = asRecord(raw);
			if (!idp) continue;
			const providerId = (asString(idp.alias) ?? '').trim().toLowerCase();
			if (providerId === '') continue;
			const providerKind = (asString(idp.providerId) ?? '').toLowerCase();
			if (providerKind === 'saml') {
				skipped.samlProviders += 1;
				pushWarning(warnings, `skipped SAML identity provider: ${providerId}`);
				continue;
			}
			const config = asRecord(idp.config);
			const issuer =
				asString(config?.issuer) ??
				(providerKind === 'google'
					? 'https://accounts.google.com'
					: providerKind === 'github'
						? 'https://github.com'
						: undefined);
			const clientId = asString(config?.clientId)?.trim() ?? '';
			if (!issuer || clientId === '') {
				pushWarning(
					warnings,
					`skipped identity provider ${providerId}: missing issuer or clientId`
				);
				continue;
			}
			const rawSecret = asString(config?.clientSecret);
			const isMasked = rawSecret !== undefined && isMaskedSecret(rawSecret);
			const secretUnavailable =
				isMasked || rawSecret === undefined || rawSecret.trim() === '';
			if (isMasked) anyMaskedSecret = true;
			if (secretUnavailable) anyUnavailableSecret = true;

			const scopesRaw = asString(config?.defaultScope);
			const scopes = scopesRaw
				? scopesRaw.split(/\s+/).filter((s) => s !== '')
				: undefined;

			federationProviders.push({
				id: providerId,
				displayName: asString(idp.displayName) ?? providerId,
				enabled: secretUnavailable ? false : idp.enabled !== false,
				issuer,
				clientId,
				...(!secretUnavailable ? { clientSecret: rawSecret } : {}),
				...(secretUnavailable ? { secretUnavailable: true } : {}),
				...(scopes && scopes.length > 0 ? { scopes } : {}),
				emailTrusted: idp.trustEmail === true
			});
		}
	}

	// 4. Groups
	const groups: BundleGroup[] = [];
	const pathToKey = new Map<string, string>();
	const nameToKey = new Map<string, string>();
	const seenGroupKeys = new Set<string>();
	flattenGroups(realm.groups, groups, pathToKey, nameToKey, seenGroupKeys);

	// 5. Stream users (inline + split *-users-*.json)
	const writer = await StreamingUsersWriter.open(input.outputDir);
	const membershipMap = new Map<string, Set<string>>();
	let totpExported = 0;

	const processUserList = async (list: unknown[]) => {
		for (const raw of list) {
			const user = asRecord(raw);
			if (!user) {
				skipped.invalidUsers += 1;
				continue;
			}
			const id = asString(user.id)?.trim() ?? '';
			const email = asString(user.email)?.trim() ?? '';
			if (id === '' || email === '') {
				skipped.invalidUsers += 1;
				continue;
			}

			let passwordHash: string | undefined;
			let totp: MigrationUserRecord['totp'];
			if (Array.isArray(user.credentials)) {
				for (const rawCred of user.credentials) {
					const cred = asRecord(rawCred);
					if (!cred) continue;
					const type = (asString(cred.type) ?? '').toLowerCase();
					if (type === 'password' && passwordHash === undefined) {
						const norm = normalizeKeycloakPasswordCredential(cred);
						if (norm.ok) {
							passwordHash = norm.hash;
						} else {
							skipped.unsupportedHashes += 1;
							pushWarning(warnings, `user ${id}: ${norm.reason}`);
						}
					} else if (type === 'otp' && totp === undefined) {
						const norm = normalizeKeycloakOtpCredential(cred);
						if (norm.ok) {
							totp = { secret: norm.secret };
							totpExported += 1;
						} else {
							skipped.nonStandardOtp += 1;
							pushWarning(warnings, `user ${id}: ${norm.reason}`);
						}
					}
				}
			}

			const federated = Array.isArray(user.federatedIdentities)
				? user.federatedIdentities
						.map((rawFed) => {
							const fed = asRecord(rawFed);
							const providerId = asString(fed?.identityProvider)
								?.trim()
								.toLowerCase();
							const sub = asString(fed?.userId)?.trim();
							return providerId && sub ? { providerId, sub } : null;
						})
						.filter((item): item is { providerId: string; sub: string } =>
							Boolean(item)
						)
				: undefined;

			const givenName = asString(user.firstName)?.trim();
			const familyName = asString(user.lastName)?.trim();
			const userName = asString(user.username)?.trim();

			await writer.write({
				id,
				email,
				verified: user.emailVerified === true,
				active: user.enabled !== false,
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
				...(federated && federated.length > 0 ? { federated } : {}),
				...(totp ? { totp } : {})
			});

			for (const gRef of asStringArray(user.groups)) {
				const key = pathToKey.get(gRef) ?? nameToKey.get(gRef);
				if (!key) continue;
				let set = membershipMap.get(key);
				if (!set) {
					set = new Set<string>();
					membershipMap.set(key, set);
				}
				set.add(id);
			}
		}
	};

	let closedStats: Awaited<ReturnType<StreamingUsersWriter['close']>>;
	try {
		if (Array.isArray(realm.users)) {
			await processUserList(realm.users);
		}
		for (const file of userFiles) {
			let parsed: unknown;
			try {
				parsed = JSON.parse(await fs.readFile(file, 'utf8'));
			} catch {
				throw new MigrationError(
					'validation_error',
					`invalid JSON in Keycloak user chunk: ${path.basename(file)}`,
					2
				);
			}
			const obj = asRecord(parsed);
			if (Array.isArray(obj?.users)) {
				await processUserList(obj.users);
			} else if (Array.isArray(parsed)) {
				await processUserList(parsed);
			}
		}
	} finally {
		closedStats = await writer.close();
	}

	const { usersPath, usersSha256, userCount } = closedStats;

	const groupMemberships: BundleGroupMembership[] = [...membershipMap.entries()]
		.sort(([a], [b]) => a.localeCompare(b))
		.map(([groupKey, set]) => ({
			groupKey,
			userIds: [...set].sort()
		}));

	const exportMode: 'full' | 'partial' =
		userCount === 0 || anyMaskedSecret ? 'partial' : 'full';
	if (exportMode === 'partial') {
		pushWarning(
			warnings,
			'Detected partial Keycloak export (masked secrets and/or no users); use a full realm export for complete credentials and users.'
		);
	}

	const capabilities: SourceCapabilities = {
		verificationKeys:
			verificationKeys.length > 0
				? { status: 'complete' }
				: {
						status: 'unavailable',
						reason:
							'No public JWKS keys were provided or present in the export.'
					},
		passwordHashes:
			userCount === 0
				? { status: 'unavailable', reason: 'No users present in export.' }
				: skipped.unsupportedHashes > 0
					? {
							status: 'partial',
							reason: `${String(skipped.unsupportedHashes)} unsupported or masked password hash(es) skipped.`
						}
					: { status: 'complete' },
		clientSecrets: anyUnavailableSecret
			? {
					status: anyMaskedSecret ? 'unavailable' : 'partial',
					reason:
						'One or more confidential client or provider secrets were masked or absent.'
				}
			: { status: 'complete' },
		federationProviders:
			skipped.samlProviders > 0
				? {
						status: 'partial',
						reason: `${String(skipped.samlProviders)} SAML provider(s) skipped (unsupported).`
					}
				: { status: 'complete' },
		federatedLinks: { status: 'complete' },
		totpSecrets:
			skipped.nonStandardOtp > 0
				? {
						status: 'partial',
						reason: `${String(skipped.nonStandardOtp)} non-standard OTP credential(s) skipped.`
					}
				: totpExported > 0
					? { status: 'complete' }
					: {
							status: 'unavailable',
							reason: 'No standard TOTP credentials found in export.'
						},
		passkeys: {
			status: 'unavailable',
			reason: 'Keycloak exports do not include portable WebAuthn passkeys.'
		},
		groups: { status: 'complete' },
		resources: {
			status: 'unavailable',
			reason: 'Keycloak realm exports do not map FoxAuth declared APIs.'
		},
		clients:
			skipped.samlClients > 0 || skipped.wildcardRedirectUris > 0
				? {
						status: 'partial',
						reason: 'Some SAML clients or wildcard redirect URIs were skipped.'
					}
				: { status: 'complete' },
		users:
			userCount === 0
				? {
						status: 'unavailable',
						reason: 'Partial Keycloak export contained zero users.'
					}
				: skipped.invalidUsers > 0
					? {
							status: 'partial',
							reason: `${String(skipped.invalidUsers)} user record(s) lacked id or email.`
						}
					: { status: 'complete' }
	};

	const realmName = asString(realm.realm) ?? undefined;
	const bundle: MigrationBundle = {
		version: 1,
		source: 'keycloak',
		...(realmName ? { sourceProjectId: realmName } : {}),
		sourceIssuer,
		exportedAt: new Date().toISOString(),
		capabilities,
		usersFile: path.basename(usersPath),
		usersSha256,
		userCount,
		verificationKeys,
		federationProviders,
		groups,
		resources: [],
		clients,
		groupMemberships
	};

	const manifest = await writeBundleManifest(input.outputDir, bundle);

	return {
		source: 'keycloak',
		bundlePath: manifest.bundlePath,
		usersPath,
		userCount,
		bundleSha256: manifest.bundleSha256,
		usersSha256,
		exportMode,
		skipped,
		warnings,
		...(manifest.osPermissionWarning
			? { osPermissionWarning: manifest.osPermissionWarning }
			: {})
	};
}
