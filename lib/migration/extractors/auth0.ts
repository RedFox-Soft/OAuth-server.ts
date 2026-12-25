import fs from 'node:fs/promises';

import type { EndUserProfile, ScopeDescription } from '../../adapters/types.js';
import { isMaskedSecret } from '../../helpers/masked_secret.js';
import { validatePasswordHash } from '../../helpers/password.js';
import { MigrationError } from '../errors.js';
import type {
	BundleClient,
	BundleFederationProvider,
	BundleGroup,
	BundleGroupMembership,
	BundleResource,
	BundleVerificationKey,
	CapabilityEntry,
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
import {
	assertSaasBaseUrl,
	saasFetchJson,
	type SaasHttpClientOptions
} from './http.js';

export interface Auth0ExtractOptions {
	domain: string;
	managementToken: string;
	outputDir: string;
	sourceIssuer?: string;
	apiBaseUrl?: string;
	jwksPath?: string;
	passwordExportPath?: string;
	retentionHours?: number;
	pageSize?: number;
	http?: SaasHttpClientOptions;
}

const SUPPORTED_GRANTS = new Set([
	'authorization_code',
	'refresh_token',
	'client_credentials',
	'urn:ietf:params:oauth:grant-type:device_code'
]);

const KNOWN_AUTH0_SOCIAL_ISSUERS: Record<string, string> = {
	'google-oauth2': 'https://accounts.google.com',
	apple: 'https://appleid.apple.com',
	windowslive: 'https://login.microsoftonline.com/common/v2.0',
	github: 'https://github.com'
};

const LOCAL_STRATEGIES = new Set(['auth0', 'email', 'sms']);

function asRecord(value: unknown): Record<string, unknown> | null {
	return value !== null && typeof value === 'object' && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}

function asString(value: unknown): string | undefined {
	return typeof value === 'string' && value.trim() !== '' ? value : undefined;
}

function asStringArray(value: unknown): string[] {
	return Array.isArray(value)
		? value.filter((item): item is string => typeof item === 'string')
		: [];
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

function assertPageSize(
	raw: number | undefined,
	defaultValue: number,
	max: number
): number {
	const value = raw ?? defaultValue;
	if (!Number.isInteger(value) || value < 1 || value > max) {
		throw new MigrationError(
			'validation_error',
			`pageSize must be an integer between 1 and ${String(max)}`,
			2
		);
	}
	return value;
}

function normalizeDomain(raw: string): string {
	const trimmed = raw
		.trim()
		.replace(/^https?:\/\//i, '')
		.replace(/\/+$/, '');
	if (trimmed === '' || trimmed.includes('/') || /\s/.test(trimmed)) {
		throw new MigrationError(
			'validation_error',
			'Auth0 domain must be a non-empty hostname without path',
			2
		);
	}
	return trimmed.toLowerCase();
}

function normalizeGroupKey(raw: string): string {
	const cleaned = raw
		.trim()
		.toLowerCase()
		.replace(/[^a-z0-9._-]+/g, '-')
		.replace(/^-+|-+$/g, '');
	return cleaned || 'group';
}

function mapAuth0Profile(
	user: Record<string, unknown>
): EndUserProfile | undefined {
	const givenName = asString(user.given_name);
	const familyName = asString(user.family_name);
	const formatted = asString(user.name);
	const nickName = asString(user.nickname);
	const profile: EndUserProfile = {};
	if (givenName || familyName || formatted) {
		profile.name = {
			...(formatted ? { formatted } : {}),
			...(givenName ? { givenName } : {}),
			...(familyName ? { familyName } : {})
		};
	}
	if (formatted) profile.displayName = formatted;
	if (nickName) profile.nickName = nickName;
	return Object.keys(profile).length > 0 ? profile : undefined;
}

interface PasswordLookup {
	byId: Map<string, string>;
	byEmail: Map<string, string>;
}

async function loadAuth0PasswordExport(
	exportPath: string
): Promise<PasswordLookup> {
	let rawText: string;
	try {
		rawText = await fs.readFile(exportPath, 'utf8');
	} catch {
		throw new MigrationError(
			'validation_error',
			`Auth0 password export file not found or unreadable: ${exportPath}`,
			2
		);
	}

	const entries: unknown[] = [];
	const trimmed = rawText.trim();
	if (trimmed === '') {
		return { byId: new Map(), byEmail: new Map() };
	}

	if (trimmed.startsWith('[')) {
		let parsed: unknown;
		try {
			parsed = JSON.parse(trimmed);
		} catch {
			throw new MigrationError(
				'validation_error',
				'Auth0 password export JSON array is invalid',
				2
			);
		}
		if (!Array.isArray(parsed)) {
			throw new MigrationError(
				'validation_error',
				'Auth0 password export must be a JSON array or NDJSON',
				2
			);
		}
		entries.push(...(parsed as unknown[]));
	} else {
		for (const line of trimmed.split(/\r?\n/)) {
			const cleaned = line.trim();
			if (cleaned === '') continue;
			try {
				entries.push(JSON.parse(cleaned));
			} catch {
				throw new MigrationError(
					'validation_error',
					'Auth0 password export NDJSON contains an invalid JSON line',
					2
				);
			}
		}
	}

	const byId = new Map<string, string>();
	const byEmail = new Map<string, string>();
	for (const rawEntry of entries) {
		const rec = asRecord(rawEntry);
		if (!rec) continue;
		const id = asString(rec.user_id) ?? asString(rec.id);
		const email = asString(rec.email)?.toLowerCase();
		const custom = asRecord(rec.custom_password_hash);
		const hash =
			asString(rec.passwordHash) ??
			asString(rec.password_hash) ??
			asString(custom?.value) ??
			(typeof custom?.hash === 'string' ? custom.hash : undefined);
		if (!hash) continue;
		if (id) byId.set(id, hash);
		if (email) byEmail.set(email, hash);
	}
	return { byId, byEmail };
}

/*
 * Performs a strictly read-only Auth0 Management API v2 extraction into a canonical Spec 149 v1
 * package. Skips built-in global/system clients and Auth0's Management API, detects masked secrets,
 * flags SAML connections honestly, streams paginated users in O(1) memory, and optionally merges
 * a separate Auth0 support password-hash export.
 */
export async function extractAuth0Tenant(
	options: Auth0ExtractOptions
): Promise<ExtractionSummary> {
	const domain = normalizeDomain(options.domain);
	const managementToken = options.managementToken.trim();
	if (managementToken === '') {
		throw new MigrationError(
			'validation_error',
			'Auth0 managementToken must be non-empty',
			2
		);
	}

	const sourceIssuer = assertValidIssuer(
		options.sourceIssuer ?? `https://${domain}/`
	);
	const allowLoopback =
		options.http?.allowLoopback ?? Boolean(options.apiBaseUrl);
	const apiBaseUrl = assertSaasBaseUrl(
		options.apiBaseUrl ?? `https://${domain}`,
		{ allowLoopback, label: 'Auth0 apiBaseUrl' }
	);
	const retentionHours = assertValidRetentionHours(options.retentionHours);
	const pageSize = assertPageSize(options.pageSize, 100, 100);
	const httpClient: SaasHttpClientOptions = {
		...options.http,
		allowLoopback
	};
	const authHeaders = {
		Authorization: `Bearer ${managementToken}`,
		Accept: 'application/json'
	};

	const baseOrigin = apiBaseUrl.href.replace(/\/+$/, '');
	const warnings: string[] = [];
	const skipped: Record<string, number> = {
		systemClients: 0,
		systemApis: 0,
		wildcardRedirectUris: 0,
		clientsWithoutRedirectUris: 0,
		samlConnections: 0,
		unsupportedConnections: 0,
		missingEmail: 0,
		unsupportedPasswordHashes: 0,
		privateKeysStripped: 0
	};

	// 1. Public JWKS (sent WITHOUT Authorization header)
	const verificationKeys: BundleVerificationKey[] = [];
	if (options.jwksPath) {
		const loaded = await loadPublicJwksFile(
			options.jwksPath,
			sourceIssuer,
			retentionHours
		);
		verificationKeys.push(...loaded.keys);
		skipped.privateKeysStripped += loaded.privateKeysStripped;
		for (const w of loaded.warnings) pushWarning(warnings, w);
	} else {
		const jwksRes = await saasFetchJson<{ keys?: unknown[] }>(
			`${baseOrigin}/.well-known/jwks.json`,
			{
				method: 'GET',
				headers: { Accept: 'application/json' },
				label: 'Auth0 JWKS'
			},
			httpClient
		);
		const rawKeys = Array.isArray(jwksRes.data.keys) ? jwksRes.data.keys : [];
		for (const entry of rawKeys) {
			const res = extractPublicVerificationKey(
				entry,
				sourceIssuer,
				retentionHours
			);
			if (res.stripped) skipped.privateKeysStripped += 1;
			if (res.key) verificationKeys.push(res.key);
			else if (res.warning) pushWarning(warnings, res.warning);
		}
	}

	async function fetchAllPages(
		pathPrefix: string,
		label: string
	): Promise<unknown[]> {
		const all: unknown[] = [];
		for (let page = 0; ; page += 1) {
			const sep = pathPrefix.includes('?') ? '&' : '?';
			const res = await saasFetchJson<unknown[]>(
				`${baseOrigin}${pathPrefix}${sep}page=${String(page)}&per_page=${String(pageSize)}`,
				{ method: 'GET', headers: authHeaders, label },
				httpClient
			);
			const items = Array.isArray(res.data) ? res.data : [];
			all.push(...items);
			if (items.length < pageSize) break;
		}
		return all;
	}

	// 2. Clients
	const rawClients = await fetchAllPages(
		'/api/v2/clients',
		'Auth0 clients API'
	);
	const clients: BundleClient[] = [];
	let confidentialClients = 0;
	let unavailableClientSecrets = 0;
	let maskedClientSecrets = 0;

	for (const raw of rawClients) {
		const c = asRecord(raw);
		if (!c) continue;
		const clientId = asString(c.client_id);
		if (!clientId) continue;
		const name = asString(c.name) ?? '';
		if (
			c.global === true ||
			c.is_system === true ||
			name === 'All Applications' ||
			name === 'API Explorer Application'
		) {
			skipped.systemClients += 1;
			continue;
		}

		const authMethodRaw = asString(c.token_endpoint_auth_method);
		const appTypeRaw = (asString(c.app_type) ?? 'regular_web').toLowerCase();
		const isPublic =
			authMethodRaw === 'none' ||
			appTypeRaw === 'spa' ||
			appTypeRaw === 'native';
		const tokenEndpointAuthMethod = isPublic
			? 'none'
			: authMethodRaw === 'client_secret_post'
				? 'client_secret_post'
				: 'client_secret_basic';

		const rawRedirects = asStringArray(c.callbacks);
		const redirectUris: string[] = [];
		for (const uri of rawRedirects) {
			if (isValidAbsoluteUri(uri)) redirectUris.push(uri);
			else {
				skipped.wildcardRedirectUris += 1;
				pushWarning(
					warnings,
					`filtered wildcard or relative redirectUri on Auth0 client ${clientId}`
				);
			}
		}
		const postLogoutRedirectUris = asStringArray(c.allowed_logout_urls).filter(
			isValidAbsoluteUri
		);
		const corsOrigins = asStringArray(c.web_origins).filter(isValidAbsoluteUri);

		const rawGrants = asStringArray(c.grant_types);
		const grantTypes = rawGrants.filter((g) => SUPPORTED_GRANTS.has(g));
		if (grantTypes.length === 0) {
			grantTypes.push(
				appTypeRaw === 'non_interactive'
					? 'client_credentials'
					: 'authorization_code'
			);
		}
		if (isPublic && grantTypes.includes('client_credentials')) {
			const filtered = grantTypes.filter((g) => g !== 'client_credentials');
			grantTypes.length = 0;
			grantTypes.push(
				...(filtered.length > 0 ? filtered : ['authorization_code'])
			);
		}
		if (
			redirectUris.length === 0 &&
			grantTypes.includes('authorization_code')
		) {
			const filtered = grantTypes.filter(
				(g) =>
					g !== 'authorization_code' &&
					(g !== 'refresh_token' ||
						grantTypes.includes('urn:ietf:params:oauth:grant-type:device_code'))
			);
			if (filtered.length === 0) {
				skipped.clientsWithoutRedirectUris += 1;
				pushWarning(
					warnings,
					`skipped Auth0 client ${clientId}: authorization_code requires at least one valid redirectUri`
				);
				continue;
			}
			grantTypes.length = 0;
			grantTypes.push(...filtered);
			pushWarning(
				warnings,
				`stripped authorization_code from Auth0 client ${clientId}: no valid redirectUris`
			);
		}
		const rawSecret = asString(c.client_secret);
		const masked = rawSecret !== undefined && isMaskedSecret(rawSecret);
		const secretUnavailable = !isPublic && (rawSecret === undefined || masked);
		if (!isPublic) {
			confidentialClients += 1;
			if (masked) maskedClientSecrets += 1;
			if (secretUnavailable) unavailableClientSecrets += 1;
		}

		clients.push({
			clientId,
			...(name ? { clientName: name } : {}),
			applicationType: appTypeRaw === 'native' ? 'native' : 'web',
			grantTypes,
			...(redirectUris.length > 0 ? { redirectUris } : {}),
			...(postLogoutRedirectUris.length > 0 ? { postLogoutRedirectUris } : {}),
			...(corsOrigins.length > 0 ? { corsOrigins } : {}),
			tokenEndpointAuthMethod,
			...(!isPublic && !secretUnavailable && rawSecret !== undefined
				? { clientSecret: rawSecret }
				: {}),
			...(secretUnavailable ? { secretUnavailable: true } : {})
		});
	}

	// 3. Resource Servers (APIs)
	const managementApiId = `https://${domain}/api/v2/`;
	const rawApis = await fetchAllPages(
		'/api/v2/resource-servers',
		'Auth0 resource servers API'
	);
	const resources: BundleResource[] = [];
	for (const raw of rawApis) {
		const api = asRecord(raw);
		if (!api) continue;
		const identifier = asString(api.identifier);
		if (!identifier) continue;
		if (api.is_system === true || identifier === managementApiId) {
			skipped.systemApis += 1;
			continue;
		}
		const rawScopes = Array.isArray(api.scopes) ? api.scopes : [];
		const scopes: string[] = [];
		const scopeDescriptions: Record<string, ScopeDescription> = {};
		for (const s of rawScopes) {
			const sRec = asRecord(s);
			const value = asString(sRec?.value);
			if (!value) continue;
			scopes.push(value);
			const desc = asString(sRec?.description);
			if (desc) scopeDescriptions[value] = { description: desc };
		}
		const ttl =
			typeof api.token_lifetime === 'number' &&
			Number.isFinite(api.token_lifetime) &&
			api.token_lifetime > 0
				? api.token_lifetime
				: undefined;
		resources.push({
			identifier,
			name: asString(api.name) ?? identifier,
			scopes,
			...(Object.keys(scopeDescriptions).length > 0
				? { scopeDescriptions }
				: {}),
			...(ttl !== undefined ? { accessTokenTTL: ttl } : {})
		});
	}

	// 4. Connections (OIDC / social)
	const rawConnections = await fetchAllPages(
		'/api/v2/connections',
		'Auth0 connections API'
	);
	const federationProviders: BundleFederationProvider[] = [];
	let unavailableProviderSecrets = 0;
	for (const raw of rawConnections) {
		const conn = asRecord(raw);
		if (!conn) continue;
		const name = asString(conn.name);
		const strategy = (asString(conn.strategy) ?? '').toLowerCase();
		if (!name || LOCAL_STRATEGIES.has(strategy)) continue;
		if (strategy === 'samlp') {
			skipped.samlConnections += 1;
			pushWarning(warnings, `skipped Auth0 SAML connection: ${name}`);
			continue;
		}
		const opts = asRecord(conn.options);
		const issuer =
			strategy === 'oidc'
				? (asString(opts?.issuer) ?? asString(opts?.discovery_url))
				: KNOWN_AUTH0_SOCIAL_ISSUERS[strategy];
		const clientId = asString(opts?.client_id);
		if (!issuer || !clientId) {
			skipped.unsupportedConnections += 1;
			pushWarning(
				warnings,
				`skipped Auth0 connection ${name} (${strategy}): missing issuer or client_id`
			);
			continue;
		}
		const rawSecret = asString(opts?.client_secret);
		const masked = rawSecret !== undefined && isMaskedSecret(rawSecret);
		const secretUnavailable = rawSecret === undefined || masked;
		if (secretUnavailable) unavailableProviderSecrets += 1;

		const rawScopes = opts?.scope;
		const scopes =
			typeof rawScopes === 'string'
				? rawScopes.split(/\s+/).filter(Boolean)
				: asStringArray(rawScopes);

		federationProviders.push({
			id: normalizeGroupKey(name),
			displayName: asString(conn.display_name) ?? name,
			enabled: !secretUnavailable,
			issuer,
			clientId,
			...(!secretUnavailable && rawSecret ? { clientSecret: rawSecret } : {}),
			...(secretUnavailable ? { secretUnavailable: true } : {}),
			...(scopes.length > 0 ? { scopes } : {})
		});
	}

	// 5. Roles -> Groups & raw memberships
	const rawRoles = await fetchAllPages('/api/v2/roles', 'Auth0 roles API');
	const groups: BundleGroup[] = [];
	const rawMemberships: BundleGroupMembership[] = [];
	for (const raw of rawRoles) {
		const role = asRecord(raw);
		if (!role) continue;
		const roleId = asString(role.id);
		const roleName = asString(role.name);
		if (!roleId || !roleName) continue;
		const key = normalizeGroupKey(roleName);
		groups.push({ key, displayName: roleName, id: roleId });
		const roleUsers = await fetchAllPages(
			`/api/v2/roles/${encodeURIComponent(roleId)}/users`,
			'Auth0 role members API'
		);
		const userIds: string[] = [];
		for (const u of roleUsers) {
			const uRec = asRecord(u);
			const uid = asString(uRec?.user_id);
			if (uid) userIds.push(uid);
		}
		if (userIds.length > 0) {
			rawMemberships.push({ groupKey: key, userIds });
		}
	}

	// 6. Optional password export merge map
	const passwordLookup = options.passwordExportPath
		? await loadAuth0PasswordExport(options.passwordExportPath)
		: null;

	// 7. Stream paginated users in O(1) memory per page
	const exportedUserIds = new Set<string>();
	let matchedPasswordCount = 0;
	let rejectedPasswordCount = 0;
	const writer = await StreamingUsersWriter.open(options.outputDir);
	let streamResult: {
		usersPath: string;
		usersSha256: string;
		userCount: number;
	};
	try {
		for (let page = 0; ; page += 1) {
			const res = await saasFetchJson<unknown[]>(
				`${baseOrigin}/api/v2/users?page=${String(page)}&per_page=${String(pageSize)}`,
				{ method: 'GET', headers: authHeaders, label: 'Auth0 users API' },
				httpClient
			);
			const items = Array.isArray(res.data) ? res.data : [];
			for (const raw of items) {
				const u = asRecord(raw);
				if (!u) continue;
				const id = asString(u.user_id);
				const email = asString(u.email)?.trim();
				if (!id || !email) {
					skipped.missingEmail += 1;
					continue;
				}
				const profile = mapAuth0Profile(u);
				const picture = asString(u.picture);

				const federated: Array<{ providerId: string; sub: string }> = [];
				if (Array.isArray(u.identities)) {
					for (const rawIdent of u.identities) {
						const ident = asRecord(rawIdent);
						const provider = asString(ident?.provider)?.toLowerCase();
						const sub = asString(ident?.user_id);
						if (!provider || !sub || LOCAL_STRATEGIES.has(provider)) continue;
						federated.push({
							providerId: normalizeGroupKey(
								asString(ident?.connection) ?? provider
							),
							sub
						});
					}
				}

				let passwordHash: string | undefined;
				if (passwordLookup) {
					const candidate =
						passwordLookup.byId.get(id) ??
						passwordLookup.byEmail.get(email.toLowerCase());
					if (candidate !== undefined) {
						const checked = validatePasswordHash(candidate);
						if (checked.ok) {
							passwordHash = candidate;
							matchedPasswordCount += 1;
						} else {
							rejectedPasswordCount += 1;
							skipped.unsupportedPasswordHashes += 1;
							pushWarning(
								warnings,
								`omitted unsupported password hash for Auth0 user ${id} (${checked.reason})`
							);
						}
					}
				}

				const record: MigrationUserRecord = {
					id,
					email,
					verified: u.email_verified === true,
					active: u.blocked !== true,
					...(passwordHash ? { passwordHash } : {}),
					...(profile ? { profile } : {}),
					...(picture ? { claims: { picture } } : {}),
					...(federated.length > 0 ? { federated } : {})
				};
				await writer.write(record);
				exportedUserIds.add(id);
			}
			if (items.length < pageSize) break;
		}
	} finally {
		streamResult = await writer.close();
	}

	const groupMemberships: BundleGroupMembership[] = rawMemberships
		.map((m) => ({
			groupKey: m.groupKey,
			userIds: [...new Set(m.userIds.filter((id) => exportedUserIds.has(id)))]
		}))
		.filter((m) => m.userIds.length > 0);

	// 8. Honest 11-category capability passport
	const passwordHashesCapability: CapabilityEntry = !passwordLookup
		? {
				status: 'unavailable',
				reason:
					'Auth0 Management API never exposes password hashes; provide a separate Auth0 support export file or use Spec 153 deferred password migration.'
			}
		: matchedPasswordCount === 0
			? {
					status: 'unavailable',
					reason:
						'No supported password hashes matched exported users in the supplied Auth0 password export file.'
				}
			: matchedPasswordCount === streamResult.userCount &&
				  rejectedPasswordCount === 0
				? { status: 'complete' }
				: {
						status: 'partial',
						reason: `Matched ${String(matchedPasswordCount)} of ${String(streamResult.userCount)} users with valid password hashes (${String(rejectedPasswordCount)} unsupported/rejected).`
					};

	const clientSecretsCapability: CapabilityEntry =
		confidentialClients === 0 || unavailableClientSecrets === 0
			? { status: 'complete' }
			: unavailableClientSecrets === confidentialClients
				? {
						status: 'unavailable',
						reason:
							maskedClientSecrets > 0
								? 'All Auth0 confidential client secrets were masked or absent.'
								: 'No Auth0 confidential client secrets were returned by the management API.'
					}
				: {
						status: 'partial',
						reason: `${String(unavailableClientSecrets)} of ${String(confidentialClients)} confidential Auth0 client secrets were masked or unavailable.`
					};

	const federationCapability: CapabilityEntry =
		skipped.samlConnections === 0 &&
		skipped.unsupportedConnections === 0 &&
		unavailableProviderSecrets === 0
			? { status: 'complete' }
			: federationProviders.length === 0
				? {
						status: 'unavailable',
						reason:
							'All Auth0 external connections were SAML/unsupported or lacked usable credentials.'
					}
				: {
						status: 'partial',
						reason: `Skipped ${String(skipped.samlConnections)} SAML and ${String(skipped.unsupportedConnections)} unsupported connections; ${String(unavailableProviderSecrets)} connections lack client secrets.`
					};

	const capabilities: SourceCapabilities = {
		verificationKeys:
			verificationKeys.length > 0
				? { status: 'complete' }
				: {
						status: 'unavailable',
						reason:
							'No valid public verification keys were returned from Auth0 JWKS.'
					},
		passwordHashes: passwordHashesCapability,
		clientSecrets: clientSecretsCapability,
		federationProviders: federationCapability,
		federatedLinks: { status: 'complete' },
		totpSecrets: {
			status: 'unavailable',
			reason: 'Auth0 Management API does not export MFA TOTP shared secrets.'
		},
		passkeys: {
			status: 'unavailable',
			reason:
				'Auth0 passkey public keys cannot be exported via the read-only API.'
		},
		groups: { status: 'complete' },
		resources: { status: 'complete' },
		clients: { status: 'complete' },
		users:
			skipped.missingEmail > 0
				? {
						status: 'partial',
						reason: `Skipped ${String(skipped.missingEmail)} Auth0 users lacking an email address.`
					}
				: { status: 'complete' }
	};

	const bundle: MigrationBundle = {
		version: 1,
		source: 'auth0',
		sourceProjectId: domain,
		sourceIssuer,
		exportedAt: new Date().toISOString(),
		capabilities,
		usersFile: 'users.ndjson',
		usersSha256: streamResult.usersSha256,
		userCount: streamResult.userCount,
		verificationKeys,
		federationProviders,
		groups,
		resources,
		clients,
		groupMemberships
	};

	const manifest = await writeBundleManifest(options.outputDir, bundle);
	return {
		source: 'auth0',
		bundlePath: manifest.bundlePath,
		usersPath: streamResult.usersPath,
		userCount: streamResult.userCount,
		bundleSha256: manifest.bundleSha256,
		usersSha256: streamResult.usersSha256,
		skipped,
		warnings,
		...(manifest.osPermissionWarning
			? { osPermissionWarning: manifest.osPermissionWarning }
			: {})
	};
}
