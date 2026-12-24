import type { EndUserProfile } from '../../adapters/types.js';
import { isMaskedSecret } from '../../helpers/masked_secret.js';
import { validatePasswordHash } from '../../helpers/password.js';
import { MigrationError } from '../errors.js';
import type {
	BundleClient,
	BundleGroup,
	BundleGroupMembership,
	BundleVerificationKey,
	CapabilityEntry,
	MigrationBundle,
	MigrationUserRecord,
	SourceCapabilities
} from '../types.js';
import {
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

export interface ClerkExtractOptions {
	sourceIssuer: string;
	secretKey: string;
	outputDir: string;
	apiBaseUrl?: string;
	jwksPath?: string;
	retentionHours?: number;
	pageSize?: number;
	http?: SaasHttpClientOptions;
}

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

function unwrapClerkList(payload: unknown): unknown[] {
	if (Array.isArray(payload)) return payload;
	const rec = asRecord(payload);
	return rec && Array.isArray(rec.data) ? rec.data : [];
}

function resolvePrimaryEmail(user: Record<string, unknown>): {
	email?: string;
	verified: boolean;
} {
	const rawEmails = Array.isArray(user.email_addresses)
		? user.email_addresses
		: [];
	const primaryId = asString(user.primary_email_address_id);
	let chosen: Record<string, unknown> | null = null;
	if (primaryId) {
		for (const item of rawEmails) {
			const rec = asRecord(item);
			if (rec && asString(rec.id) === primaryId) {
				chosen = rec;
				break;
			}
		}
	}
	if (!chosen && rawEmails.length > 0) {
		chosen = asRecord(rawEmails[0]);
	}
	if (!chosen) return { verified: false };
	const email = asString(chosen.email_address)?.trim();
	const verification = asRecord(chosen.verification);
	const verified = asString(verification?.status) === 'verified';
	return { ...(email ? { email } : {}), verified };
}

function mapClerkProfile(
	user: Record<string, unknown>
): EndUserProfile | undefined {
	const givenName = asString(user.first_name);
	const familyName = asString(user.last_name);
	if (!givenName && !familyName) return undefined;
	return {
		name: {
			...(givenName ? { givenName } : {}),
			...(familyName ? { familyName } : {})
		}
	};
}

/*
 * Performs a strictly read-only Clerk Backend API v1 extraction into a canonical Spec 149 v1
 * package. Fetches public JWKS without Authorization headers, maps OAuth applications,
 * organizations/memberships, paginated streaming users, primary email verification, external
 * federated accounts, and supported password digests when exposed.
 */
export async function extractClerkInstance(
	options: ClerkExtractOptions
): Promise<ExtractionSummary> {
	const secretKey = options.secretKey.trim();
	if (secretKey === '') {
		throw new MigrationError(
			'validation_error',
			'Clerk secretKey must be non-empty',
			2
		);
	}
	const allowLoopback =
		options.http?.allowLoopback ?? Boolean(options.apiBaseUrl);
	const issuerUrl = assertSaasBaseUrl(options.sourceIssuer, {
		allowLoopback,
		label: 'Clerk sourceIssuer'
	});
	const sourceIssuer = issuerUrl.href.replace(/\/+$/, '');
	const apiBaseUrl = assertSaasBaseUrl(
		options.apiBaseUrl ?? 'https://api.clerk.com',
		{ allowLoopback, label: 'Clerk apiBaseUrl' }
	);
	const apiOrigin = apiBaseUrl.href.replace(/\/+$/, '');
	const retentionHours = assertValidRetentionHours(options.retentionHours);
	const pageSize = options.pageSize ?? 100;
	if (!Number.isInteger(pageSize) || pageSize < 1 || pageSize > 500) {
		throw new MigrationError(
			'validation_error',
			'Clerk pageSize must be an integer between 1 and 500',
			2
		);
	}
	const httpClient: SaasHttpClientOptions = {
		...options.http,
		allowLoopback
	};
	const authHeaders = {
		Authorization: `Bearer ${secretKey}`,
		Accept: 'application/json'
	};

	const warnings: string[] = [];
	const skipped: Record<string, number> = {
		missingEmail: 0,
		wildcardRedirectUris: 0,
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
			`${sourceIssuer}/.well-known/jwks.json`,
			{
				method: 'GET',
				headers: { Accept: 'application/json' },
				label: 'Clerk JWKS'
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

	async function fetchAllOffsetPages(
		pathPrefix: string,
		label: string
	): Promise<unknown[]> {
		const all: unknown[] = [];
		for (let offset = 0; ; offset += pageSize) {
			const sep = pathPrefix.includes('?') ? '&' : '?';
			const res = await saasFetchJson(
				`${apiOrigin}${pathPrefix}${sep}limit=${String(pageSize)}&offset=${String(offset)}`,
				{ method: 'GET', headers: authHeaders, label },
				httpClient
			);
			const items = unwrapClerkList(res.data);
			all.push(...items);
			if (items.length < pageSize) break;
		}
		return all;
	}

	// 2. OAuth applications
	const rawApps = await fetchAllOffsetPages(
		'/v1/oauth_applications',
		'Clerk OAuth applications API'
	);
	const clients: BundleClient[] = [];
	let confidentialClients = 0;
	let unavailableClientSecrets = 0;
	for (const raw of rawApps) {
		const app = asRecord(raw);
		if (!app) continue;
		const clientId = asString(app.client_id) ?? asString(app.id);
		if (!clientId) continue;
		const isPublic = app.public === true;
		const singleCallback = asString(app.callback_url);
		const rawRedirects = [
			...(singleCallback ? [singleCallback] : []),
			...asStringArray(app.redirect_uris)
		];
		const redirectUris: string[] = [];
		for (const uri of [...new Set(rawRedirects)]) {
			if (isValidAbsoluteUri(uri)) redirectUris.push(uri);
			else {
				skipped.wildcardRedirectUris += 1;
				pushWarning(
					warnings,
					`filtered invalid redirectUri on Clerk OAuth app ${clientId}`
				);
			}
		}
		const rawSecret = asString(app.client_secret);
		const masked = rawSecret !== undefined && isMaskedSecret(rawSecret);
		const secretUnavailable = !isPublic && (rawSecret === undefined || masked);
		if (!isPublic) {
			confidentialClients += 1;
			if (secretUnavailable) unavailableClientSecrets += 1;
		}
		clients.push({
			clientId,
			...(asString(app.name) ? { clientName: asString(app.name) } : {}),
			applicationType: 'web',
			grantTypes: ['authorization_code', 'refresh_token'],
			...(redirectUris.length > 0 ? { redirectUris } : {}),
			tokenEndpointAuthMethod: isPublic ? 'none' : 'client_secret_basic',
			...(!isPublic && !secretUnavailable && rawSecret !== undefined
				? { clientSecret: rawSecret }
				: {}),
			...(secretUnavailable ? { secretUnavailable: true } : {})
		});
	}

	// 3. Organizations -> groups & raw memberships
	const rawOrgs = await fetchAllOffsetPages(
		'/v1/organizations',
		'Clerk organizations API'
	);
	const groups: BundleGroup[] = [];
	const rawMemberships: BundleGroupMembership[] = [];
	for (const raw of rawOrgs) {
		const org = asRecord(raw);
		if (!org) continue;
		const orgId = asString(org.id);
		if (!orgId) continue;
		const key = asString(org.slug) ?? orgId;
		groups.push({ key, displayName: asString(org.name) ?? key, id: orgId });

		const rawMems = await fetchAllOffsetPages(
			`/v1/organizations/${encodeURIComponent(orgId)}/memberships`,
			'Clerk organization memberships API'
		);
		const userIds: string[] = [];
		for (const rawMem of rawMems) {
			const mem = asRecord(rawMem);
			const pubData = asRecord(mem?.public_user_data);
			const uid = asString(pubData?.user_id) ?? asString(mem?.user_id);
			if (uid) userIds.push(uid);
		}
		if (userIds.length > 0) {
			rawMemberships.push({ groupKey: key, userIds });
		}
	}

	// 4. Stream paginated users in O(1) memory per page
	const exportedUserIds = new Set<string>();
	let validPasswordCount = 0;
	let rejectedPasswordCount = 0;
	const writer = await StreamingUsersWriter.open(options.outputDir);
	let streamResult: {
		usersPath: string;
		usersSha256: string;
		userCount: number;
	};
	try {
		for (let offset = 0; ; offset += pageSize) {
			const res = await saasFetchJson(
				`${apiOrigin}/v1/users?limit=${String(pageSize)}&offset=${String(offset)}`,
				{ method: 'GET', headers: authHeaders, label: 'Clerk users API' },
				httpClient
			);
			const items = unwrapClerkList(res.data);
			for (const raw of items) {
				const u = asRecord(raw);
				if (!u) continue;
				const id = asString(u.id);
				const { email, verified } = resolvePrimaryEmail(u);
				if (!id || !email) {
					skipped.missingEmail += 1;
					continue;
				}
				const profile = mapClerkProfile(u);
				const userName = asString(u.username);
				const imageUrl = asString(u.image_url);

				const federated: Array<{ providerId: string; sub: string }> = [];
				if (Array.isArray(u.external_accounts)) {
					for (const rawExt of u.external_accounts) {
						const ext = asRecord(rawExt);
						const provider = asString(ext?.provider)
							?.replace(/^oauth_/, '')
							.toLowerCase();
						const sub =
							asString(ext?.provider_user_id) ??
							asString(ext?.external_id) ??
							asString(ext?.id);
						if (!provider || !sub) continue;
						federated.push({ providerId: provider, sub });
					}
				}

				let passwordHash: string | undefined;
				const digest = asString(u.password_digest);
				if (digest !== undefined) {
					const checked = validatePasswordHash(digest);
					if (checked.ok) {
						passwordHash = digest;
						validPasswordCount += 1;
					} else {
						rejectedPasswordCount += 1;
						skipped.unsupportedPasswordHashes += 1;
						pushWarning(
							warnings,
							`omitted unsupported password digest for Clerk user ${id} (${checked.reason})`
						);
					}
				}

				const record: MigrationUserRecord = {
					id,
					email,
					verified,
					active: !(u.banned === true || u.locked === true),
					...(passwordHash ? { passwordHash } : {}),
					...(userName ? { userName } : {}),
					...(profile ? { profile } : {}),
					...(imageUrl ? { claims: { picture: imageUrl } } : {}),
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

	const passwordHashesCapability: CapabilityEntry =
		validPasswordCount === 0
			? {
					status: 'unavailable',
					reason:
						rejectedPasswordCount > 0
							? `No supported password digests exported (${String(rejectedPasswordCount)} unsupported/rejected).`
							: 'Clerk API response did not include password digests; use password reset or Spec 153 deferred password migration.'
				}
			: validPasswordCount === streamResult.userCount &&
				  rejectedPasswordCount === 0
				? { status: 'complete' }
				: {
						status: 'partial',
						reason: `Exported ${String(validPasswordCount)} of ${String(streamResult.userCount)} users with valid password digests (${String(rejectedPasswordCount)} unsupported/rejected).`
					};

	const clientSecretsCapability: CapabilityEntry =
		confidentialClients === 0 || unavailableClientSecrets === 0
			? { status: 'complete' }
			: unavailableClientSecrets === confidentialClients
				? {
						status: 'unavailable',
						reason:
							'No Clerk OAuth application client secrets were returned by the API.'
					}
				: {
						status: 'partial',
						reason: `${String(unavailableClientSecrets)} of ${String(confidentialClients)} Clerk OAuth application secrets were unavailable or masked.`
					};

	const capabilities: SourceCapabilities = {
		verificationKeys:
			verificationKeys.length > 0
				? { status: 'complete' }
				: {
						status: 'unavailable',
						reason:
							'No valid public verification keys were returned from Clerk JWKS.'
					},
		passwordHashes: passwordHashesCapability,
		clientSecrets: clientSecretsCapability,
		federationProviders: {
			status: 'unavailable',
			reason:
				'Clerk social/SSO provider client credentials are not exposed by the Backend API.'
		},
		federatedLinks: { status: 'complete' },
		totpSecrets: {
			status: 'unavailable',
			reason: 'Clerk Backend API does not export TOTP shared secrets.'
		},
		passkeys: {
			status: 'unavailable',
			reason: 'Clerk Backend API does not export passkey public keys.'
		},
		groups: { status: 'complete' },
		resources: {
			status: 'unavailable',
			reason:
				'Clerk Backend API does not model separate OAuth resource servers.'
		},
		clients: { status: 'complete' },
		users:
			skipped.missingEmail > 0
				? {
						status: 'partial',
						reason: `Skipped ${String(skipped.missingEmail)} Clerk users lacking an email address.`
					}
				: { status: 'complete' }
	};

	const bundle: MigrationBundle = {
		version: 1,
		source: 'clerk',
		sourceIssuer,
		exportedAt: new Date().toISOString(),
		capabilities,
		usersFile: 'users.ndjson',
		usersSha256: streamResult.usersSha256,
		userCount: streamResult.userCount,
		verificationKeys,
		federationProviders: [],
		groups,
		resources: [],
		clients,
		groupMemberships
	};

	const manifest = await writeBundleManifest(options.outputDir, bundle);
	return {
		source: 'clerk',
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
