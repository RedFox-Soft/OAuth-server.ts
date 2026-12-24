import type { EndUserProfile, ScopeDescription } from '../../adapters/types.js';
import { isMaskedSecret } from '../../helpers/masked_secret.js';
import { MigrationError } from '../errors.js';
import type {
	BundleClient,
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
	assertCognitoReadOnlyAction,
	signAwsV4Request,
	type CognitoReadOnlyAction
} from './aws_sigv4.js';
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

export interface CognitoExtractOptions {
	userPoolId: string;
	region: string;
	accessKeyId: string;
	secretAccessKey: string;
	sessionToken?: string;
	outputDir: string;
	sourceIssuer?: string;
	endpoint?: string;
	jwksPath?: string;
	retentionHours?: number;
	pageSize?: number;
	http?: SaasHttpClientOptions;
}

const COGNITO_THROTTLE_CODES = [
	'TooManyRequestsException',
	'ThrottlingException',
	'LimitExceededException'
];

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

function readAttrMap(rawAttributes: unknown): Map<string, string> {
	const map = new Map<string, string>();
	if (!Array.isArray(rawAttributes)) return map;
	for (const item of rawAttributes) {
		const rec = asRecord(item);
		const name = asString(rec?.Name);
		const value = typeof rec?.Value === 'string' ? rec.Value : undefined;
		if (name && value !== undefined) map.set(name, value);
	}
	return map;
}

function mapCognitoProfile(
	attrs: Map<string, string>
): EndUserProfile | undefined {
	const givenName = attrs.get('given_name');
	const familyName = attrs.get('family_name');
	const formatted = attrs.get('name');
	const locale = attrs.get('locale');
	const timezone = attrs.get('zoneinfo');
	const phone = attrs.get('phone_number');
	const profile: EndUserProfile = {};
	if (givenName || familyName || formatted) {
		profile.name = {
			...(formatted ? { formatted } : {}),
			...(givenName ? { givenName } : {}),
			...(familyName ? { familyName } : {})
		};
	}
	if (formatted) profile.displayName = formatted;
	if (locale) profile.locale = locale;
	if (timezone) profile.timezone = timezone;
	if (phone && phone.trim() !== '') {
		profile.phoneNumbers = [{ value: phone, primary: true }];
	}
	return Object.keys(profile).length > 0 ? profile : undefined;
}

function parseCognitoIdentities(raw: string | undefined): {
	links: Array<{ providerId: string; sub: string }>;
	skipped: number;
} {
	if (!raw || raw.trim() === '') return { links: [], skipped: 0 };
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch {
		return { links: [], skipped: 1 };
	}
	if (!Array.isArray(parsed)) return { links: [], skipped: 1 };
	const links: Array<{ providerId: string; sub: string }> = [];
	let skipped = 0;
	for (const item of parsed) {
		const rec = asRecord(item);
		const provider = asString(rec?.providerName)?.toLowerCase();
		const userId = asString(rec?.userId);
		if (!provider || !userId) {
			skipped += 1;
			continue;
		}
		links.push({ providerId: provider, sub: userId });
	}
	return { links, skipped };
}

/*
 * Performs a strictly read-only AWS Cognito User Pool extraction using zero-dependency SigV4
 * signing (allowlisted read-only actions only). Always marks `passwordHashes` strictly unavailable
 * because Cognito never exports SRP password hashes, skips email-less/phone-only accounts honestly,
 * and streams paginated users in O(1) memory per page.
 */
export async function extractCognitoUserPool(
	options: CognitoExtractOptions
): Promise<ExtractionSummary> {
	const userPoolId = options.userPoolId.trim();
	const region = options.region.trim();
	const accessKeyId = options.accessKeyId.trim();
	const secretAccessKey = options.secretAccessKey.trim();
	const sessionToken = options.sessionToken?.trim();

	if (userPoolId === '' || region === '') {
		throw new MigrationError(
			'validation_error',
			'Cognito userPoolId and region are required',
			2
		);
	}
	if (accessKeyId === '' || secretAccessKey === '') {
		throw new MigrationError(
			'validation_error',
			'Cognito accessKeyId and secretAccessKey are required',
			2
		);
	}

	const defaultEndpoint = `https://cognito-idp.${region}.amazonaws.com`;
	const allowLoopback =
		options.http?.allowLoopback ?? Boolean(options.endpoint);
	const endpointUrl = assertSaasBaseUrl(options.endpoint ?? defaultEndpoint, {
		allowLoopback,
		label: 'Cognito endpoint'
	});
	const endpointOrigin = endpointUrl.href.replace(/\/+$/, '');
	const sourceIssuer = assertValidIssuer(
		options.sourceIssuer ?? `${defaultEndpoint}/${userPoolId}`
	);
	const retentionHours = assertValidRetentionHours(options.retentionHours);
	const pageSize = options.pageSize ?? 60;
	if (!Number.isInteger(pageSize) || pageSize < 1 || pageSize > 60) {
		throw new MigrationError(
			'validation_error',
			'Cognito pageSize must be an integer between 1 and 60',
			2
		);
	}
	const httpClient: SaasHttpClientOptions = {
		...options.http,
		allowLoopback
	};

	const warnings: string[] = [];
	const skipped: Record<string, number> = {
		wildcardRedirectUris: 0,
		missingEmail: 0,
		malformedFederatedLinks: 0,
		privateKeysStripped: 0
	};

	async function cognitoCall<T>(
		action: CognitoReadOnlyAction,
		payload: Record<string, unknown>
	): Promise<T> {
		const safeAction = assertCognitoReadOnlyAction(action);
		const body = JSON.stringify(payload);
		const signedHeaders = signAwsV4Request({
			method: 'POST',
			url: endpointUrl,
			region,
			service: 'cognito-idp',
			headers: {
				'Content-Type': 'application/x-amz-json-1.1',
				'X-Amz-Target': `AWSCognitoIdentityProviderService.${safeAction}`
			},
			body,
			accessKeyId,
			secretAccessKey,
			...(sessionToken ? { sessionToken } : {})
		});
		const res = await saasFetchJson<T>(
			endpointUrl,
			{
				method: 'POST',
				headers: signedHeaders,
				body,
				label: `Cognito ${safeAction}`,
				isThrottleResponse: (status, bodyText) =>
					status === 400 &&
					COGNITO_THROTTLE_CODES.some((code) => bodyText.includes(code))
			},
			httpClient
		);
		return res.data;
	}

	// 1. Public pool JWKS (fetched WITHOUT SigV4 headers)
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
			`${endpointOrigin}/${encodeURIComponent(userPoolId)}/.well-known/jwks.json`,
			{
				method: 'GET',
				headers: { Accept: 'application/json' },
				label: 'Cognito JWKS'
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

	// 2. App Clients
	const clients: BundleClient[] = [];
	let confidentialClients = 0;
	let unavailableClientSecrets = 0;
	let clientNextToken: string | undefined;
	for (;;) {
		const listRes = await cognitoCall<{
			UserPoolClients?: Array<{ ClientId?: string }>;
			NextToken?: string;
		}>('ListUserPoolClients', {
			UserPoolId: userPoolId,
			MaxResults: 60,
			...(clientNextToken ? { NextToken: clientNextToken } : {})
		});
		const summaries = listRes.UserPoolClients ?? [];
		for (const item of summaries) {
			const clientId = asString(item.ClientId);
			if (!clientId) continue;
			const descRes = await cognitoCall<{
				UserPoolClient?: Record<string, unknown>;
			}>('DescribeUserPoolClient', {
				UserPoolId: userPoolId,
				ClientId: clientId
			});
			const c = asRecord(descRes.UserPoolClient);
			if (!c) continue;
			const rawRedirects = asStringArray(c.CallbackURLs);
			const redirectUris: string[] = [];
			for (const uri of rawRedirects) {
				if (isValidAbsoluteUri(uri)) redirectUris.push(uri);
				else {
					skipped.wildcardRedirectUris += 1;
					pushWarning(
						warnings,
						`filtered invalid redirectUri on Cognito client ${clientId}`
					);
				}
			}
			const postLogoutRedirectUris = asStringArray(c.LogoutURLs).filter(
				isValidAbsoluteUri
			);
			const flows = asStringArray(c.AllowedOAuthFlows);
			const grantTypes: string[] = [];
			if (flows.includes('code')) grantTypes.push('authorization_code');
			if (flows.includes('client_credentials')) {
				grantTypes.push('client_credentials');
			}
			if (grantTypes.length === 0) grantTypes.push('authorization_code');
			if (grantTypes.includes('authorization_code')) {
				grantTypes.push('refresh_token');
			}
			const rawSecret = asString(c.ClientSecret);
			const isConfidential =
				rawSecret !== undefined || grantTypes.includes('client_credentials');
			const masked = rawSecret !== undefined && isMaskedSecret(rawSecret);
			const secretUnavailable =
				isConfidential && (rawSecret === undefined || masked);
			if (isConfidential) {
				confidentialClients += 1;
				if (secretUnavailable) unavailableClientSecrets += 1;
			}

			clients.push({
				clientId,
				...(asString(c.ClientName)
					? { clientName: asString(c.ClientName) }
					: {}),
				applicationType: 'web',
				grantTypes,
				...(redirectUris.length > 0 ? { redirectUris } : {}),
				...(postLogoutRedirectUris.length > 0
					? { postLogoutRedirectUris }
					: {}),
				tokenEndpointAuthMethod: isConfidential
					? 'client_secret_basic'
					: 'none',
				...(isConfidential && !secretUnavailable && rawSecret !== undefined
					? { clientSecret: rawSecret }
					: {}),
				...(secretUnavailable ? { secretUnavailable: true } : {})
			});
		}
		clientNextToken = asString(listRes.NextToken);
		if (!clientNextToken) break;
	}

	// 3. Resource Servers
	const resources: BundleResource[] = [];
	let rsNextToken: string | undefined;
	for (;;) {
		const listRes = await cognitoCall<{
			ResourceServers?: Array<Record<string, unknown>>;
			NextToken?: string;
		}>('ListResourceServers', {
			UserPoolId: userPoolId,
			MaxResults: 50,
			...(rsNextToken ? { NextToken: rsNextToken } : {})
		});
		for (const rs of listRes.ResourceServers ?? []) {
			const identifier = asString(rs.Identifier);
			if (!identifier) continue;
			const rawScopes = Array.isArray(rs.Scopes) ? rs.Scopes : [];
			const scopes: string[] = [];
			const scopeDescriptions: Record<string, ScopeDescription> = {};
			for (const s of rawScopes) {
				const sRec = asRecord(s);
				const scopeName = asString(sRec?.ScopeName);
				if (!scopeName) continue;
				const fullScope = `${identifier}/${scopeName}`;
				scopes.push(fullScope);
				const desc = asString(sRec?.ScopeDescription);
				if (desc) scopeDescriptions[fullScope] = { description: desc };
			}
			resources.push({
				identifier,
				name: asString(rs.Name) ?? identifier,
				scopes,
				...(Object.keys(scopeDescriptions).length > 0
					? { scopeDescriptions }
					: {})
			});
		}
		rsNextToken = asString(listRes.NextToken);
		if (!rsNextToken) break;
	}

	// 4. Groups & raw memberships
	const groups: BundleGroup[] = [];
	const rawMemberships: BundleGroupMembership[] = [];
	let grpNextToken: string | undefined;
	for (;;) {
		const listRes = await cognitoCall<{
			Groups?: Array<Record<string, unknown>>;
			NextToken?: string;
		}>('ListGroups', {
			UserPoolId: userPoolId,
			Limit: 60,
			...(grpNextToken ? { NextToken: grpNextToken } : {})
		});
		for (const g of listRes.Groups ?? []) {
			const groupName = asString(g.GroupName);
			if (!groupName) continue;
			groups.push({ key: groupName, displayName: groupName });
			const userIds: string[] = [];
			let memNextToken: string | undefined;
			for (;;) {
				const memRes = await cognitoCall<{
					Users?: Array<Record<string, unknown>>;
					NextToken?: string;
				}>('ListUsersInGroup', {
					UserPoolId: userPoolId,
					GroupName: groupName,
					Limit: 60,
					...(memNextToken ? { NextToken: memNextToken } : {})
				});
				for (const u of memRes.Users ?? []) {
					const attrs = readAttrMap(u.Attributes);
					const id = attrs.get('sub') ?? asString(u.Username);
					if (id) userIds.push(id);
				}
				memNextToken = asString(memRes.NextToken);
				if (!memNextToken) break;
			}
			if (userIds.length > 0) {
				rawMemberships.push({ groupKey: groupName, userIds });
			}
		}
		grpNextToken = asString(listRes.NextToken);
		if (!grpNextToken) break;
	}

	// 5. Stream paginated users in O(1) memory per page
	const exportedUserIds = new Set<string>();
	const writer = await StreamingUsersWriter.open(options.outputDir);
	let streamResult: {
		usersPath: string;
		usersSha256: string;
		userCount: number;
	};
	try {
		let paginationToken: string | undefined;
		for (;;) {
			const res = await cognitoCall<{
				Users?: Array<Record<string, unknown>>;
				PaginationToken?: string;
			}>('ListUsers', {
				UserPoolId: userPoolId,
				Limit: pageSize,
				...(paginationToken ? { PaginationToken: paginationToken } : {})
			});
			for (const u of res.Users ?? []) {
				const attrs = readAttrMap(u.Attributes);
				const id = attrs.get('sub') ?? asString(u.Username);
				const email = attrs.get('email')?.trim();
				if (!id || !email) {
					skipped.missingEmail += 1;
					continue;
				}
				const profile = mapCognitoProfile(attrs);
				const userName = attrs.get('preferred_username');
				const picture = attrs.get('picture');
				const parsedIdent = parseCognitoIdentities(attrs.get('identities'));
				if (parsedIdent.skipped > 0) {
					skipped.malformedFederatedLinks += parsedIdent.skipped;
					pushWarning(
						warnings,
						`skipped ${String(parsedIdent.skipped)} malformed federated link(s) on Cognito user ${id}`
					);
				}

				const record: MigrationUserRecord = {
					id,
					email,
					verified: attrs.get('email_verified') === 'true',
					active: u.Enabled !== false,
					...(userName ? { userName } : {}),
					...(profile ? { profile } : {}),
					...(picture ? { claims: { picture } } : {}),
					...(parsedIdent.links.length > 0
						? { federated: parsedIdent.links }
						: {})
				};
				await writer.write(record);
				exportedUserIds.add(id);
			}
			paginationToken = asString(res.PaginationToken);
			if (!paginationToken) break;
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

	const clientSecretsCapability: CapabilityEntry =
		confidentialClients === 0 || unavailableClientSecrets === 0
			? { status: 'complete' }
			: unavailableClientSecrets === confidentialClients
				? {
						status: 'unavailable',
						reason: 'No Cognito confidential client secrets were available.'
					}
				: {
						status: 'partial',
						reason: `${String(unavailableClientSecrets)} of ${String(confidentialClients)} confidential Cognito client secrets were unavailable or masked.`
					};

	const capabilities: SourceCapabilities = {
		verificationKeys:
			verificationKeys.length > 0
				? { status: 'complete' }
				: {
						status: 'unavailable',
						reason:
							'No valid public verification keys were returned from Cognito JWKS.'
					},
		passwordHashes: {
			status: 'unavailable',
			reason:
				'AWS Cognito never exports SRP password hashes; use password reset or Spec 153 pre-seeded lazy password migration.'
		},
		clientSecrets: clientSecretsCapability,
		federationProviders: {
			status: 'unavailable',
			reason:
				'Cognito identity provider client secrets are not exported via read-only user pool scans.'
		},
		federatedLinks:
			skipped.malformedFederatedLinks > 0
				? {
						status: 'partial',
						reason: `Skipped ${String(skipped.malformedFederatedLinks)} malformed federated identity links.`
					}
				: { status: 'complete' },
		totpSecrets: {
			status: 'unavailable',
			reason: 'AWS Cognito does not export software token TOTP shared secrets.'
		},
		passkeys: {
			status: 'unavailable',
			reason: 'AWS Cognito does not export WebAuthn passkey public keys.'
		},
		groups: { status: 'complete' },
		resources: { status: 'complete' },
		clients: { status: 'complete' },
		users:
			skipped.missingEmail > 0
				? {
						status: 'partial',
						reason: `Skipped ${String(skipped.missingEmail)} Cognito users lacking an email address (e.g. phone-only or anonymous).`
					}
				: { status: 'complete' }
	};

	const bundle: MigrationBundle = {
		version: 1,
		source: 'cognito',
		sourceProjectId: userPoolId,
		sourceIssuer,
		exportedAt: new Date().toISOString(),
		capabilities,
		usersFile: 'users.ndjson',
		usersSha256: streamResult.usersSha256,
		userCount: streamResult.userCount,
		verificationKeys,
		federationProviders: [],
		groups,
		resources,
		clients,
		groupMemberships
	};

	const manifest = await writeBundleManifest(options.outputDir, bundle);
	return {
		source: 'cognito',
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
