import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

import {
	adapter,
	getBucketGroupStore,
	getBucketKeysStore,
	getBucketStore,
	getPasskeyStore,
	getProtectedResourceStore,
	getUserStore
} from '../adapters/index.js';
import { ADMIN_BUCKET_ID } from '../admin/consts.js';
import { issuerFor } from '../configs/issuer.js';
import { toPublicJwk } from '../configs/keystore.js';
import { verifyPublicJWK } from '../configs/verifyJWKs.js';
import { needsSecret } from '../models/client.js';
import { canonicalJson, sha256Hex } from './canonical.js';
import { MigrationError } from './errors.js';
import type {
	BundleClient,
	BundleFederationProvider,
	BundleGroup,
	BundleGroupMembership,
	BundleResource,
	BundleVerificationKey,
	MigrationBundle,
	MigrationUserRecord,
	SourceCapabilities
} from './types.js';

const USER_PAGE_SIZE = 200;
const GROUP_PAGE_SIZE = 200;

export interface ExtractFoxAuthInput {
	sourceBucketId: string;
	outputDir: string;
	retentionHours?: number;
	includeSecrets?: boolean;
}

export interface ExtractFoxAuthResult {
	bundlePath: string;
	usersPath: string;
	userCount: number;
	bundleSha256: string;
	usersSha256: string;
}

/*
 * Reference project-to-project extractor (specs/149). Exports active public signing keys only (never
 * private JWK fields), streams end users into `users.ndjson`, and records honest SourceCapabilities.
 */
export async function extractFoxAuthProject(
	input: ExtractFoxAuthInput
): Promise<ExtractFoxAuthResult> {
	const includeSecrets = input.includeSecrets ?? true;
	const retentionHours = input.retentionHours ?? 24;
	const bucket = await getBucketStore().find(input.sourceBucketId);
	if (!bucket) {
		throw new MigrationError(
			'validation_error',
			`source project not found: ${input.sourceBucketId}`,
			2
		);
	}
	if (bucket._id === ADMIN_BUCKET_ID) {
		throw new MigrationError(
			'forbidden_target',
			"the administrators' project cannot be exported",
			4
		);
	}

	await fs.mkdir(input.outputDir, { recursive: true, mode: 0o700 });
	const usersFile = 'users.ndjson';
	const usersPath = path.join(input.outputDir, usersFile);
	const bundlePath = path.join(input.outputDir, 'bundle.json');

	const sourceIssuer = issuerFor(bucket);

	// 1. Public signing keys only
	const rawKeys = await getBucketKeysStore().listByBucket(bucket._id);
	const verificationKeys: BundleVerificationKey[] = [];
	for (const key of rawKeys) {
		if (key.use !== 'sig' || key.state === 'revoked') continue;
		const checked = verifyPublicJWK(toPublicJwk(key.jwk));
		if (checked.ok) {
			verificationKeys.push({
				jwk: checked.key,
				sourceIssuer,
				retentionHours
			});
		}
	}

	// 2. Federation providers
	let anyProviderSecretRedacted = false;
	const federationProviders: BundleFederationProvider[] = bucket.federation.map(
		(prov) => {
			const hasClientSecret = prov.clientSecret !== undefined;
			const hasSigningKey = prov.signingKey !== undefined;
			const redactClientSecret = hasClientSecret && !includeSecrets;
			const redactSigningKey = hasSigningKey && !includeSecrets;
			if (redactClientSecret || redactSigningKey) {
				anyProviderSecretRedacted = true;
			}
			return {
				id: prov.id,
				displayName: prov.displayName,
				enabled: prov.enabled,
				issuer: prov.issuer,
				clientId: prov.clientId,
				...(hasClientSecret && includeSecrets
					? { clientSecret: prov.clientSecret }
					: {}),
				...(redactClientSecret ? { secretUnavailable: true } : {}),
				...(prov.tenant !== undefined ? { tenant: prov.tenant } : {}),
				...(prov.teamId !== undefined ? { teamId: prov.teamId } : {}),
				...(prov.keyId !== undefined ? { keyId: prov.keyId } : {}),
				...(hasSigningKey && includeSecrets
					? { signingKey: prov.signingKey }
					: {}),
				...(redactSigningKey ? { signingKeyUnavailable: true } : {}),
				scopes: [...prov.scopes],
				emailTrusted: prov.emailTrusted,
				provisioning: prov.provisioning,
				allowedEmailDomains: [...prov.allowedEmailDomains],
				emailClaim: prov.emailClaim,
				acceptsGlobalTokenRevocation: prov.acceptsGlobalTokenRevocation,
				acceptsBackChannelLogout: prov.acceptsBackChannelLogout
			};
		}
	);

	// 3. Groups and memberships (1-based SCIM pagination)
	const groupStore = getBucketGroupStore();
	const allGroups: Awaited<ReturnType<typeof groupStore.query>>['groups'] = [];
	for (let startIndex = 1; ;) {
		const page = await groupStore.query(
			{ bucketId: bucket._id },
			{ startIndex, count: GROUP_PAGE_SIZE }
		);
		if (page.groups.length === 0) break;
		allGroups.push(...page.groups);
		startIndex += page.groups.length;
		if (
			allGroups.length >= page.totalResults ||
			page.groups.length < GROUP_PAGE_SIZE
		) {
			break;
		}
	}
	const groups: BundleGroup[] = allGroups.map((g) => ({
		key: g._id,
		displayName: g.displayName
	}));
	const groupMemberships: BundleGroupMembership[] = [];
	for (const g of allGroups) {
		const userIds = await groupStore.memberIds(g._id);
		if (userIds.length > 0) {
			groupMemberships.push({ groupKey: g._id, userIds });
		}
	}

	// 4. Declared APIs
	const rawResources = await getProtectedResourceStore().listByBucket(
		bucket._id
	);
	const resources: BundleResource[] = rawResources.map((r) => ({
		identifier: r.identifier,
		name: r.name,
		scopes: [...r.scopes],
		...(r.scopeDescriptions ? { scopeDescriptions: r.scopeDescriptions } : {}),
		tokenFormat: r.tokenFormat,
		accessTokenTTL: r.accessTokenTTL,
		trailingSlashSignificant: r.trailingSlashSignificant,
		...(r.checkedBy ? { checkedBy: r.checkedBy } : {}),
		...(r.requireCode !== undefined ? { requireCode: r.requireCode } : {}),
		...(r.requirePasskey !== undefined
			? { requirePasskey: r.requirePasskey }
			: {}),
		...(r.signInEveryMinutes !== undefined
			? { signInEveryMinutes: r.signInEveryMinutes }
			: {})
	}));

	// 5. Clients
	const rawClients = await adapter('Client').findByIndexed(
		'bucketId',
		bucket._id
	);
	let anyClientSecretUnavailable = false;
	const clients: BundleClient[] = rawClients.map((stored) => {
		const authMethod =
			typeof stored.token_endpoint_auth_method === 'string'
				? stored.token_endpoint_auth_method
				: typeof stored.tokenEndpointAuthMethod === 'string'
					? stored.tokenEndpointAuthMethod
					: 'client_secret_basic';
		const clientName =
			typeof stored.client_name === 'string'
				? stored.client_name
				: typeof stored.clientName === 'string'
					? stored.clientName
					: undefined;
		const postLogoutRedirectUris = Array.isArray(
			stored.post_logout_redirect_uris
		)
			? [...(stored.post_logout_redirect_uris as string[])]
			: Array.isArray(stored.postLogoutRedirectUris)
				? [...(stored.postLogoutRedirectUris as string[])]
				: undefined;
		const requiresSecret = needsSecret({
			...stored,
			token_endpoint_auth_method: authMethod
		});
		const rawSecret =
			typeof stored.clientSecret === 'string' ? stored.clientSecret : undefined;
		const secretUnavailable =
			requiresSecret && (!includeSecrets || rawSecret === undefined);
		if (secretUnavailable) {
			anyClientSecretUnavailable = true;
		}
		return {
			clientId: String(stored.clientId),
			...(clientName !== undefined ? { clientName } : {}),
			...(typeof stored.applicationType === 'string'
				? { applicationType: stored.applicationType as 'web' | 'native' }
				: {}),
			grantTypes: Array.isArray(stored.grantTypes)
				? [...(stored.grantTypes as string[])]
				: ['authorization_code'],
			...(Array.isArray(stored.responseTypes)
				? { responseTypes: [...(stored.responseTypes as string[])] }
				: {}),
			...(Array.isArray(stored.redirectUris)
				? { redirectUris: [...(stored.redirectUris as string[])] }
				: {}),
			...(postLogoutRedirectUris !== undefined
				? { postLogoutRedirectUris }
				: {}),
			tokenEndpointAuthMethod: authMethod,
			...(Array.isArray(stored.corsOrigins)
				? { corsOrigins: [...(stored.corsOrigins as string[])] }
				: {}),
			...(typeof stored.scope === 'string' ? { scope: stored.scope } : {}),
			...(requiresSecret && includeSecrets && rawSecret !== undefined
				? { clientSecret: rawSecret }
				: {}),
			...(secretUnavailable ? { secretUnavailable: true } : {})
		};
	});

	// 6. Stream users page by page into users.ndjson (1-based SCIM pagination)
	const userStore = getUserStore(bucket._id);
	const passkeyStore = getPasskeyStore();
	const hash = crypto.createHash('sha256');
	const fileHandle = await fs.open(usersPath, 'w', 0o600);
	let userCount = 0;
	try {
		for (let startIndex = 1; ;) {
			const page = await userStore.query(
				{},
				{ startIndex, count: USER_PAGE_SIZE }
			);
			if (page.users.length === 0) break;
			for (const user of page.users) {
				const passkeys = await passkeyStore.listOf(bucket._id, user._id);
				const rec: MigrationUserRecord = {
					id: user._id,
					email: user.email,
					verified: user.verified,
					active: user.active,
					...(user.passwordSet !== false && user.password !== ''
						? { passwordHash: user.password }
						: {}),
					...(user.userName !== undefined ? { userName: user.userName } : {}),
					...(user.profile !== undefined ? { profile: user.profile } : {}),
					...(user.claims !== undefined ? { claims: user.claims } : {}),
					...(user.federated && user.federated.length > 0
						? {
								federated: user.federated.map((f) => ({
									providerId: f.providerId,
									sub: f.sub,
									linkedAt: f.linkedAt.toISOString()
								}))
							}
						: {}),
					...(user.totp
						? {
								totp: {
									secret: user.totp.secret,
									enrolledAt: user.totp.enrolledAt.toISOString(),
									lastStep: user.totp.lastStep,
									...(user.totp.via ? { via: user.totp.via } : {})
								}
							}
						: {}),
					...(user.webauthnUserId !== undefined
						? { webauthnUserId: user.webauthnUserId }
						: {}),
					...(passkeys.length > 0
						? {
								passkeys: passkeys.map((pk) => ({
									credentialId: pk.credentialId,
									publicKey: pk.publicKey,
									rpId: pk.rpId,
									counter: pk.counter,
									backupEligible: pk.backupEligible,
									backedUp: pk.backedUp,
									transports: [...pk.transports],
									aaguid: pk.aaguid,
									...(pk.name !== undefined ? { name: pk.name } : {}),
									createdAt: pk.createdAt.toISOString()
								}))
							}
						: {})
				};
				const line = `${JSON.stringify(rec)}\n`;
				hash.update(line);
				await fileHandle.writeFile(line, 'utf8');
				userCount += 1;
			}
			startIndex += page.users.length;
			if (
				userCount >= page.totalResults ||
				page.users.length < USER_PAGE_SIZE
			) {
				break;
			}
		}
	} finally {
		await fileHandle.close();
	}

	const usersSha256 = hash.digest('hex');

	const clientSecretUnavailable = anyClientSecretUnavailable as boolean;
	const providerSecretRedacted = anyProviderSecretRedacted as boolean;
	const capabilities: SourceCapabilities = {
		verificationKeys: { status: 'complete' },
		passwordHashes: { status: 'complete' },
		clientSecrets: clientSecretUnavailable
			? {
					status: includeSecrets ? 'partial' : 'unavailable',
					reason: includeSecrets
						? 'One or more confidential client secrets were unreadable or absent.'
						: 'Secrets were redacted per --redact-secrets.'
				}
			: { status: 'complete' },
		federationProviders: providerSecretRedacted
			? {
					status: 'partial',
					reason: 'Provider credentials were redacted per --redact-secrets.'
				}
			: { status: 'complete' },
		federatedLinks: { status: 'complete' },
		totpSecrets: { status: 'complete' },
		passkeys: { status: 'complete' },
		groups: { status: 'complete' },
		resources: { status: 'complete' },
		clients: { status: 'complete' },
		users: { status: 'complete' }
	};

	const bundle: MigrationBundle = {
		version: 1,
		source: 'foxauth',
		sourceProjectId: bucket._id,
		sourceIssuer,
		exportedAt: new Date().toISOString(),
		capabilities,
		usersFile,
		usersSha256,
		userCount,
		verificationKeys,
		federationProviders,
		groups,
		resources,
		clients,
		groupMemberships
	};

	await fs.writeFile(bundlePath, `${JSON.stringify(bundle, null, 2)}\n`, {
		encoding: 'utf8',
		mode: 0o600
	});

	return {
		bundlePath,
		usersPath,
		userCount,
		bundleSha256: sha256Hex(canonicalJson(bundle)),
		usersSha256
	};
}
