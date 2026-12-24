import type {
	LazyMigrationConnectorType,
	LazyMigrationHealthCategory,
	LazyPasswordMigrationProfile
} from '../../adapters/types.js';
import { AdminError } from '../../admin/auth/rbac.js';
import { isMaskedSecret } from '../../helpers/masked_secret.js';
import { assertReachable } from '../../shared/egress.js';

export const DEFAULT_LAZY_TIMEOUT_MS = 5_000;
export const MIN_LAZY_TIMEOUT_MS = 1_000;
export const MAX_LAZY_TIMEOUT_MS = 15_000;
export const MAX_LAZY_RESPONSE_BYTES = 32 * 1024;

export const COGNITO_REGION_RE = /^[a-z]{2}(?:-[a-z0-9]+)+-\d+$/;
export const COGNITO_POOL_ID_RE = /^[a-z]{2}(?:-[a-z0-9]+)+-\d+_[A-Za-z0-9]+$/;

export type OidcPasswordGrantType =
	'password' | 'http://auth0.com/oauth/grant-type/password-realm';

export interface ConfigureLazyMigrationInput {
	type: LazyMigrationConnectorType;
	enabled?: boolean;
	timeoutMs?: number;
	targetCutoverAt?: string | null;
	connectorSecret?: string;
	cognito?: {
		region: string;
		userPoolId: string;
		clientId: string;
	};
	oidcPassword?: {
		tokenEndpoint: string;
		clientId: string;
		grantType?: OidcPasswordGrantType;
		realm?: string;
		audience?: string;
		scope?: string;
	};
	webhook?: {
		url: string;
	};
}

export interface LazyPasswordMigrationView {
	type: LazyMigrationConnectorType;
	enabled: boolean;
	timeoutMs: number;
	hasSecret: boolean;
	targetCutoverAt?: string;
	cognito?: {
		region: string;
		userPoolId: string;
		clientId: string;
	};
	oidcPassword?: {
		tokenEndpoint: string;
		clientId: string;
		grantType: OidcPasswordGrantType;
		realm?: string;
		audience?: string;
		scope?: string;
	};
	webhook?: {
		url: string;
	};
	lastHealth?: {
		category: LazyMigrationHealthCategory;
		at: string;
	};
	createdAt: string;
	updatedAt: string;
}

export function cognitoEndpointFor(region: string): string {
	return `https://cognito-idp.${region}.amazonaws.com/`;
}

function requireNonEmpty(raw: unknown, field: string): string {
	if (typeof raw !== 'string' || raw.trim() === '') {
		throw new AdminError(422, `${field} is required`, { field });
	}
	return raw.trim();
}

function parseOptionalDate(raw: string | null | undefined): Date | undefined {
	if (raw === undefined || raw === null) return undefined;
	const parsed = new Date(raw);
	if (Number.isNaN(parsed.getTime())) {
		throw new AdminError(422, 'targetCutoverAt must be a valid ISO timestamp', {
			field: 'targetCutoverAt'
		});
	}
	return parsed;
}

export async function validateHttpsTargetUrl(
	raw: string,
	field: string
): Promise<URL> {
	let url: URL;
	try {
		url = new URL(raw.trim());
	} catch {
		throw new AdminError(422, `${field} must be a valid HTTPS URL`, { field });
	}
	if (url.protocol !== 'https:') {
		throw new AdminError(422, `${field} must use https://`, { field });
	}
	if (url.username !== '' || url.password !== '') {
		throw new AdminError(422, `${field} must not contain URL credentials`, {
			field
		});
	}
	const blocked = await assertReachable(url.hostname);
	if (blocked) {
		throw new AdminError(422, `${field} destination was refused (${blocked})`, {
			field
		});
	}
	return url;
}

export async function validateAndBuildProfile(
	input: ConfigureLazyMigrationInput,
	existing?: LazyPasswordMigrationProfile
): Promise<LazyPasswordMigrationProfile> {
	const timeoutMs = input.timeoutMs ?? DEFAULT_LAZY_TIMEOUT_MS;
	if (
		!Number.isInteger(timeoutMs) ||
		timeoutMs < MIN_LAZY_TIMEOUT_MS ||
		timeoutMs > MAX_LAZY_TIMEOUT_MS
	) {
		throw new AdminError(
			422,
			`timeoutMs must be an integer between ${String(MIN_LAZY_TIMEOUT_MS)} and ${String(MAX_LAZY_TIMEOUT_MS)}`,
			{ field: 'timeoutMs' }
		);
	}

	if (input.connectorSecret !== undefined) {
		if (
			typeof input.connectorSecret !== 'string' ||
			input.connectorSecret.trim() === ''
		) {
			throw new AdminError(
				422,
				'connectorSecret must be a non-empty string when provided',
				{ field: 'connectorSecret' }
			);
		}
		if (isMaskedSecret(input.connectorSecret)) {
			throw new AdminError(
				422,
				'connectorSecret appears to be a masked placeholder',
				{ field: 'connectorSecret' }
			);
		}
	}

	const preservedSecret =
		input.connectorSecret !== undefined
			? input.connectorSecret
			: existing?.type === input.type
				? existing.connectorSecret
				: undefined;

	const targetCutoverAt =
		input.targetCutoverAt === null
			? undefined
			: input.targetCutoverAt !== undefined
				? parseOptionalDate(input.targetCutoverAt)
				: existing?.targetCutoverAt;

	const now = new Date();
	const base = {
		type: input.type,
		enabled: input.enabled ?? true,
		timeoutMs,
		...(targetCutoverAt !== undefined ? { targetCutoverAt } : {}),
		...(preservedSecret !== undefined
			? { connectorSecret: preservedSecret }
			: {}),
		...(existing?.type === input.type && existing.lastHealth !== undefined
			? { lastHealth: existing.lastHealth }
			: {}),
		createdAt: existing?.createdAt ?? now,
		updatedAt: now
	};

	if (input.type === 'cognito') {
		if (!input.cognito) {
			throw new AdminError(422, 'cognito settings are required', {
				field: 'cognito'
			});
		}
		const region = requireNonEmpty(input.cognito.region, 'cognito.region');
		if (!COGNITO_REGION_RE.test(region)) {
			throw new AdminError(422, 'cognito.region is not a valid AWS region', {
				field: 'cognito.region'
			});
		}
		const userPoolId = requireNonEmpty(
			input.cognito.userPoolId,
			'cognito.userPoolId'
		);
		if (!COGNITO_POOL_ID_RE.test(userPoolId)) {
			throw new AdminError(
				422,
				'cognito.userPoolId is not a valid Cognito user pool ID',
				{ field: 'cognito.userPoolId' }
			);
		}
		const clientId = requireNonEmpty(
			input.cognito.clientId,
			'cognito.clientId'
		);
		await validateHttpsTargetUrl(cognitoEndpointFor(region), 'cognito.region');
		return {
			...base,
			cognitoRegion: region,
			cognitoUserPoolId: userPoolId,
			cognitoClientId: clientId
		};
	}

	if (input.type === 'oidc_password') {
		if (!input.oidcPassword) {
			throw new AdminError(422, 'oidcPassword settings are required', {
				field: 'oidcPassword'
			});
		}
		const tokenEndpoint = (
			await validateHttpsTargetUrl(
				requireNonEmpty(
					input.oidcPassword.tokenEndpoint,
					'oidcPassword.tokenEndpoint'
				),
				'oidcPassword.tokenEndpoint'
			)
		).href;
		const clientId = requireNonEmpty(
			input.oidcPassword.clientId,
			'oidcPassword.clientId'
		);
		const realm = input.oidcPassword.realm?.trim() || undefined;
		const audience = input.oidcPassword.audience?.trim() || undefined;
		const scope = input.oidcPassword.scope?.trim() || undefined;
		const grantType: OidcPasswordGrantType =
			input.oidcPassword.grantType ??
			(realm ? 'http://auth0.com/oauth/grant-type/password-realm' : 'password');
		return {
			...base,
			oidcTokenEndpoint: tokenEndpoint,
			oidcClientId: clientId,
			oidcGrantType: grantType,
			...(realm !== undefined ? { oidcRealm: realm } : {}),
			...(audience !== undefined ? { oidcAudience: audience } : {}),
			...(scope !== undefined ? { oidcScope: scope } : {})
		};
	}

	if (!input.webhook) {
		throw new AdminError(422, 'webhook settings are required', {
			field: 'webhook'
		});
	}
	if (!preservedSecret) {
		throw new AdminError(
			422,
			'connectorSecret is required for signed HTTPS webhooks',
			{ field: 'connectorSecret' }
		);
	}
	const webhookUrl = (
		await validateHttpsTargetUrl(
			requireNonEmpty(input.webhook.url, 'webhook.url'),
			'webhook.url'
		)
	).href;
	return {
		...base,
		webhookUrl
	};
}

export function presentLazyProfile(
	profile: LazyPasswordMigrationProfile | undefined
): LazyPasswordMigrationView | null {
	if (!profile) return null;
	const base: LazyPasswordMigrationView = {
		type: profile.type,
		enabled: profile.enabled,
		timeoutMs: profile.timeoutMs,
		hasSecret:
			typeof profile.connectorSecret === 'string' &&
			profile.connectorSecret.length > 0,
		...(profile.targetCutoverAt
			? { targetCutoverAt: profile.targetCutoverAt.toISOString() }
			: {}),
		...(profile.lastHealth
			? {
					lastHealth: {
						category: profile.lastHealth.category,
						at: profile.lastHealth.at.toISOString()
					}
				}
			: {}),
		createdAt: profile.createdAt.toISOString(),
		updatedAt: profile.updatedAt.toISOString()
	};

	if (profile.type === 'cognito') {
		return {
			...base,
			cognito: {
				region: profile.cognitoRegion ?? '',
				userPoolId: profile.cognitoUserPoolId ?? '',
				clientId: profile.cognitoClientId ?? ''
			}
		};
	}

	if (profile.type === 'oidc_password') {
		const grantType: OidcPasswordGrantType =
			profile.oidcGrantType ??
			(profile.oidcRealm
				? 'http://auth0.com/oauth/grant-type/password-realm'
				: 'password');
		return {
			...base,
			oidcPassword: {
				tokenEndpoint: profile.oidcTokenEndpoint ?? '',
				clientId: profile.oidcClientId ?? '',
				grantType,
				...(profile.oidcRealm ? { realm: profile.oidcRealm } : {}),
				...(profile.oidcAudience ? { audience: profile.oidcAudience } : {}),
				...(profile.oidcScope ? { scope: profile.oidcScope } : {})
			}
		};
	}

	return {
		...base,
		webhook: {
			url: profile.webhookUrl ?? ''
		}
	};
}
