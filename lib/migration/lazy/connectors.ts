import crypto from 'node:crypto';

import type {
	LazyMigrationHealthCategory,
	LazyPasswordMigrationProfile,
	User
} from '../../adapters/types.js';
import {
	EgressRefused,
	guardedFetch,
	readBounded
} from '../../shared/egress.js';
import {
	COGNITO_REGION_RE,
	MAX_LAZY_RESPONSE_BYTES,
	cognitoEndpointFor
} from './validate.js';

export type LazyVerifyOutcome =
	| { ok: true }
	| { ok: false; category: Exclude<LazyMigrationHealthCategory, 'ok'> };

const COGNITO_AUTH_ERRORS = new Set([
	'NotAuthorizedException',
	'UserNotFoundException',
	'UserNotConfirmedException',
	'PasswordResetRequiredException'
]);

export function computeCognitoSecretHash(
	username: string,
	clientId: string,
	clientSecret: string
): string {
	return crypto
		.createHmac('sha256', clientSecret)
		.update(`${username}${clientId}`)
		.digest('base64');
}

export function signWebhookPayload(
	secret: string,
	timestampSeconds: string,
	rawBody: string
): string {
	const digest = crypto
		.createHmac('sha256', secret)
		.update(`${timestampSeconds}.${rawBody}`)
		.digest('hex');
	return `t=${timestampSeconds},v1=${digest}`;
}

function mapEgressFailure(err: unknown): LazyVerifyOutcome {
	if (err instanceof EgressRefused) {
		if (err.reason === 'timeout') return { ok: false, category: 'timeout' };
		if (err.reason === 'blocked_address') {
			return { ok: false, category: 'blocked_address' };
		}
		if (err.reason === 'too_large') {
			return { ok: false, category: 'invalid_response' };
		}
	}
	return { ok: false, category: 'upstream_error' };
}

function parseJsonObject(raw: string): Record<string, unknown> | null {
	try {
		const parsed: unknown = JSON.parse(raw);
		if (
			typeof parsed !== 'object' ||
			parsed === null ||
			Array.isArray(parsed)
		) {
			return null;
		}
		return parsed as Record<string, unknown>;
	} catch {
		return null;
	}
}

function isNonEmptyString(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0;
}

function ensureSafeHttps(rawUrl: string): URL | null {
	let parsed: URL;
	try {
		parsed = new URL(rawUrl);
	} catch {
		return null;
	}
	if (
		parsed.protocol !== 'https:' ||
		parsed.username !== '' ||
		parsed.password !== ''
	) {
		return null;
	}
	return parsed;
}

async function verifyCognito(
	profile: LazyPasswordMigrationProfile,
	user: Pick<User, 'email'>,
	password: string
): Promise<LazyVerifyOutcome> {
	const region = profile.cognitoRegion ?? '';
	const clientId = profile.cognitoClientId ?? '';
	if (!COGNITO_REGION_RE.test(region) || !clientId) {
		return { ok: false, category: 'upstream_error' };
	}

	const authParameters: Record<string, string> = {
		USERNAME: user.email,
		PASSWORD: password
	};
	if (profile.connectorSecret) {
		authParameters.SECRET_HASH = computeCognitoSecretHash(
			user.email,
			clientId,
			profile.connectorSecret
		);
	}

	let response: Response;
	let bodyText: string;
	try {
		response = await guardedFetch(cognitoEndpointFor(region), {
			method: 'POST',
			headers: {
				'content-type': 'application/x-amz-json-1.1',
				'x-amz-target': 'AWSCognitoIdentityProviderService.InitiateAuth'
			},
			body: JSON.stringify({
				AuthFlow: 'USER_PASSWORD_AUTH',
				ClientId: clientId,
				AuthParameters: authParameters
			}),
			timeoutMs: profile.timeoutMs,
			maxRedirects: 0
		});
		bodyText = await readBounded(response, MAX_LAZY_RESPONSE_BYTES);
	} catch (err) {
		return mapEgressFailure(err);
	}

	if (response.status === 429) {
		return { ok: false, category: 'rate_limited' };
	}
	if (response.status >= 300 && response.status < 400) {
		return { ok: false, category: 'upstream_error' };
	}
	if (response.status >= 500) {
		return { ok: false, category: 'upstream_error' };
	}

	const data = parseJsonObject(bodyText);
	if (response.status !== 200) {
		const errorType =
			typeof data?.__type === 'string'
				? (data.__type.split('#').pop()?.split(':')[0] ?? '')
				: '';
		if (errorType === 'TooManyRequestsException') {
			return { ok: false, category: 'rate_limited' };
		}
		if (COGNITO_AUTH_ERRORS.has(errorType)) {
			return { ok: false, category: 'auth_failed' };
		}
		return { ok: false, category: 'upstream_error' };
	}

	if (!data) return { ok: false, category: 'invalid_response' };
	if (data.ChallengeName === 'NEW_PASSWORD_REQUIRED') {
		return { ok: false, category: 'auth_failed' };
	}
	const authResult =
		typeof data.AuthenticationResult === 'object' &&
		data.AuthenticationResult !== null &&
		!Array.isArray(data.AuthenticationResult)
			? (data.AuthenticationResult as Record<string, unknown>)
			: null;
	if (
		authResult &&
		(isNonEmptyString(authResult.AccessToken) ||
			isNonEmptyString(authResult.IdToken))
	) {
		return { ok: true };
	}
	return { ok: false, category: 'invalid_response' };
}

async function verifyOidcPassword(
	profile: LazyPasswordMigrationProfile,
	user: Pick<User, 'email'>,
	password: string
): Promise<LazyVerifyOutcome> {
	const url = ensureSafeHttps(profile.oidcTokenEndpoint ?? '');
	const clientId = profile.oidcClientId ?? '';
	if (!url || !clientId) {
		return { ok: false, category: 'upstream_error' };
	}

	const grantType =
		profile.oidcGrantType ??
		(profile.oidcRealm
			? 'http://auth0.com/oauth/grant-type/password-realm'
			: 'password');
	const params = new URLSearchParams();
	params.set('grant_type', grantType);
	params.set('username', user.email);
	params.set('password', password);
	params.set('client_id', clientId);
	if (profile.connectorSecret) {
		params.set('client_secret', profile.connectorSecret);
	}
	if (profile.oidcRealm) params.set('realm', profile.oidcRealm);
	params.set('scope', profile.oidcScope ?? 'openid');
	if (profile.oidcAudience) params.set('audience', profile.oidcAudience);

	let response: Response;
	let bodyText: string;
	try {
		response = await guardedFetch(url, {
			method: 'POST',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				accept: 'application/json'
			},
			body: params,
			timeoutMs: profile.timeoutMs,
			maxRedirects: 0
		});
		bodyText = await readBounded(response, MAX_LAZY_RESPONSE_BYTES);
	} catch (err) {
		return mapEgressFailure(err);
	}

	if (
		response.status === 400 ||
		response.status === 401 ||
		response.status === 403
	) {
		return { ok: false, category: 'auth_failed' };
	}
	if (response.status === 429) {
		return { ok: false, category: 'rate_limited' };
	}
	if (response.status !== 200) {
		return { ok: false, category: 'upstream_error' };
	}

	const data = parseJsonObject(bodyText);
	if (!data) return { ok: false, category: 'invalid_response' };
	if (isNonEmptyString(data.access_token) || isNonEmptyString(data.id_token)) {
		return { ok: true };
	}
	return { ok: false, category: 'invalid_response' };
}

async function verifyWebhook(
	profile: LazyPasswordMigrationProfile,
	user: Pick<User, '_id' | 'email' | 'userName'>,
	password: string
): Promise<LazyVerifyOutcome> {
	const url = ensureSafeHttps(profile.webhookUrl ?? '');
	const secret = profile.connectorSecret;
	if (!url || !secret) {
		return { ok: false, category: 'upstream_error' };
	}

	const rawBody = JSON.stringify({
		email: user.email,
		userId: user._id,
		...(user.userName ? { userName: user.userName } : {}),
		password
	});
	const timestamp = Math.floor(Date.now() / 1000).toString();
	const signature = signWebhookPayload(secret, timestamp, rawBody);

	let response: Response;
	let bodyText: string;
	try {
		response = await guardedFetch(url, {
			method: 'POST',
			headers: {
				'content-type': 'application/json',
				accept: 'application/json',
				'x-foxauth-timestamp': timestamp,
				'x-foxauth-signature': signature
			},
			body: rawBody,
			timeoutMs: profile.timeoutMs,
			maxRedirects: 0
		});
		bodyText = await readBounded(response, MAX_LAZY_RESPONSE_BYTES);
	} catch (err) {
		return mapEgressFailure(err);
	}

	if (
		response.status === 401 ||
		response.status === 403 ||
		response.status === 404
	) {
		return { ok: false, category: 'auth_failed' };
	}
	if (response.status === 429) {
		return { ok: false, category: 'rate_limited' };
	}
	if (response.status !== 200) {
		return { ok: false, category: 'upstream_error' };
	}

	const data = parseJsonObject(bodyText);
	if (!data || typeof data.verified !== 'boolean') {
		return { ok: false, category: 'invalid_response' };
	}
	return data.verified ? { ok: true } : { ok: false, category: 'auth_failed' };
}

export async function verifyWithConnector(
	profile: LazyPasswordMigrationProfile,
	user: Pick<User, '_id' | 'email' | 'userName'>,
	password: string
): Promise<LazyVerifyOutcome> {
	switch (profile.type) {
		case 'cognito':
			return verifyCognito(profile, user, password);
		case 'oidc_password':
			return verifyOidcPassword(profile, user, password);
		case 'webhook':
			return verifyWebhook(profile, user, password);
	}
}
