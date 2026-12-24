import crypto from 'node:crypto';
import { MigrationError } from '../errors.js';

export const COGNITO_READ_ONLY_ACTIONS = [
	'ListUserPoolClients',
	'DescribeUserPoolClient',
	'ListResourceServers',
	'ListGroups',
	'ListUsersInGroup',
	'ListUsers'
] as const;

export type CognitoReadOnlyAction = (typeof COGNITO_READ_ONLY_ACTIONS)[number];

const READ_ONLY_ACTION_SET = new Set<string>(COGNITO_READ_ONLY_ACTIONS);

export function assertCognitoReadOnlyAction(
	action: string
): CognitoReadOnlyAction {
	if (!READ_ONLY_ACTION_SET.has(action)) {
		throw new MigrationError(
			'validation_error',
			`refused non-read-only Cognito action: ${action}`,
			2
		);
	}
	return action as CognitoReadOnlyAction;
}

export interface AwsSigV4Input {
	method: 'POST';
	url: URL;
	region: string;
	service: string;
	headers: Record<string, string>;
	body: string;
	accessKeyId: string;
	secretAccessKey: string;
	sessionToken?: string;
	now?: Date;
}

function sha256Hex(data: string): string {
	return crypto.createHash('sha256').update(data, 'utf8').digest('hex');
}

function hmac(key: string | Buffer, data: string): Buffer {
	return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
	const iso = date.toISOString();
	const dateStamp = iso.slice(0, 10).replaceAll('-', '');
	const timePart = iso.slice(11, 19).replaceAll(':', '');
	return { amzDate: `${dateStamp}T${timePart}Z`, dateStamp };
}

function encodeRfc3986(segment: string): string {
	return encodeURIComponent(segment).replace(
		/[!'()*]/g,
		(ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
	);
}

function canonicalUriOf(pathname: string): string {
	if (pathname === '' || pathname === '/') return '/';
	return pathname.split('/').map(encodeRfc3986).join('/');
}

function canonicalQueryOf(searchParams: URLSearchParams): string {
	const pairs: Array<[string, string]> = [];
	searchParams.forEach((value, key) => {
		pairs.push([encodeRfc3986(key), encodeRfc3986(value)]);
	});
	pairs.sort((a, b) =>
		a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])
	);
	return pairs.map(([k, v]) => `${k}=${v}`).join('&');
}

function normalizeHeaderValue(value: string): string {
	return value.trim().replace(/\s+/g, ' ');
}

/*
 * Computes an AWS4-HMAC-SHA256 Authorization header using built-in node:crypto so the Cognito
 * extractor requires zero cloud SDK dependencies. `host` is signed from `url.host` inside the
 * canonical request while omitted from the returned fetch header map to avoid forbidden header
 * overrides.
 */
export function signAwsV4Request(input: AwsSigV4Input): Record<string, string> {
	const region = input.region.trim();
	const service = input.service.trim();
	const accessKeyId = input.accessKeyId.trim();
	const secretAccessKey = input.secretAccessKey.trim();
	const sessionToken = input.sessionToken?.trim();

	if (
		region === '' ||
		service === '' ||
		accessKeyId === '' ||
		secretAccessKey === ''
	) {
		throw new MigrationError(
			'validation_error',
			'AWS SigV4 signing requires region, service, accessKeyId, and secretAccessKey',
			2
		);
	}

	const { amzDate, dateStamp } = formatAmzDate(input.now ?? new Date());
	const payloadHash = sha256Hex(input.body);

	const canonicalHeaderMap = new Map<string, string>();
	canonicalHeaderMap.set('host', input.url.host.toLowerCase());
	for (const [rawKey, rawVal] of Object.entries(input.headers)) {
		const key = rawKey.toLowerCase().trim();
		if (key === '' || key === 'authorization' || key === 'host') continue;
		canonicalHeaderMap.set(key, normalizeHeaderValue(rawVal));
	}
	canonicalHeaderMap.set('x-amz-content-sha256', payloadHash);
	canonicalHeaderMap.set('x-amz-date', amzDate);
	if (sessionToken && sessionToken !== '') {
		canonicalHeaderMap.set('x-amz-security-token', sessionToken);
	}

	const sortedKeys = [...canonicalHeaderMap.keys()].sort();
	const canonicalHeaders = sortedKeys
		.map((k) => `${k}:${canonicalHeaderMap.get(k) ?? ''}\n`)
		.join('');
	const signedHeaders = sortedKeys.join(';');

	const canonicalRequest = [
		input.method,
		canonicalUriOf(input.url.pathname),
		canonicalQueryOf(input.url.searchParams),
		canonicalHeaders,
		signedHeaders,
		payloadHash
	].join('\n');

	const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
	const stringToSign = [
		'AWS4-HMAC-SHA256',
		amzDate,
		credentialScope,
		sha256Hex(canonicalRequest)
	].join('\n');

	const kDate = hmac(`AWS4${secretAccessKey}`, dateStamp);
	const kRegion = hmac(kDate, region);
	const kService = hmac(kRegion, service);
	const kSigning = hmac(kService, 'aws4_request');
	const signature = crypto
		.createHmac('sha256', kSigning)
		.update(stringToSign, 'utf8')
		.digest('hex');

	const authorization = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

	const out: Record<string, string> = {
		...input.headers,
		'X-Amz-Date': amzDate,
		'X-Amz-Content-Sha256': payloadHash,
		Authorization: authorization
	};
	if (sessionToken && sessionToken !== '') {
		out['X-Amz-Security-Token'] = sessionToken;
	}
	return out;
}
