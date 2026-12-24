import { MigrationError } from '../errors.js';

export interface SaasHttpClientOptions {
	fetchImpl?: typeof fetch;
	timeoutMs?: number;
	maxRetries?: number;
	retryBaseDelayMs?: number;
	maxRetryDelayMs?: number;
	allowLoopback?: boolean;
}

export interface SaasRequestInit {
	method?: 'GET' | 'POST';
	headers?: Record<string, string>;
	body?: string;
	isThrottleResponse?: (status: number, bodyText: string) => boolean;
	label?: string;
}

export interface SaasJsonResponse<T = unknown> {
	status: number;
	headers: Headers;
	data: T;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_RETRY_BASE_DELAY_MS = 250;
const DEFAULT_MAX_RETRY_DELAY_MS = 30_000;
const MAX_SAME_ORIGIN_REDIRECTS = 2;

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const TRANSIENT_SERVER_STATUSES = new Set([500, 502, 503, 504]);

function isLoopbackHostname(hostname: string): boolean {
	return LOOPBACK_HOSTS.has(hostname.toLowerCase());
}

export function assertSaasBaseUrl(
	raw: string,
	options?: { allowLoopback?: boolean; label?: string }
): URL {
	const label = options?.label ?? 'upstream URL';
	let parsed: URL;
	try {
		parsed = new URL(raw.trim());
	} catch {
		throw new MigrationError(
			'validation_error',
			`${label} must be a valid absolute URL`,
			2
		);
	}
	if (parsed.username !== '' || parsed.password !== '') {
		throw new MigrationError(
			'validation_error',
			`${label} must not embed credentials`,
			2
		);
	}
	if (parsed.protocol === 'https:') {
		return parsed;
	}
	if (
		parsed.protocol === 'http:' &&
		options?.allowLoopback === true &&
		isLoopbackHostname(parsed.hostname)
	) {
		return parsed;
	}
	throw new MigrationError(
		'validation_error',
		`${label} must use HTTPS (HTTP is permitted only for explicit loopback test overrides)`,
		2
	);
}

export function parseRetryAfterMs(
	headerValue: string | null,
	maxDelayMs = DEFAULT_MAX_RETRY_DELAY_MS,
	nowMs = Date.now()
): number | undefined {
	if (headerValue === null) return undefined;
	const trimmed = headerValue.trim();
	if (trimmed === '') return undefined;
	if (/^\d+$/.test(trimmed)) {
		const seconds = Number.parseInt(trimmed, 10);
		if (Number.isFinite(seconds) && seconds >= 0) {
			return Math.min(seconds * 1000, maxDelayMs);
		}
	}
	const dateMs = Date.parse(trimmed);
	if (Number.isFinite(dateMs)) {
		return Math.min(Math.max(0, dateMs - nowMs), maxDelayMs);
	}
	return undefined;
}

function sleep(ms: number): Promise<void> {
	if (ms <= 0) return Promise.resolve();
	return new Promise((resolve) => {
		setTimeout(resolve, ms);
	});
}

function computeBackoffMs(
	attempt: number,
	baseDelayMs: number,
	maxDelayMs: number
): number {
	if (baseDelayMs <= 0) return 0;
	return Math.min(baseDelayMs * 2 ** attempt, maxDelayMs);
}

/*
 * Performs strictly manual-redirect JSON requests over HTTPS (loopback HTTP only when explicitly
 * opted in) with bounded timeouts, Retry-After / exponential-backoff retries on 429, transient 5xx,
 * and provider throttle predicates. Error messages intentionally omit request headers, bodies, and
 * raw upstream response payloads so credentials can never leak.
 */
export async function saasFetchJson<T = unknown>(
	url: string | URL,
	init: SaasRequestInit = {},
	client: SaasHttpClientOptions = {}
): Promise<SaasJsonResponse<T>> {
	const label = init.label ?? 'upstream API';
	const fetchImpl = client.fetchImpl ?? globalThis.fetch;
	const timeoutMs = client.timeoutMs ?? DEFAULT_TIMEOUT_MS;
	const maxRetries = client.maxRetries ?? DEFAULT_MAX_RETRIES;
	const retryBaseDelayMs =
		client.retryBaseDelayMs ?? DEFAULT_RETRY_BASE_DELAY_MS;
	const maxRetryDelayMs = client.maxRetryDelayMs ?? DEFAULT_MAX_RETRY_DELAY_MS;
	const allowLoopback = client.allowLoopback === true;

	if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
		throw new MigrationError(
			'validation_error',
			'timeoutMs must be a positive number',
			2
		);
	}
	if (!Number.isInteger(maxRetries) || maxRetries < 0) {
		throw new MigrationError(
			'validation_error',
			'maxRetries must be a non-negative integer',
			2
		);
	}

	let currentUrl = assertSaasBaseUrl(url instanceof URL ? url.href : url, {
		allowLoopback,
		label
	});
	let redirectHops = 0;

	for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
		let response: Response;
		try {
			response = await fetchImpl(currentUrl.href, {
				method: init.method ?? 'GET',
				headers: init.headers,
				body: init.body,
				redirect: 'manual',
				signal: AbortSignal.timeout(timeoutMs)
			});
		} catch (error) {
			if (attempt < maxRetries) {
				await sleep(
					computeBackoffMs(attempt, retryBaseDelayMs, maxRetryDelayMs)
				);
				continue;
			}
			const isTimeout =
				error instanceof Error &&
				(error.name === 'TimeoutError' || error.name === 'AbortError');
			throw new MigrationError(
				'network_error',
				isTimeout
					? `${label} request timed out after ${String(timeoutMs)}ms`
					: `${label} network request failed`,
				1
			);
		}

		if (REDIRECT_STATUSES.has(response.status)) {
			const location = response.headers.get('location');
			if (location === null || location.trim() === '') {
				throw new MigrationError(
					'network_error',
					`${label} returned redirect (${String(response.status)}) without Location header`,
					1
				);
			}
			let nextUrl: URL;
			try {
				nextUrl = new URL(location, currentUrl);
			} catch {
				throw new MigrationError(
					'network_error',
					`${label} returned invalid redirect target`,
					1
				);
			}
			if (nextUrl.origin !== currentUrl.origin) {
				throw new MigrationError(
					'network_error',
					`${label} refused cross-origin redirect to ${nextUrl.origin}`,
					1
				);
			}
			nextUrl = assertSaasBaseUrl(nextUrl.href, { allowLoopback, label });
			redirectHops += 1;
			if (redirectHops > MAX_SAME_ORIGIN_REDIRECTS) {
				throw new MigrationError(
					'network_error',
					`${label} exceeded maximum same-origin redirects (${String(MAX_SAME_ORIGIN_REDIRECTS)})`,
					1
				);
			}
			currentUrl = nextUrl;
			attempt -= 1;
			continue;
		}

		if (response.status === 429) {
			if (attempt < maxRetries) {
				const retryAfterMs = parseRetryAfterMs(
					response.headers.get('retry-after'),
					maxRetryDelayMs
				);
				await sleep(
					retryAfterMs ??
						computeBackoffMs(attempt, retryBaseDelayMs, maxRetryDelayMs)
				);
				continue;
			}
			throw new MigrationError(
				'rate_limited',
				`${label} rate limit exceeded (HTTP 429) after ${String(maxRetries)} retries`,
				1
			);
		}

		if (TRANSIENT_SERVER_STATUSES.has(response.status)) {
			if (attempt < maxRetries) {
				const retryAfterMs = parseRetryAfterMs(
					response.headers.get('retry-after'),
					maxRetryDelayMs
				);
				await sleep(
					retryAfterMs ??
						computeBackoffMs(attempt, retryBaseDelayMs, maxRetryDelayMs)
				);
				continue;
			}
			throw new MigrationError(
				'network_error',
				`${label} returned transient server error (HTTP ${String(response.status)}) after ${String(maxRetries)} retries`,
				1
			);
		}

		if (response.status === 401 || response.status === 403) {
			throw new MigrationError(
				'auth_error',
				`${label} rejected credentials (HTTP ${String(response.status)})`,
				1
			);
		}
		if (response.status === 404) {
			throw new MigrationError(
				'not_found',
				`${label} resource not found (HTTP 404)`,
				1
			);
		}

		const bodyText = await response.text();
		if (
			!response.ok &&
			init.isThrottleResponse &&
			init.isThrottleResponse(response.status, bodyText)
		) {
			if (attempt < maxRetries) {
				const retryAfterMs = parseRetryAfterMs(
					response.headers.get('retry-after'),
					maxRetryDelayMs
				);
				await sleep(
					retryAfterMs ??
						computeBackoffMs(attempt, retryBaseDelayMs, maxRetryDelayMs)
				);
				continue;
			}
			throw new MigrationError(
				'rate_limited',
				`${label} throttled request (HTTP ${String(response.status)}) after ${String(maxRetries)} retries`,
				1
			);
		}

		if (!response.ok) {
			throw new MigrationError(
				'network_error',
				`${label} request failed with HTTP ${String(response.status)}`,
				1
			);
		}

		let data: T;
		try {
			data = JSON.parse(bodyText) as T;
		} catch {
			throw new MigrationError(
				'network_error',
				`${label} returned invalid JSON payload`,
				1
			);
		}
		return {
			status: response.status,
			headers: response.headers,
			data
		};
	}

	throw new MigrationError(
		'network_error',
		`${label} request exhausted retry budget`,
		1
	);
}
