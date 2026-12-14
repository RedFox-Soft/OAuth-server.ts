import {
	describe,
	beforeAll,
	beforeEach,
	afterEach,
	it,
	expect,
	setSystemTime
} from 'bun:test';

import bootstrap from '../test_helper.js';
import { tryFindClient } from 'lib/models/client/validate.ts';
import {
	clearDocumentCache,
	reuseSecondsFor,
	staleSecondsFor,
	MIN_CACHE_SECONDS,
	MAX_CACHE_SECONDS,
	DEFAULT_CACHE_SECONDS,
	DEFAULT_STALE_IF_ERROR_SECONDS,
	MAX_STALE_IF_ERROR_SECONDS
} from 'lib/client_metadata_document/cache.ts';
import { resolver } from 'lib/client_metadata_document/fetch.ts';
import { ApplicationConfig, applySettings } from 'lib/configs/application.js';
import { serveDocument, mock } from './document_host.js';

/*
 * How long a retrieved document may be reused, and the two things that must never be remembered.
 *
 * Reuse is proved by exhaustion rather than by counting calls: the fetch mock consumes an interceptor
 * on first match, so registering exactly one document and resolving twice succeeds only if the second
 * resolution never reached the network.
 */

const publicAddress = '93.184.216.34';

/**
 * @proves A client document is cached within bounds this server chooses, so an unauthenticated
 * caller cannot turn an authorization into an outbound fetch, and a failure is never cached.
 */
describe('reuse window taken from the document host', () => {
	it('honours max-age within our own bounds', () => {
		expect(reuseSecondsFor('max-age=300', null)).toBe(300);
	});

	it('clamps a window shorter than the floor', () => {
		expect(reuseSecondsFor('max-age=1', null)).toBe(MIN_CACHE_SECONDS);
	});

	/*
	 * A host asking for a year must not be able to make a stale copy authoritative: the document is
	 * how a client's redirect targets are known, and those change.
	 */
	it('clamps a window longer than the ceiling', () => {
		expect(reuseSecondsFor('max-age=31536000', null)).toBe(MAX_CACHE_SECONDS);
	});

	/*
	 * Treated as "the shortest reuse we allow" rather than as zero. A document is not a private
	 * response, and honouring it literally would turn one sign-in into a chain of outbound requests.
	 */
	it('treats no-store and no-cache as the floor, not as zero', () => {
		expect(reuseSecondsFor('no-store', null)).toBe(MIN_CACHE_SECONDS);
		expect(reuseSecondsFor('private, no-cache', null)).toBe(MIN_CACHE_SECONDS);
	});

	it('honours s-maxage when paired with max-age=0 and bounds stale-if-error', () => {
		expect(
			reuseSecondsFor(
				'public, max-age=0, s-maxage=3600, stale-if-error=86400',
				null
			)
		).toBe(3600);
		expect(reuseSecondsFor('max-age=0', null)).toBe(MIN_CACHE_SECONDS);

		expect(
			staleSecondsFor('public, max-age=0, s-maxage=3600, stale-if-error=86400')
		).toBe(MAX_STALE_IF_ERROR_SECONDS);
		expect(staleSecondsFor('stale-if-error=999999')).toBe(
			MAX_STALE_IF_ERROR_SECONDS
		);
		expect(staleSecondsFor('max-age=300')).toBe(DEFAULT_STALE_IF_ERROR_SECONDS);
		expect(staleSecondsFor('max-age=300, stale-if-error=0')).toBe(0);
		expect(staleSecondsFor('max-age=300, must-revalidate')).toBe(0);
		expect(staleSecondsFor('no-store')).toBe(0);
	});

	it('falls back to Expires when there is no cache-control', () => {
		const now = Date.now();
		const at = new Date(now + 600_000).toUTCString();

		expect(reuseSecondsFor(null, at, now)).toBeGreaterThanOrEqual(
			MIN_CACHE_SECONDS
		);
		expect(reuseSecondsFor(null, at, now)).toBeLessThanOrEqual(600);
	});

	it('applies a default when the host says nothing', () => {
		expect(reuseSecondsFor(null, null)).toBe(DEFAULT_CACHE_SECONDS);
	});

	it('ignores an unparseable Expires rather than trusting it', () => {
		expect(reuseSecondsFor(null, 'whenever')).toBe(DEFAULT_CACHE_SECONDS);
	});
});

describe('reusing a retrieved document', () => {
	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'cimd' });
	});

	beforeEach(() => {
		clearDocumentCache();
		setSystemTime();
		resolver.lookup = async () => [publicAddress];
	});

	afterEach(() => {
		setSystemTime();
		mock.restore();
		resolver.lookup = resolver.realLookup;
		if (!ApplicationConfig['clientIdMetadataDocument.enabled']) {
			applySettings({ 'clientIdMetadataDocument.enabled': true });
		}
	});

	it('resolves a second time without going back to the host', async () => {
		const { identifier } = serveDocument({
			headers: { 'cache-control': 'max-age=300' }
		});

		expect(await tryFindClient(identifier)).toBeDefined();
		/* One interceptor was registered and consumed; a second retrieval would throw. */
		expect(await tryFindClient(identifier)).toBeDefined();
	});

	/*
	 * The draft forbids caching an error response, and this is why it matters: a transient outage must
	 * not be pinned in front of a document that works.
	 */
	it('never remembers a failure, so a recovered host is reachable at once', async () => {
		mock('https://app.example.com')
			.intercept({ path: '/oauth/client-metadata.json' })
			.reply(503, 'unavailable');

		expect(
			await tryFindClient('https://app.example.com/oauth/client-metadata.json')
		).toBeUndefined();

		mock.restore();
		resolver.lookup = async () => [publicAddress];
		const { identifier } = serveDocument();

		expect(await tryFindClient(identifier)).toBeDefined();
	});

	/*
	 * The same rule for a document that arrived intact and proved invalid. One malformed document,
	 * served once, must not be able to keep a client out for the life of a cache entry.
	 */
	it('never remembers an invalid document', async () => {
		serveDocument({ rawBody: '{ not json' });

		expect(
			await tryFindClient('https://app.example.com/oauth/client-metadata.json')
		).toBeUndefined();

		mock.restore();
		resolver.lookup = async () => [publicAddress];
		const { identifier } = serveDocument();

		expect(await tryFindClient(identifier)).toBeDefined();
	});

	it('serves cached metadata across transient 5xx/429/timeout failures within bounded stale-if-error', async () => {
		const t0 = Date.now();
		setSystemTime(t0);
		const { identifier } = serveDocument({
			headers: {
				'cache-control': 'public, max-age=0, s-maxage=300, stale-if-error=86400'
			}
		});
		expect(await tryFindClient(identifier)).toBeDefined();

		// Past 300s fresh window, within 86400s stale-if-error window: 503 falls back cleanly.
		setSystemTime(t0 + 400_000);
		mock('https://app.example.com')
			.intercept({ path: '/oauth/client-metadata.json' })
			.reply(503, 'unavailable');
		expect(await tryFindClient(identifier)).toBeDefined();

		// Transient 429 also uses stale cache without extending staleUntil.
		setSystemTime(t0 + 500_000);
		mock('https://app.example.com')
			.intercept({ path: '/oauth/client-metadata.json' })
			.reply(429, 'rate limited');
		expect(await tryFindClient(identifier)).toBeDefined();

		// Past staleUntil (300 + 86400 seconds): 503 now refuses the client.
		setSystemTime(t0 + (300 + 86_400 + 10) * 1000);
		mock('https://app.example.com')
			.intercept({ path: '/oauth/client-metadata.json' })
			.reply(503, 'unavailable');
		expect(await tryFindClient(identifier)).toBeUndefined();
	});

	it('refuses immediately and evicts stale cache on authoritative 404/410, invalid JSON, or stale-if-error=0', async () => {
		const t0 = Date.now();
		setSystemTime(t0);
		const { identifier } = serveDocument({
			headers: {
				'cache-control': 'max-age=60, stale-if-error=3600'
			}
		});
		expect(await tryFindClient(identifier)).toBeDefined();

		// Past 60s fresh window: authoritative 404 evicts the stale entry immediately.
		setSystemTime(t0 + 120_000);
		mock('https://app.example.com')
			.intercept({ path: '/oauth/client-metadata.json' })
			.reply(404, 'not found');
		expect(await tryFindClient(identifier)).toBeUndefined();

		// Subsequent transient 503 cannot resurrect the evicted entry.
		mock('https://app.example.com')
			.intercept({ path: '/oauth/client-metadata.json' })
			.reply(503, 'unavailable');
		expect(await tryFindClient(identifier)).toBeUndefined();

		// Invalid JSON on revalidation also evicts stale cache.
		const second = serveDocument({
			headers: { 'cache-control': 'max-age=60, stale-if-error=3600' }
		});
		expect(await tryFindClient(second.identifier)).toBeDefined();
		setSystemTime(t0 + 240_000);
		serveDocument({ rawBody: '{ invalid json' });
		expect(await tryFindClient(second.identifier)).toBeUndefined();

		// stale-if-error=0 never falls back on 503.
		const noStale = serveDocument({
			headers: { 'cache-control': 'max-age=60, stale-if-error=0' }
		});
		expect(await tryFindClient(noStale.identifier)).toBeDefined();
		setSystemTime(t0 + 360_000);
		mock('https://app.example.com')
			.intercept({ path: '/oauth/client-metadata.json' })
			.reply(503, 'unavailable');
		expect(await tryFindClient(noStale.identifier)).toBeUndefined();
	});

	it('refuses immediately when URL client identity documents are disabled', async () => {
		const { identifier } = serveDocument({
			headers: { 'cache-control': 'max-age=3600' }
		});
		expect(await tryFindClient(identifier)).toBeDefined();

		applySettings({ 'clientIdMetadataDocument.enabled': false });
		expect(await tryFindClient(identifier)).toBeUndefined();
	});
});
