import {
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	spyOn,
	test
} from 'bun:test';
import bootstrap from '../test_helper.js';
import {
	clearDiscoveryCacheForTest,
	invalidateDiscoveryPasskeys,
	openidConfiguration,
	setDiscoveryCacheInTest
} from 'lib/actions/discovery.js';
import { getBucketStore } from 'lib/adapters/index.js';
import { DEFAULT_BUCKET_ID } from 'lib/admin/consts.js';
import { settingsApplied } from 'lib/configs/application.js';

describe('discovery cache', () => {
	beforeAll(async () => {
		await bootstrap(import.meta.url);
	});

	beforeEach(() => {
		clearDiscoveryCacheForTest();
		setDiscoveryCacheInTest(true);
	});

	afterEach(() => {
		setDiscoveryCacheInTest(false);
	});

	test('reuses cached passkey lookup and discovery document within TTL', async () => {
		const store = getBucketStore();
		const findSpy = spyOn(store, 'find');

		const first = await openidConfiguration();
		const second = await openidConfiguration();

		expect(second).toBe(first);
		expect(findSpy).toHaveBeenCalledTimes(1);
		findSpy.mockRestore();
	});

	test('invalidateDiscoveryPasskeys forces a fresh bucket lookup and rebuild', async () => {
		const store = getBucketStore();
		const findSpy = spyOn(store, 'find');

		const first = await openidConfiguration();
		invalidateDiscoveryPasskeys(DEFAULT_BUCKET_ID);
		const second = await openidConfiguration();

		expect(second).not.toBe(first);
		expect(findSpy).toHaveBeenCalledTimes(2);
		findSpy.mockRestore();
	});

	test('onSettingsApplied clears cached discovery document and passkey lookup', async () => {
		const store = getBucketStore();
		const findSpy = spyOn(store, 'find');

		const first = await openidConfiguration();
		settingsApplied(['discovery']);
		const second = await openidConfiguration();

		expect(second).not.toBe(first);
		expect(findSpy).toHaveBeenCalledTimes(2);
		findSpy.mockRestore();
	});
});
