import { beforeAll, describe, expect, it } from 'bun:test';

import bootstrap from '../test_helper.js';
import { getBucketStore, getSealingStore } from 'lib/adapters/index.ts';
import type { UserBucket } from 'lib/adapters/types.ts';
import { ADMIN_BUCKET_ID } from 'lib/admin/consts.ts';
import { importClient } from 'lib/admin/clients/import.ts';
import { getClientView, listClientView } from 'lib/admin/clients/service.ts';
import { bindingOf } from 'lib/consts/sealed_fields.ts';
import { elysia } from 'lib/index.ts';
import { SEALED_PREFIX } from 'lib/sealing/seal.ts';
import { decodeProtectedHeader } from 'jose';

/**
 * @proves Importing an application preserves its explicit client_id and optional unmasked client_secret
 * (encrypted at rest when a keyring is active), generates a fresh secret once when omitted, enforces
 * PKCE for public clients, and refuses duplicate client_ids, masked placeholders, public-client secrets,
 * and the administrators' project.
 */
describe('application import primitive', () => {
	let bucket: UserBucket;
	let adminBucket: UserBucket;

	beforeAll(async () => {
		await bootstrap(import.meta.url, { config: 'client_import' });
		bucket = await getBucketStore().create({
			name: 'Client Import Project',
			slug: `ci-${crypto.randomUUID().slice(0, 8)}`,
			ownerGroupId: 'grp-ci'
		});
		adminBucket =
			(await getBucketStore().find(ADMIN_BUCKET_ID)) ??
			(await getBucketStore().create({
				_id: ADMIN_BUCKET_ID,
				name: 'Administrators',
				ownerGroupId: 'system'
			}));
	});

	it('preserves an explicit client_id and unmasked client_secret and lets the client authenticate immediately', async () => {
		const clientId = `legacy-web-${crypto.randomUUID().slice(0, 6)}`;
		const clientSecret = 'original-secret-value-not-masked-0123456789';
		let recorded = 0;

		const result = await importClient(
			bucket,
			{
				clientId,
				clientSecret,
				clientName: 'Legacy Web',
				applicationType: 'web',
				grantTypes: ['client_credentials'],
				tokenEndpointAuthMethod: 'client_secret_basic'
			},
			async () => {
				recorded += 1;
			}
		);

		expect(recorded).toBe(1);
		expect(result.view.clientId).toBe(clientId);
		expect(result.view.hasSecret).toBe(true);
		expect(result.secretGenerated).toBe(false);
		expect(result.secret).toBeUndefined();

		const view = await getClientView(clientId);
		expect(JSON.stringify(view)).not.toContain(clientSecret);
		const listed = await listClientView(clientId);
		expect(JSON.stringify(listed)).not.toContain(clientSecret);

		const basic = Buffer.from(`${clientId}:${clientSecret}`).toString('base64');
		const tokenRes = await elysia.handle(
			new Request(`http://localhost:3000/${bucket.slug ?? ''}/token`, {
				method: 'POST',
				headers: {
					authorization: `Basic ${basic}`,
					'content-type': 'application/x-www-form-urlencoded'
				},
				body: new URLSearchParams({
					grant_type: 'client_credentials'
				}).toString()
			})
		);
		// Either succeeds (when client_credentials is enabled) or is rejected by grant policy — never invalid_client.
		const body = (await tokenRes.json()) as { error?: string };
		expect(body.error).not.toBe('invalid_client');
	});

	it('generates a fresh secret once when a confidential client is imported without one', async () => {
		const clientId = `no-secret-${crypto.randomUUID().slice(0, 6)}`;
		const result = await importClient(
			bucket,
			{
				clientId,
				applicationType: 'web',
				grantTypes: ['authorization_code'],
				redirectUris: ['https://app.example.com/callback'],
				tokenEndpointAuthMethod: 'client_secret_basic'
			},
			async () => {}
		);

		expect(result.secretGenerated).toBe(true);
		expect(typeof result.secret).toBe('string');
		expect((result.secret ?? '').length).toBeGreaterThanOrEqual(32);
		expect(JSON.stringify(result.view)).not.toContain(result.secret ?? '');
	});

	it('imports a public client without a secret and enforces mandatory PKCE', async () => {
		const clientId = `public-spa-${crypto.randomUUID().slice(0, 6)}`;
		const result = await importClient(
			bucket,
			{
				clientId,
				applicationType: 'web',
				grantTypes: ['authorization_code'],
				redirectUris: ['https://spa.example.com/callback'],
				tokenEndpointAuthMethod: 'none'
			},
			async () => {}
		);

		expect(result.view.hasSecret).toBe(false);
		expect(result.secretGenerated).toBe(false);

		const authRes = await elysia.handle(
			new Request(
				`http://localhost:3000/${bucket.slug ?? ''}/auth?${new URLSearchParams({
					client_id: clientId,
					redirect_uri: 'https://spa.example.com/callback',
					response_type: 'code',
					scope: 'openid'
				}).toString()}`,
				{ redirect: 'manual' }
			)
		);
		const location = authRes.headers.get('location') ?? '';
		expect(location).toContain('error=invalid_request');
	});

	it('refuses duplicate client_id, masked secrets, public-client secrets, and forbidden project targets', async () => {
		const existingId = `dup-client-${crypto.randomUUID().slice(0, 6)}`;
		await importClient(
			bucket,
			{
				clientId: existingId,
				applicationType: 'web',
				grantTypes: ['authorization_code'],
				redirectUris: ['https://dup.example.com/cb'],
				tokenEndpointAuthMethod: 'none'
			},
			async () => {}
		);

		let recorded = 0;
		const record = async () => {
			recorded += 1;
		};

		await expect(
			importClient(
				bucket,
				{
					clientId: existingId,
					applicationType: 'web',
					grantTypes: ['authorization_code'],
					redirectUris: ['https://dup.example.com/cb'],
					tokenEndpointAuthMethod: 'none'
				},
				record
			)
		).rejects.toMatchObject({ status: 409 });

		for (const masked of ['********', 'REDACTED', '##SECRET##', '   ']) {
			await expect(
				importClient(
					bucket,
					{
						clientId: `masked-${crypto.randomUUID().slice(0, 6)}`,
						clientSecret: masked,
						applicationType: 'web',
						grantTypes: ['authorization_code'],
						redirectUris: ['https://app.example.com/cb'],
						tokenEndpointAuthMethod: 'client_secret_basic'
					},
					record
				)
			).rejects.toMatchObject({ status: 422 });
		}

		await expect(
			importClient(
				bucket,
				{
					clientId: `pub-sec-${crypto.randomUUID().slice(0, 6)}`,
					clientSecret: 'should-not-be-here',
					applicationType: 'web',
					grantTypes: ['authorization_code'],
					redirectUris: ['https://spa.example.com/cb'],
					tokenEndpointAuthMethod: 'none'
				},
				record
			)
		).rejects.toMatchObject({ status: 422 });

		await expect(
			importClient(
				adminBucket,
				{
					clientId: `admin-imp-${crypto.randomUUID().slice(0, 6)}`,
					applicationType: 'web',
					grantTypes: ['authorization_code'],
					redirectUris: ['https://admin.example.com/cb'],
					tokenEndpointAuthMethod: 'none'
				},
				record
			)
		).rejects.toMatchObject({ status: 403 });

		expect(recorded).toBe(0);
	});

	it('seals an imported clientSecret at rest when a keyring is active', async () => {
		const clientId = `sealed-cli-${crypto.randomUUID().slice(0, 6)}`;
		const clientSecret = 'super-real-secret-value-for-sealing-test';
		await importClient(
			bucket,
			{
				clientId,
				clientSecret,
				applicationType: 'web',
				grantTypes: ['authorization_code'],
				redirectUris: ['https://sealed.example.com/cb'],
				tokenEndpointAuthMethod: 'client_secret_basic'
			},
			async () => {}
		);
		const leaves = (await getSealingStore().scan('clientSecret')).filter(
			(leaf) =>
				leaf.target.kind === 'clientSecret' && leaf.target.clientId === clientId
		);
		expect(leaves.length).toBe(1);
		const raw = String(leaves[0].value);
		expect(raw.startsWith(SEALED_PREFIX)).toBe(true);
		expect(raw).not.toContain(clientSecret);
		const header = decodeProtectedHeader(raw.slice(SEALED_PREFIX.length));
		expect(header.bnd).toBe(bindingOf(leaves[0].target));
	});
});
