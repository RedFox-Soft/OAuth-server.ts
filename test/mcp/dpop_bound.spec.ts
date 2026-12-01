import { hash, randomUUID } from 'node:crypto';
import {
	describe,
	it,
	expect,
	beforeAll,
	beforeEach,
	afterEach
} from 'bun:test';
import {
	calculateJwkThumbprint,
	SignJWT,
	exportJWK,
	generateKeyPair
} from 'jose';

import bootstrap from '../test_helper.js';
import { eventBus } from 'lib/event_bus.js';
import { elysia } from 'lib/index.js';
import { AccessToken } from 'lib/models/access_token.js';
import { Client } from 'lib/models/client.js';
import { ensureAdminSeed } from 'lib/admin/seed.ts';
import {
	ADMIN_MCP_CLIENT_ID,
	MCP_RESOURCE,
	MCP_ROUTE
} from 'lib/mcp/consts.ts';
import { ApplicationConfig } from 'lib/configs/application.js';
import { createAdministrator } from '../administrators.ts';

/*
 * DPoP-bound tokens on the MCP surface.
 *
 * The `/mcp` entry point validates the DPoP proof once against `POST /mcp` (or `GET /mcp`). When a tool
 * re-dispatches into an admin route via the non-spoofable in-process `WeakMap` (`lib/mcp/channel.ts`),
 * `resolveAdmin` verifies the access token's `jkt` against the already-validated key thumbprint without
 * expecting a new proof signed for `/admin/api/...`. Direct network requests to `/admin/api/*` are never
 * in that map and continue to refuse MCP tokens.
 */

let rpcId = 0;

async function postMcpRequest(
	method: string,
	params: Record<string, unknown>,
	token: string,
	dpop?: string
) {
	return elysia.handle(
		new Request(`http://e.ly${MCP_ROUTE}`, {
			method: 'POST',
			headers: {
				'content-type': 'application/json',
				accept: 'application/json, text/event-stream',
				authorization: `${dpop ? 'DPoP' : 'Bearer'} ${token}`,
				...(dpop ? { dpop } : {})
			},
			body: JSON.stringify({
				jsonrpc: '2.0',
				id: ++rpcId,
				method,
				params
			})
		})
	);
}

async function callMcp(token: string, dpop?: string) {
	const res = await postMcpRequest('tools/list', {}, token, dpop);
	return res.status;
}

async function tokenFor(bound: boolean | string) {
	const user = await createAdministrator('super', `dpop-${Math.random()}@x.io`);
	const jkt =
		typeof bound === 'string' ? bound : bound ? 'a-key-thumbprint' : undefined;
	const at = new AccessToken({
		client: await Client.find(ADMIN_MCP_CLIENT_ID),
		accountId: user._id,
		scope: 'openid',
		...(jkt ? { jkt } : {})
	});
	at.setAudience(MCP_RESOURCE);
	return { token: await at.save(), user };
}

/*
 * Well formed in every respect but `htu`, so a refusal can only be about the URL the proof names. `null`
 * leaves the claim out.
 */
async function proofWithHtu(token: string, htu: unknown) {
	const { publicKey, privateKey } = await generateKeyPair('ES256', {
		extractable: true
	});
	return new SignJWT({
		...(htu === null ? {} : { htu }),
		htm: 'POST',
		ath: hash('sha256', token, 'base64url')
	})
		.setProtectedHeader({
			alg: 'ES256',
			typ: 'dpop+jwt',
			jwk: await exportJWK(publicKey)
		})
		.setJti(randomUUID())
		.setIssuedAt()
		.sign(privateKey);
}

async function makeDpopKey() {
	const { publicKey, privateKey } = await generateKeyPair('ES256', {
		extractable: true
	});
	const jwk = await exportJWK(publicKey);
	const thumbprint = await calculateJwkThumbprint(jwk, 'sha256');
	return {
		thumbprint,
		signProof: (token: string, htu = `http://e.ly${MCP_ROUTE}`) =>
			new SignJWT({
				htu,
				htm: 'POST',
				ath: hash('sha256', token, 'base64url')
			})
				.setProtectedHeader({
					alg: 'ES256',
					typ: 'dpop+jwt',
					jwk
				})
				.setJti(randomUUID())
				.setIssuedAt()
				.sign(privateKey)
	};
}

/**
 * @proves A sender-constrained token presented without its proof is refused at the agent
 * surface, whatever the DPoP flag says, a proof that names no usable URL is refused rather
 * than ignored, and a valid DPoP-bound token executes tool re-dispatches while direct network
 * calls to admin routes remain refused.
 */
describe('sender-constrained tokens on the MCP surface', () => {
	beforeAll(async () => {
		await bootstrap(import.meta.url);
	});

	beforeEach(async () => {
		ApplicationConfig['mcp.enabled'] = true;
		await ensureAdminSeed();
	});

	it('accepts a bearer token that is not sender-constrained', async () => {
		// The control: without this, the assertion below would pass for the wrong reason.
		const { token } = await tokenFor(false);
		expect(await callMcp(token)).toBe(200);
	});

	it('refuses a DPoP-bound token presented without a proof', async () => {
		// Fails closed. A bound token is never accepted on possession the caller has not proved.
		const { token } = await tokenFor(true);
		expect(await callMcp(token)).toBe(401);
	});

	it('refuses a DPoP-bound token even with DPoP switched off', async () => {
		// `dpop.enabled: false` stops the server *requiring* proofs; it does not make an already-bound
		// token safe to accept unproven, and the binding on the token still has to be honoured.
		ApplicationConfig['dpop.enabled'] = false;
		const { token } = await tokenFor(true);
		expect(await callMcp(token)).toBe(401);
	});

	it('executes a tool call with a valid DPoP-bound token and refuses a mismatched key or direct admin call', async () => {
		const prev = ApplicationConfig['dpop.enabled'];
		ApplicationConfig['dpop.enabled'] = true;
		try {
			const holder = await makeDpopKey();
			const attacker = await makeDpopKey();
			const { token, user } = await tokenFor(holder.thumbprint);

			const wrongKey = await postMcpRequest(
				'tools/call',
				{ name: 'whoami', arguments: {} },
				token,
				await attacker.signProof(token)
			);
			expect(wrongKey.status).toBe(401);

			const res = await postMcpRequest(
				'tools/call',
				{ name: 'whoami', arguments: {} },
				token,
				await holder.signProof(token)
			);
			expect(res.status).toBe(200);
			const text = await res.text();
			expect(text).toContain(user._id);

			const direct = await elysia.handle(
				new Request('http://e.ly/admin/api/me', {
					headers: {
						authorization: `DPoP ${token}`,
						dpop: await holder.signProof(token, 'http://e.ly/admin/api/me')
					}
				})
			);
			expect(direct.status).toBe(401);
		} finally {
			ApplicationConfig['dpop.enabled'] = prev;
		}
	});

	describe('a proof without a usable htu', () => {
		const reasons: string[] = [];
		const listener = ({ reason }: { reason: string }) => {
			reasons.push(reason);
		};

		beforeEach(() => {
			ApplicationConfig['dpop.enabled'] = true;
			reasons.length = 0;
			eventBus.on('mcp.auth.error', listener);
		});

		afterEach(() => {
			eventBus.off('mcp.auth.error', listener);
		});

		it('a proof without htu is refused, with the DPoP failure as the recorded reason', async () => {
			const { token } = await tokenFor(false);
			expect(await callMcp(token, await proofWithHtu(token, null))).toBe(401);
			expect(reasons).toEqual(['dpop_failed']);
		});

		it('a proof whose htu is not a URL is refused, with the DPoP failure as the recorded reason', async () => {
			const { token } = await tokenFor(false);
			expect(await callMcp(token, await proofWithHtu(token, 'not a url'))).toBe(
				401
			);
			expect(reasons).toEqual(['dpop_failed']);
		});
	});
});
