import { describe, it, expect } from 'bun:test';
import { Elysia } from 'elysia';

import {
	mayBeHigh,
	mcpCatalogue,
	excludedConsoleOperations,
	withheldConsoleOperations,
	pathArgName,
	type McpTool
} from 'lib/mcp/catalogue.ts';
import { auditedAdminRoutes } from 'lib/consts/admin_audit_routes.ts';
import { adminApiRoutes } from 'lib/admin/routes.ts';
import { shaped } from 'test/shape.js';
import { Type } from '@sinclair/typebox';

/*
 * The parity guard. FR-003 and FR-032 require that the console cannot gain an administrative operation
 * the agent surface neither publishes nor names as a deliberate exclusion — in either direction.
 *
 * Same technique as `test/admin/audit_route_classification.spec.ts`, for the reason that spec's own
 * comment gives: forgetting is the failure mode, so forgetting has to fail the suite.
 */

const mounted = new Elysia({ strictPath: true, normalize: false }).use(
	adminApiRoutes
);

const key = (r: { method: string; path: string }) => `${r.method} ${r.path}`;

const PropertyMap = Type.Record(Type.String(), Type.Unknown());

// The argument names a tool's body or query schema declares; none for a tool that takes neither.
const propertyNames = (schema: McpTool['bodySchema']) =>
	Object.keys(shaped(PropertyMap, schema?.properties ?? {}));

const mountedApi = mounted.routes
	.filter((r) => r.path.startsWith('/admin/api'))
	.map((r) => ({ method: r.method, path: r.path }));

/**
 * @proves No administrative operation exists that the agent surface neither publishes nor names
 * as a deliberate exclusion, in either direction, and every exclusion records why.
 */
describe('MCP tool catalogue', () => {
	it('gives every exclusion a recorded reason', () => {
		/*
		 * This replaces a bare `excludedConsoleOperations.length === 12`. The intent behind that count
		 * was sound - a further exclusion is a product decision, not a refactor - but a count fires
		 * identically on a considered addition and on a mistake, and the only way to repair it is to
		 * edit the number. Requiring a reason keeps the deliberateness and fails informatively: adding
		 * a thirteenth exclusion means writing down why an agent may not do it.
		 */
		const unexplained = excludedConsoleOperations
			.filter((e) => !e.reason || !e.reason.trim())
			.map(key);

		expect(unexplained).toEqual([]);
		expect(excludedConsoleOperations.length).toBeGreaterThan(0);
	});

	/*
	 * A withheld operation's reason is the only thing an agent has to go on, and it is prose nobody
	 * re-reads. The claim is about absence — the reason nobody checked — so no example closes it:
	 * enumerate the withheld set from the running catalogue and require that a reason naming the
	 * console names an operation the admin plane actually mounts.
	 *
	 * What this does NOT close, stated so nobody reads it as more: that the console UI offers a button
	 * for it. The console is a client of these routes, so a mounted route is what makes the operation
	 * possible, not what makes it reachable — and the reachable half lives in a React bundle with no
	 * enumerable registry to check against. Until 051 that gap was real and cost exactly what this
	 * comment describes: both container deletions were mounted, both reasons said "do it in the admin
	 * console", and the console had no delete action on either screen. The reachable half is verified
	 * by the console walk-through in the feature quickstart, deliberately rather than by a grep for a
	 * button, which would prove that the code is the code it is.
	 */
	it('points every withheld operation at a console operation that exists', () => {
		const mountedKeys = new Set(mountedApi.map(key));

		const pointingNowhere = withheldConsoleOperations
			.filter((e) => /admin console/i.test(e.reason))
			.filter((e) => !mountedKeys.has(key(e)))
			.map(key);

		expect(pointingNowhere).toEqual([]);

		// And every withheld operation says something, rather than being withheld in silence.
		expect(
			withheldConsoleOperations.every((e) => e.reason.trim().length > 0)
		).toBe(true);
	});

	it('accounts for every mounted /admin/api route, in both directions', () => {
		const published = new Set(mcpCatalogue.map(key));
		const excluded = new Set(excludedConsoleOperations.map(key));
		const mountedKeys = new Set(mountedApi.map(key));

		// Direction 1: nothing the console can do is unaccounted for.
		const unaccounted = [...mountedKeys].filter(
			(k) => !published.has(k) && !excluded.has(k)
		);
		expect(unaccounted).toEqual([]);

		// Direction 2: nothing is published or excluded that the console cannot do.
		const phantomTools = [...published].filter((k) => !mountedKeys.has(k));
		expect(phantomTools).toEqual([]);
		const phantomExclusions = [...excluded].filter((k) => !mountedKeys.has(k));
		expect(phantomExclusions).toEqual([]);

		// And the two sets are disjoint: an operation is published or withheld, never both.
		const both = [...published].filter((k) => excluded.has(k));
		expect(both).toEqual([]);
	});

	it('withholds bucket deletion, asserted by name', () => {
		// Asserted by name and not merely by the counts above, so the withholding cannot be undone by
		// an accidental catalogue addition that happens to keep the arithmetic right (FR-031).
		const published = new Set(mcpCatalogue.map(key));
		expect(published.has('DELETE /admin/api/projects/:id')).toBe(false);
		expect(mcpCatalogue.some((t) => t.tool === 'project_delete')).toBe(false);

		const excluded = new Set(excludedConsoleOperations.map(key));
		expect(excluded.has('DELETE /admin/api/projects/:id')).toBe(true);
	});

	// The server's instructions announce the withheld operations and not the inapplicable ones, and it
	// builds that announcement from this field. Pinned so the container deletions cannot quietly
	// drop out of what the agent is told, which is the only way it can answer "do it in the console"
	// instead of guessing a tool name (FR-034).
	it('marks the destructive and escalating operations withheld, and the rest inapplicable', () => {
		const withheld = withheldConsoleOperations.map(key);
		// A group joined the bucket it owns: destroying one leaves nothing behind to inspect, and takes
		// with it the only thing that granted anyone access to what it held.
		//
		// The four `/admin/api/mcp/clients` rows are withheld for a different reason: they decide which
		// client identities may administer this instance, so an agent able to call them could grant
		// itself — or another agent — administrative access. The read is withheld with the writes,
		// because a list of permitted identities is a list of identities worth impersonating.
		expect(withheld).toEqual([
			'GET /admin/api/mcp/blocked-attempts',
			'GET /admin/api/mcp/clients',
			'POST /admin/api/mcp/clients/inspect',
			'POST /admin/api/mcp/clients',
			'PATCH /admin/api/mcp/clients/:entryId',
			'DELETE /admin/api/mcp/clients/:entryId',
			/* Which outside service may sign administrators in (specs/109): the same class as the four above. */
			'POST /admin/api/administrators/applications',
			'PATCH /admin/api/administrators/applications/:clientId',
			'POST /admin/api/administrators/applications/:clientId/secret',
			'DELETE /admin/api/administrators/applications/:clientId',
			/* A secret shown once to whoever issues it (specs/124). */
			'POST /admin/api/projects/:id/proxy-keys',
			/* Key material and an attestation only a person can make (specs/116). */
			'POST /admin/api/keyring',
			'POST /admin/api/keyring/backup-confirmation',
			'DELETE /admin/api/projects/:id',
			/* Delete now: the destruction a scheduled deletion ends in, at once (specs/090). */
			'POST /admin/api/projects/:id/purge',
			'DELETE /admin/api/teams/:id',
			'DELETE /admin/api/errors'
		]);
		expect(
			excludedConsoleOperations
				.filter((e) => e.absence === 'inapplicable')
				.map(key)
		).toEqual([
			/* Connection instructions for humans in the console; an agent calling /mcp is already connected (specs/146). */
			'GET /admin/api/mcp/connect',
			/* First-run setup's own confirmation, before any administrator exists (specs/116). */
			'POST /admin/api/setup/keyring-confirmation',
			'POST /admin/api/setup',
			'POST /admin/api/invitations/accept',
			/* Describes the HTTP connection of the request that asks; a dispatched call has none (specs/115). */
			'GET /admin/api/settings/client-address',
			'POST /admin/api/logout',
			'POST /admin/api/me/verification',
			'GET /admin/api/me/passkeys',
			'POST /admin/api/me/passkeys/add-link',
			'POST /admin/api/me/passkeys/add/options',
			'POST /admin/api/me/passkeys/add',
			'PATCH /admin/api/me/passkeys/:passkeyId',
			'POST /admin/api/me/passkeys/:passkeyId/remove-link',
			'DELETE /admin/api/me/passkeys/:passkeyId',
			'PUT /admin/api/scope',
			'POST /admin/api/projects/:id/federation/:providerId/try',
			'GET /admin/api/projects/:id/federation/:providerId/try/:tryRef'
		]);
	});

	it('names every high-consequence tool, so a new destructive one cannot arrive ungated', () => {
		// The set is named below rather than counted: a count fires on a considered addition exactly as
		// it fires on a mistake. confirmation_matrix guards the arity; this guards the membership.
		const high = mcpCatalogue.filter((t) => t.consequence === 'high');
		expect(high.map((t) => t.tool).sort()).toEqual([
			'admin_deactivate',
			/* Sends a 24-hour single-use passkey enrollment link by email only (specs/145). */
			'admin_passkey_link_send',
			/* Takes away a colleague's passkey and signs them out everywhere (specs/144). */
			'admin_passkey_revoke',
			'admin_passkey_revoke_all',
			/* Ends a colleague's console sessions and every token issued to them, agents' included. */
			'admin_sign_out',
			'admin_super_grant',
			'admin_super_withdraw',
			/* Removes a second factor from an account that administers the instance. */
			'admin_totp_clear',
			'admin_update',
			/* Puts a web app in reach of the project's people, or signs everyone out of one (specs/122). */
			'behind_proxy_app_create',
			'behind_proxy_app_delete',
			'client_delete',
			'client_secret_rotate',
			/* Disconnects every account people connected at it, and revokes their tokens (specs/117). */
			'connected_account_delete',
			'connected_service_delete',
			'federation_identity_delete',
			'federation_provider_delete',
			'jwks_generate',
			'jwks_promote',
			'jwks_retire',
			'jwks_revoke',
			'jwks_rotate',
			'migration_job_apply',
			'migration_job_delete',
			'migration_lazy_delete',
			'migration_lazy_finalize',
			'outside_authorization_server_create',
			'outside_authorization_server_delete',
			'outside_authorization_server_update',
			'plan_create',
			'plan_delete',
			'plan_update',
			'project_address_change',
			/* Makes a group read-only to every administrator and hands it to an external directory. */
			'project_group_assign_connection',
			/* Every member loses what relying parties grant for the group. */
			'project_group_delete',
			'project_key_retire',
			/* Every token the key signed stops verifying at once (specs/087). */
			'project_key_revoke',
			/* The team it leaves loses a population of people, with no step of its own. */
			'project_owner_change',
			'project_plan_set',
			/* A proxy still sending the key has every network condition refuse it (specs/124). */
			'project_proxy_key_withdraw',
			/* Gives a switched-off population its sign-in, sessions and tokens back (specs/090). */
			'project_restore',
			/* Makes a local user read-only to every administrator, for good. */
			'project_user_assign_connection',
			/* One call ends access for up to a hundred people (specs/089). */
			'project_user_bulk_deactivate',
			/* One call deletes up to a hundred people, irreversibly (specs/089). */
			'project_user_bulk_delete',
			'project_user_delete',
			/* Hands the account's recovery to whoever holds the new mailbox. */
			'project_user_email_change',
			/* Sends a 24-hour single-use passkey enrollment link by email only (specs/145). */
			'project_user_passkey_link_send',
			/* Takes away a way in the person relies on, and signs them out everywhere (specs/140). */
			'project_user_passkey_revoke',
			'project_user_passkey_revoke_all',
			'project_user_password_reset',
			/* Takes away a second factor the person relies on: the help-desk route around one (specs/126). */
			'project_user_totp_clear',
			/* Re-admits an account an administrator locked as compromised. */
			'project_user_unlock',
			/* Ends a customer's provisioning and revokes its tokens at once. */
			'provisioning_connection_delete',
			/* Re-admits the mass deprovisioning a connection's guard held. */
			'provisioning_connection_release',
			/* Hands out the authority to change a project's people; the secret it returns is shown once. */
			'provisioning_credential_issue',
			/*
			 * Removing a declared resource stops token issuance for that audience on the next request, so a
			 * live third-party integration loses access as its current tokens expire. Destructive to
			 * something outside this server, which is why it is gated even though it destroys no container
			 * of accounts.
			 */
			'resource_delete',
			'sentry_settings_update',
			'settings_update',
			'smtp_settings_update',
			'team_member_remove'
		]);
	});

	/*
	 * The other half of the gate: tools that are high only for some targets (`highWhen`). Named for the same
	 * reason, and each must offer the confirmation argument, or an agent could never complete the call the
	 * gate asks it to repeat.
	 */
	it('names every tool that is high-consequence for some targets, and each offers the confirmation', () => {
		const sometimes = mcpCatalogue.filter((t) => t.highWhen !== undefined);
		expect(sometimes.map((t) => t.tool).sort()).toEqual([
			/* On the Administrators bucket these decide who can sign in to the console (specs/080). */
			'federation_provider_create',
			'federation_provider_move',
			'federation_provider_update'
		]);
		for (const tool of sometimes) {
			expect(mayBeHigh(tool)).toBe(true);
		}
	});

	/*
	 * The third shape of the gate: high when the call sets particular arguments (`highWhenSets`). For a
	 * client, where it may send codes and how it proves itself; for a provider, whether the project trusts its
	 * assertions (specs/108). Every named argument must exist on the tool, or the gate would never fire.
	 */
	it('names every tool that is high-consequence for some arguments, each argument one the tool takes', () => {
		const sometimes = mcpCatalogue.filter((t) => t.highWhenSets !== undefined);
		expect(sometimes.map((t) => t.tool).sort()).toEqual([
			/* Who may open which path of an app behind a proxy, and which host the rules guard (specs/122). */
			'behind_proxy_app_update',
			/* Whether every sign-in to a new application must include a code (specs/127). */
			'client_create',
			'client_update',
			'federation_provider_create',
			'federation_provider_update',
			/* Whether a new API requires a sign-in with a code or a recent one (specs/130). */
			'resource_declare',
			/*
			 * Who checks an API's tokens, which scopes each of its tools needs at the proxy (specs/123), and how its people
			 * must have signed in (specs/130).
			 */
			'resource_update'
		]);
		for (const tool of sometimes) {
			expect(mayBeHigh(tool)).toBe(true);
			const properties = Object.keys(
				(tool.bodySchema as { properties?: Record<string, unknown> } | null)
					?.properties ?? {}
			);
			for (const arg of tool.highWhenSets ?? []) {
				expect(properties, `${tool.tool}.${arg}`).toContain(arg);
			}
		}
	});

	it('gives every write an audit action matching the audit table', () => {
		for (const tool of mcpCatalogue) {
			if (tool.method === 'GET') {
				expect(tool.action, tool.tool).toBeNull();
				expect(tool.consequence, tool.tool).toBe('read');
				continue;
			}
			expect(tool.action, tool.tool).not.toBeNull();
			expect(tool.consequence, tool.tool).not.toBe('read');

			// The action must be declared by the audit table for the SAME (method, path) — not merely
			// exist somewhere in it.
			const audited = auditedAdminRoutes.find((r) => r.action === tool.action);
			if (!audited) {
				throw new Error(`${tool.tool}: action not declared by the audit table`);
			}
			expect(key(audited), tool.tool).toBe(key(tool));
		}
	});

	it('has unique, well-formed tool names', () => {
		const names = mcpCatalogue.map((t) => t.tool);
		expect(new Set(names).size).toBe(names.length);
		for (const name of names) {
			expect(name, name).toMatch(/^[a-z]+(_[a-z]+)*$/);
		}
	});

	it('declares path params that match the path, and no others', () => {
		for (const tool of mcpCatalogue) {
			const inPath = [...tool.path.matchAll(/:([a-zA-Z]+)/g)].map((m) => m[1]);
			expect(tool.pathParams, tool.tool).toEqual(inPath);
		}
	});

	/*
	 * A tool takes one flat argument object, so two different things cannot share an argument name —
	 * one silently wins and the other is dropped.
	 *
	 * Not hypothetical. `federation_provider_create` posts to `/admin/api/projects/:id/federation` while
	 * its body carries the provider's own `id`, so the provider id vanished and every call failed
	 * validation. `pathArgs` renames the path parameter; this is what stops the next such route from
	 * shipping broken.
	 */
	it('gives every argument of a tool a distinct name', () => {
		for (const tool of mcpCatalogue) {
			const names = [
				...tool.pathParams.map((p) => pathArgName(tool, p)),
				...propertyNames(tool.querySchema),
				...propertyNames(tool.bodySchema)
			];
			const duplicates = names.filter((n, i) => names.indexOf(n) !== i);
			expect(
				duplicates,
				`${tool.tool}: these arguments collide, so one would be dropped — alias the path parameter with pathArgs`
			).toEqual([]);
		}
	});

	it('aliases only path params that actually collide', () => {
		for (const tool of mcpCatalogue) {
			for (const [param, alias] of Object.entries(tool.pathArgs ?? {})) {
				// An alias for a parameter the path does not declare is dead configuration.
				expect(
					tool.pathParams,
					`${tool.tool}: aliases unknown param`
				).toContain(param);
				const bodyProps = propertyNames(tool.bodySchema);
				expect(
					bodyProps,
					`${tool.tool}: aliases ${param} to ${alias} but nothing collides with it`
				).toContain(param);
			}
		}
	});

	/*
	 * A tool whose body is an open map gets an open input schema, so it must have no path parameters —
	 * otherwise an arbitrary key could collide with one and change which entity is addressed. Only
	 * `settings_update` is open today; this is what keeps that true.
	 */
	it('never opens the schema of a tool that has path parameters', () => {
		const open = mcpCatalogue.filter(
			(tool) => tool.bodySchema?.additionalProperties === true
		);

		for (const tool of open) {
			expect(
				tool.pathParams,
				`${tool.tool}: an open body schema plus path parameters would let a body key shadow a path segment`
			).toEqual([]);
		}

		/*
		 * Not vacuous. Openness used to be inferred from a body declaring no properties, so once the
		 * settings body described its keys this loop would have run over nothing while still passing.
		 */
		expect(open.map((tool) => tool.tool)).toContain('settings_update');
	});

	// FR-002's second sentence: the allow-list is only meaningful if no tool can be talked into
	// addressing an arbitrary route. Nothing may accept a path, method or body passthrough.
	it('offers no generic passthrough', () => {
		const forbidden = ['path', 'method', 'url', 'route', 'body', 'headers'];
		for (const tool of mcpCatalogue) {
			expect(tool.path.startsWith('/admin/api/'), tool.tool).toBe(true);
			// A literal declaration form, not a wildcard or a caller-supplied segment.
			expect(tool.path, tool.tool).not.toContain('*');

			const props = propertyNames(tool.bodySchema);
			for (const f of forbidden) {
				expect(props, `${tool.tool} accepts a ${f} field`).not.toContain(f);
			}
		}
	});

	it('summarises every tool, so an agent can choose without reading source', () => {
		for (const tool of mcpCatalogue) {
			expect(tool.summary.length, tool.tool).toBeGreaterThan(30);
		}
	});
});
