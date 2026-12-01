---
type: concept
title: 'The administrative MCP control plane'
tags: [architecture, contract, gotcha, config]
sources: [oauth-server-codebase]
created: 2026-08-24
updated: 2026-10-29
graph:
  node_type: concept
---

# The administrative MCP control plane

Since spec 100 the tools use the names a person reads in the console: a project (stored as a bucket,
`UserBucket`), a team (stored as an administrator group, `Group`) and a project's group of end users (stored
as a bucket group, `BucketGroup`). So the `bucket_*` tools are `project_*`, `bucket_user_*` `project_user_*`,
`bucket_group_*` `project_group_*`, `bucket_key_*` `project_key_*`, and `group_*` `team_*`; `client_*`,
`resource_*` and `federation_*` kept their names. The catalogue published 118 tools, 37 of them
high-consequence, until spec 102 added the plan tools: 123 then, 41 of them high-consequence ([[plans]]).
Later specs added reads and writes; after spec 116 added `keyring_status_get` (2026-10-29) the catalogue
published 135 tools, 44 of them declared high-consequence; spec 117 added the eight connected-service tools
(2026-11-02), two of them high (`connected_service_delete`, `connected_account_delete`): 143 tools, 46 high; spec 122 added the five `behind_proxy_app_*` tools (2026-11-05),
create and delete high and update high when it sets `rules` or `address`: 148 tools, 48 high. Spec 140 added the three passkey tools (2026-11-19): `project_user_passkey_list` and the two revocations, both high. That made 165 tools, 52 of them high. Before spec 099, `project_*` tools such as `project_create` and `project_bucket_assign`
administered the old Project entity, now called a retired project; where this page names them it says so.

An AI agent administers this instance over MCP at `POST /mcp`, as an OAuth 2.1 protected resource of
the very server it administers. The constitution requires it (Principle II) and requires it to have no
back door: every agent action must run the same management API, authorization and audit trail as a
human's.

A second kind of client can now reach this plane, and a second kind of MCP server can be protected by
the same machinery — both in [[mcp-server-authorization]], which also carries the allowlist that
decides which client identities may administer an instance.

That last requirement is the whole design. A tool does not call a service — it rebuilds the HTTP
request the console would have sent and hands it to the real admin routes in-process
(`lib/mcp/dispatch.ts`). There is no second implementation to keep in step, so a tool cannot skip
`assertRole` or `recordAdminAudit` by forgetting to call them: it never calls them at all.

## Mount the route plugins, never `adminApp`

`lib/mcp/dispatch.ts` composes `adminApiRoutes` (`lib/admin/routes.ts`), not `adminApp`. Measured:
importing `lib/admin/index.ts` takes **~86s** because it pulls `renderAdminShell` and with it React and
antd's CSS-in-JS; the ten route plugins take **~350ms**. Same route set either way — `adminApp` is
`adminApiRoutes` plus the HTML shell.

`lib/admin/routes.ts` exists for that split, and it is also what the parity guard compares against. Two
consequences worth knowing:

- Every route group owns its own `onError` with the `AdminError` → `{ error: 'admin_error', message }`
  mapping, so a composition inherits it. The `VALIDATION` → 422 arm belongs to no group, so
  `adminApiRoutes` carries it — a bare composition of the plugins answers a validation failure in
  Elysia's own shape instead.
- `GET /admin/api/me` used to be an inline route on `adminApp`, invisible to any composition. It moved
  to `lib/admin/me.ts` because the `whoami` tool needs it, and because the drift guard needs a complete
  route set.

## The catalogue is load-bearing

`lib/mcp/catalogue.ts` enumerates every published tool over the routes under `/admin/api/`, plus the
deliberate exclusions. It said "39 tools over 43 routes, plus four exclusions" until 2026-09-15, by
which point all three numbers were wrong — which is the same argument the paragraph below makes
against counting them in a test, and it applies here for the same reason. Same technique as
[[admin-audit-trail]]'s route table, for the same
reason: the tool-name union derives from the table, `action` is typed as `AuditAction` so a tool cannot
claim an audit action the audit table does not declare, and
`test/mcp/catalogue_drift.spec.ts` compares the table against the mounted routes in **both**
directions. A new admin route is published, named as an exclusion, or a test failure.

That two-way comparison is the guard, and it survives Principle V's admission rule as a completeness
test — see [[test-admission-rule]]. Two assertions sitting beside it in the same file do not: the
count of published tools and the count of exclusions name no set and no property, fire identically
on a legitimate addition and on a mistake, and are always repaired by editing the number. The intent
behind the exclusion count is real — growing that list should be a deliberate act — but a count is
the wrong instrument, and *for every excluded operation, a recorded reason* states the same thing
and fails informatively. That one file holds both kinds is why classification runs per test case
rather than per spec file.

It imports schema modules and never route modules — a route module reaches the adapters and from there
`lib/adapters/mongodb/db.ts`, which connects at import time.

Tool input schemas *are* the TypeBox objects the routes validate against, so the schema an agent reads
cannot drift from the schema the route enforces. That decided against Zod, the SDK's documented default.
`settings_update` is the one exception, for the reason the trap below gives: its route validates against
nothing, so its published schema is derived from the same catalog the handler enforces.

## Six traps this cost us

**One flat argument object cannot hold two things called `id`.** A tool takes a single flat object, so
`federation_provider_create` — `POST /admin/api/projects/:id/federation`, whose body carries the
*provider's* own `id` — silently dropped the provider id and failed every call. Path parameters can now
be aliased (`pathArgs`, the project is `projectId` there, `bucketId` until spec 100;
`lib/mcp/catalogue.ts:1413`), and the drift guard refuses any tool whose final argument names collide.

**A closed input schema breaks an open-map body.** `UpdateSettingsBody` is
`t.Record(t.String(), t.Unknown())`, validated per key by the handler against the catalog. With
`additionalProperties: false` applied uniformly, every settings key was refused as an additional
property and `settings_update` never reached its own confirmation gate. Openness is now inherited from
the route's body, and a tool with path parameters is never opened — an arbitrary body key could
otherwise shadow a path segment.

**An open map that describes nothing makes every client guess — and guess wrongly.** The fix above left
`settings_update` publishing an open object with no properties at all, so an agent was told nothing
about any setting and a client with no type to check a value against sent the text it was handed:
`par.enabled: true` arrived as `"true"`, `scopes` as one string, and the route correctly refused both.
Two unrelated clients did it, and no caller-side encoding avoids it — only object values keep their
types, and the route wants flat dotted keys. `PublishedSettingsBody` now types every key from
SETTINGS_CATALOG. Three things about it are load-bearing. It is a *second* schema, making
`settings_update` the one tool whose published schema is not the object its route validates against —
admissible only because that route validates nothing and the catalog is the single authority both read.
It is built from `t.Unknown` so it describes without enforcing: a validating constructor puts Elysia in
front of the handler, which coerces (`richAuthorizationRequests.types: []` became `{}`, matched what was
in force, and a 422 became a silent 200) and strips undeclared keys, which is how an unknown setting
stops being distinguishable from a refused one. And the object stays open, or a setting retired between
releases becomes a rejected argument with nothing naming it. Openness is now read from the body's own
`additionalProperties` rather than inferred from its having no properties — that inference is what tied
"open" to "says nothing". Fixed 2026-09-14; `test/mcp/settings_schema.spec.ts` holds all three halves.

**Elysia consumes the request body before the handler runs.** The SDK cannot read the stream a second
time, so every exchange — `initialize` included — answered an opaque JSON-RPC `-32603`. The SDK provides
`parsedBody` for exactly this; `lib/mcp/index.ts` passes Elysia's parsed value. Isolating the SDK
handler from the Elysia route is what located it.

**Elysia's `t` is not TypeBox, and publishing the difference is visible.** `t.Integer()` is a *decoder*,
not an integer: `elysia/dist/type-system/index.js:96` renders it as
`anyOf: [{ type: 'string', format: 'integer', default: 0 }, { type: 'integer' }]` so a form field arriving
as `"587"` still validates. Harmless inside Elysia, whose registry declares that format — but the same
object is the tool's published input schema (`lib/mcp/server.ts:230`), where Ajv compiles it and logs
`unknown format "integer" ignored in schema at path "#/properties/port/anyOf/0"` twice at every boot, and
where an agent reads a `default: 0` the field does not have. `smtp_settings_update` was the only offender.
Fixed at the source rather than translated at the boundary: `lib/admin/settings/smtp/schema.ts:26` declares
`t.Number({ multipleOf: 1 })`, plain JSON Schema meaning the same thing (TypeBox's real `Type.Integer` is
not reachable through Elysia's `t`). The console then has to send a number — antd's `<Input type="number">`
submits a *string*, and leaning on the coercion was what hid that; it is an `InputNumber` now
(`lib/admin/ui/pages/Settings.tsx:193`). `test/mcp/schema_bridge.spec.ts:108` walks every published schema
for a coercion format, so the next `t.Integer()` in an admin body fails a test instead of logging at boot.

**`resolveAdmin` must import the model graph lazily.** Teaching it a second credential type meant
reaching `AccessToken`, and `lib/models/` has an import cycle that dies cold — see
[[model-graph-import-order]]. A static import put that cycle in the chain of all ten admin route
groups and took the whole admin suite down. The import inside the derive is deliberate.

The refusal it wraps is narrow on purpose. The bearer arm answers one `admin: null` for every
*authorization* cause, so a caller cannot probe which check failed — but a bare `catch` also turned a
storage outage into "not authenticated", sending an operator to debug a credential while the database was
down, and the cookie arm beside it would have answered 500 for the same fault. Only `McpUnauthorized` is
a refusal; anything else is rethrown, so both credential types report an outage identically. A DPoP nonce
challenge is among the rethrown: it is a protocol step telling the caller to retry with a nonce, and
flattening it leaves a compliant client nowhere to go.

## Authorization is the audience boundary

A token reaches `/mcp` only if this server minted it for `MCP_RESOURCE` (`${ISSUER}/mcp`). The converse
already held before the feature existed: `lib/actions/userinfo.ts` refuses any token carrying an
audience at all. So the separation holds both ways, and only one half needed writing.

Two things make it work at all, and neither is obvious:

- `lib/addon/resources.ts` ships `getResourceServerInfo` as a `mustChange` stub that **throws**, while
  `resourceIndicators.enabled` defaults true. Without a built-in answer for `MCP_RESOURCE`, no
  audience-bound token could ever be minted. It now answers for this server's own resource and delegates
  everything else.
- `lib/admin/auth/resolveBucket.ts` routes a client to the administrators' project only if it is the
  reserved console client or a client whose stored `bucketId` is that project (until spec 099: one in a
  retired project whose bucket was the administrators' project). A dynamically
  registered client falls through to `redfox` and **cannot authenticate an administrator at all** — so
  the agent client is seeded (`admin-mcp`, public, PKCE) rather than obtained by DCR. A documented
  deviation from the MCP authorization spec's preference, and the reason a DCR-only MCP client cannot
  use this surface.

RFC 9728 metadata is **path-aware**: a resource at `/mcp` publishes at
`/.well-known/oauth-protected-resource/mcp`, not the bare well-known root, and includes
`dpop_signing_alg_values_supported` when `dpop.enabled` is on.

**The token is accepted only through `/mcp`** (since 2026-09-28). The bearer arm of `resolveAdmin`
answers only for a request `dispatchTool` built and marked (`lib/mcp/channel.ts`, a `WeakMap<Request, DispatchedProof>`
nothing arriving from the network can be in, also carrying any DPoP key thumbprint verified at `/mcp`
so tool re-dispatches work with DPoP-bound tokens). Before, it answered on the publicly mounted `/admin/api/*`
as well, and everything below — the withheld operations, the confirmation — lives in the transport, so
the same token sent straight to the REST routes deleted a project (the old Project entity, a retired
project since spec 099), permitted another client identity
and deleted a signing key with no confirmation. It gained the agent nothing its administrator lacked,
but it made every agent-specific restriction advisory. `test/mcp/public_admin_api.spec.ts` is the
attack. The DPoP verb collapse in `resolveAdmin` now applies only to dispatched requests, which is
where it was always meant to.

## What agents may not do

Deleting a project (and destroying one scheduled for deletion) or a **team** is withheld — not
confirmation-gated, absent. These are the operations that destroy a container with nothing left
afterwards to inspect; a team joined them when ownership moved to teams ([[team-ownership]]), and for a
sharper version of the same reason — destroying one takes with it the only thing that granted anyone
access to what it held. Deleting the old Project entity (a retired project) was withheld for the same
reason until spec 099 removed it; the table now holds twelve `withheld` entries — spec 109 added the four writes of
applications in the administrators' project, whose reads are published ([[administrators-applications]])
(`lib/mcp/catalogue.ts:1861-2026`).
Widening the retired projects' administrator role deliberately did not widen this list. They are not
registered as refusing tools either, because a registered tool appears in `tools/list` however it
behaves; the server's `instructions` carry the explanation, read from the exclusion table so the two
cannot disagree.

**Refusing one by name happens in the transport, and for a while did not happen at all.**
`withheldOutcome` (`lib/mcp/result.ts`) turns a name into the exclusion's own reason, and the call
that was supposed to deliver it sat inside the tool registration loop in `lib/mcp/server.ts` — where
it can only run for a name that *is* registered, which an excluded operation never is. The SDK
resolves `tools/call` against its registry and throws `Tool <name> not found` before any callback
runs, so every guessed name got the bare not-found and the whole `guesses` map was unreachable. The
check now also runs in `absentToolRefusal` (`lib/mcp/index.ts`), before the request reaches the SDK
and after the credential resolves, answering a JSON-RPC *result* carrying a failed tool call rather
than a JSON-RPC error — the shape every other refusal here takes. It matches only a single
`tools/call` object carrying an id; a batch or an unrecognised shape falls through, so the transport
keeps one implementation of JSON-RPC rather than two. A genuine typo still gets the SDK's not-found,
which is the point of matching narrowly: a mistake must not be dressed up as a policy decision.

The table distinguishes two kinds of absence, and the distinction is what makes that claim true.
`withheld` entries are operations an agent could perform and an operator has decided it may not;
`inapplicable` ones have no meaning for an agent at all — there is no browser session to end, nobody to
authorize first-run setup, and no agent principal to accept a team invitation as, since acceptance is
a person following a link in their own mail. "Verify my address" (spec 078) is inapplicable for the same
reason: only the mailbox holder can complete it. So is "Try sign-in" (spec 088), start and result both: it is a
person signing in at an upstream provider in a browser, and its result is bound to the console session that
started it ([[federation-try-signin]]). Only the `withheld` ones reach the instructions, and they reach them by
being filtered out of the table rather than named a second time. Naming them literally is the bug this
replaced: the list read `['project_delete', 'bucket_delete']` (the retired-project deletion and the
bucket deletion, by their names then) directly beneath a comment claiming it could not disagree with the
table, so a third withholding would have been refused correctly when guessed and silently missing from
the announcement that exists so an agent need not guess. That third withholding has since arrived —
`group_delete`, a team's deletion — and cost only a table row, which is the arrangement working as
intended. Since spec 100 the guessed names are `project_delete`, `project_purge` and `team_delete`
(`excludedOperationFor`, `lib/mcp/catalogue.ts:2045-2054`).

The other high-consequence operations — 41 tools since spec 102 — take two calls: describe, then confirm. How the count
got there, in the names the tools had at the time (spec 100 renamed `bucket_*` to `project_*` and `group_*`
to `team_*` without changing the count; a `project_*` tool before spec 099 is a retired-project tool): 37
since spec 087 added `bucket_key_revoke` (now `project_key_revoke`), `jwks_rotate` and `jwks_revoke`, still
37 after spec 088, whose new writes are ordinary, 38 since spec 090 added `bucket_restore` (now
`project_restore`), while scheduling a project's deletion and `POST /admin/api/projects/:id/purge` stay
withheld ([[project-soft-delete]]), 40 since spec 089 added `bucket_user_bulk_deactivate` and
`bucket_user_bulk_delete` (now `project_user_bulk_*`, [[end-user-support]]), 39 since spec 098 removed the
retired-project tool `project_bucket_clear` with its route, and 37 since spec 099 removed the
retired-project tools `project_bucket_assign` and `project_owner_change`, and 41 since spec 102 added
`plan_create`, `plan_update`, `plan_delete` and `project_plan_set` ([[plans]]) (spec 085 made
`project_bucket_assign` and `project_bucket_clear` high; spec 083 had added `admin_sign_out` and
`admin_totp_clear`; spec 082 had added `bucket_user_email_change`, now `project_user_email_change`; spec
075 `bucket_owner_change`, today's `project_owner_change`, and the retired-project `project_owner_change`,
the first tools whose body names a team — `groupId` then, `teamId` since spec 100). The confirmation binds
five ways — tool, target, arguments hash, administrator, agent — and each is a real case. Arguments,
because a target-only binding would miss a password reset confirmed for one value and submitted with
another. Administrator separately from agent, because one operator's confirmation must not be spendable
by another working through the same agent. The record is deleted *before* the bindings are compared, so
a token presented for the wrong operation is consumed rather than left to probe with.

**A route's own preview reaches the agent** (since spec 075). Some routes refuse without `confirm: true`
and answer 409 with what the second call would do: an address change's clients, a move's applications and
APIs (its retired projects, until spec 099). The
gate's consequence report reads no entity state, so it cannot supply that list. `toOutcome` used to reduce
every 409 to `conflict: the operation was refused`, so no agent ever saw a preview. It now carries a
`confirmationRequired` body whole as `preview` (`lib/mcp/result.ts:79`). Because `confirm` is one of the
bound arguments, the preview and the change are confirmed separately.

Since spec 083 an `ordinary` tool answers this way too: `project_update` (`bucket_update` until spec 100)
previews a change that tightens a project's sign-in (passwords off, verification or an authenticator
required, sign-up opened on a project served at the root) with counted `consequences` and an `expect`, and applies it only when repeated with
`confirm: true` and that `expect`. It stays ordinary because the route's own confirmation is the whole
protection; the token gate would add a third call and nothing else ([[project-sign-in-policy]]). The
conflict message names `expect` for that reason.

Since spec 084, `project_group_assign_connection` (`bucket_group_assign_connection` until spec 100) answers
with a route preview as well: which members the
directory does not manage. It is high-consequence, so the agent sees the preview on the unconfirmed call and
then goes through the token gate. A confirmed call refused for foreign members passes on only the message and
`blockers`, under the generic rule. Two read tools came with it: `federation_provider_get` (one provider, with
its callback, logout signals, bound connection and linked count) and `provisioning_hold_get` (the removals a
held connection refused).

From spec 085 until spec 099, changing a retired project's bucket answered with a route preview too
(clearing it did as well, until spec 098 removed it), with the read tool `bucket_resource_list` beside it.
Spec 099 removed both with the old Project entity, together with the retired-project tools `project_list`,
`project_get`, `project_create`, `project_update`, `project_owner_change` and the withheld retired-project
deletion. Those names came back in spec 100 for different tools — the renamed bucket tools — so a
`project_*` tool name met in anything written before spec 099 means the retired project. `client_*` and
`resource_*` kept their names; their `id` argument is now the project, because applications and APIs live
under `/admin/api/projects/:id/clients` and `/admin/api/projects/:id/resources`
([[project-is-the-only-container]]).

Spec 088 added four tools and two exclusions:

- `provisioning_credential_retire` ends a SCIM connection's overlapping previous secret or static token now. It
  is **ordinary**, like revoke, because it only removes access ([[scim-credential-overlap]]).
  `provisioning_credential_issue` stays high and gained `overlap` and `lifetimeDays`; its summary no longer says
  the previous credential is revoked at once.
- `federation_provider_move` moves a provider one place in its project's sign-in order. It is ordinary, and high
  on the administrators' project through `highWhen: onConsoleBucket` like its two siblings
  (`lib/mcp/catalogue.ts:1455`; [[console-federation]]).
- Two reads: `provisioning_hold_list` (held connections across the projects the caller sees) and
  `provisioning_directory_list` (Entra's, Okta's and a generic directory's field names, recommended credential
  and pitfalls). The second is published for the reason `federation_catalogue_list` is: an agent cannot derive
  those facts, and without them it would configure a directory wrongly ([[scim-provisioning]]).
- Try sign-in's start and result are excluded as `inapplicable` (above).

**A third gate shape, `highWhenSets` (2026-10-20).** `client_update` is ordinary, but high when the call sets
`redirectUris`, `grantTypes` or `tokenEndpointAuthMethod` (`lib/mcp/catalogue.ts`, `isHighCall`). An agent
following injected instructions could otherwise add an address of its own to a live application's redirect URIs
in one ordinary call and receive its people's codes. The confirmation binds the exact arguments, so a token for
one redirect list cannot be spent on another. Data, not a predicate, like `highWhen`; the drift guard checks
every named argument exists on the tool. `behind_proxy_app_update` (specs/122) uses it too: high when it sets
`rules` or `address`, which decide who reaches an app behind a proxy and which host its rules guard.

Neither identity may fall back to a placeholder, and both once did. `principalId` defaulted to `''` when
`whoami` failed and `viaClientId` to `''` when `authInfo` carried no client — either turns that binding
into a wildcard, so two callers whose id could not be read would match each other's confirmations. A
binding that degrades to "matches anything" is worse than no binding, because it still looks enforced.
Both now refuse the call. Both facts also come from a **single** `whoami` dispatch: as two, a role
revoked between them would pass the role check and then bind a confirmation the perform step must
refuse.

The describe step writes no audit entry, which follows from what an entry means here (see
[[admin-audit-trail]]): it attests that an authorized actor reached the point of applying a change.

## The capability set does not vary

`FR-006` originally said to hide operations whose capability is switched off. That described behaviour
the console does not have. `/admin` is an `alwaysAvailablePrefixes` entry in
`lib/consts/route_classification.ts`, and that table's own comment names the deciding case: a federation
provider must stay deletable by a deployment that has just switched federation off. The console applies
the same policy in its forms rather than mirroring flags client-side, because that would restate a
server rule in a second place.

So the published set is one per release, identical on every instance, and
`test/mcp/capability_invariance.spec.ts` asserts no tool module reads `ApplicationConfig`. The surface's
own `mcp.enabled` switch is different in kind: with it off, `featureGate` answers exactly as for a path
the server does not serve, and there is no set to vary.

## Agent onboarding, pre-submit inspection, and blocked-attempt diagnostics

Since 2026-11-30 `/admin/agent-access` is open to every signed-in administrator (matching `/admin/usage`
and rendering super-admin controls only when `can.instance` holds):

- **`GET /admin/api/mcp/connect`** (`lib/admin/mcp-clients/routes.ts`) returns live effective readiness
  (`mcpEnabled`, `clientDocumentsEnabled`), the canonical `${ISSUER}/mcp` endpoint, `admin-mcp`, and
  whether `consolePasskeyRequired` is active and satisfied by the caller's working passkeys — never
  exposing the allowlist or blocked attempts. Classified `inapplicable` in `lib/mcp/catalogue.ts`.
- **One-place activation** on `lib/admin/ui/pages/McpClients.tsx` enables `mcp.enabled` and/or
  `clientIdMetadataDocument.enabled` directly through the existing audited `PUT /admin/api/settings`.
- **Known agent presets & pre-submit inspection**: static verified presets and host snippets live in
  import-free `lib/consts/mcp_agent_presets.ts`; super-admin `POST /admin/api/mcp/clients/inspect`
  (non-mutating POST in `excludedAdminRoutes`, `withheld` from agents) runs the same live metadata fetch
  and loopback check as `POST /admin/api/mcp/clients` so the console shows `LOOPBACK_ACKNOWLEDGEMENT`
  inline with an explicit checkbox while keeping the server's `409` interlock intact.
- **Recent blocked attempts** (`STORE_AREAS.mcpBlockedAttempts` across Memory, MongoDB and PostgreSQL;
  24h TTL, 50-entry cap, deduplicated by SHA-256 of `(reason, clientId)`): recorded fire-and-forget via
  `noteBlockedMcpAttempt` (`lib/mcp/blocked_attempts.ts`) at six refusal sites (`lib/addon/resources.ts`,
  `lib/mcp/principal.ts`, `lib/actions/authorization/check_client.ts`,
  `lib/actions/authorization/check_redirect_uri.ts`, and `lib/actions/grants/authorization_code.ts` +
  `refresh_token.ts`) with zero change to external caller responses. Read only by super administrators
  via `GET /admin/api/mcp/blocked-attempts` (`withheld` from agents), offering a one-click **Permit…**
  shortcut only for unpermitted valid HTTPS Client ID Metadata Document URLs.

## Agent onboarding, pre-submit inspection, and blocked-attempt diagnostics

Since 2026-11-30, `/admin/agent-access` is available to every signed-in administrator (matching
`/admin/usage`), scoped by `can.instance`. Any administrator reads `GET /admin/api/mcp/connect` for the
canonical `${ISSUER}/mcp` endpoint, live readiness of `mcp.enabled`, `clientIdMetadataDocument.enabled` and
`consolePasskeyRequired`, whether they hold a working passkey, and copyable host snippets from
`lib/consts/mcp_agent_presets.ts` — with zero exposure of the allowlist or blocked attempts. The route is
excluded from the MCP catalogue as `inapplicable`.

Super administrators additionally get one-place activation on `/admin/agent-access` (writing through the
existing audited `PUT /admin/api/settings`), known-agent presets (`MCP_PERMIT_PRESETS`), read-only
pre-submit inspection at `POST /admin/api/mcp/clients/inspect` (withheld from MCP, excluded from audit
writes because it mutates nothing; preserves the `409` loopback interlock on `POST /admin/api/mcp/clients`),
and `GET /admin/api/mcp/blocked-attempts` (withheld from MCP). Refused administrative-MCP attempts are
recorded fire-and-forget into `STORE_AREAS.mcpBlockedAttempts` (24-hour TTL, max 50 distinct `(reason,
clientId)` entries, sanitized and never storing tokens or redirect URIs) across six refusal sites
(`lib/addon/resources.ts`, `lib/mcp/principal.ts`, `lib/actions/authorization/check_client.ts`,
`lib/actions/authorization/check_redirect_uri.ts`, and `lib/actions/grants/authorization_code.ts` +
`refresh_token.ts`), without changing any external HTTP refusal response.

## Related

- [[admin-audit-trail]] — what an entry means, why audit-first, and the route table this catalogue copies.
- [[admin-plane-error-shape]] — the `{ error, message }` shape the dispatcher inherits.
- [[model-graph-import-order]] — the cycle that forces the lazy import in `resolveAdmin`.
- [[feature-flag-gating]] — how `mcp.enabled` makes a disabled endpoint indistinguishable from an absent one.
- [[upstream-federation]] — the provider secrets the project routes were leaking until this feature's secrecy sweep found it.
- [[pkce-verifier-length]] — the token-endpoint bound that stopped a real MCP client signing in, and surfaced here as this page's own opaque 401.
- [[loopback-redirect-port-matching]] — why this client's ephemeral callback port was refused before consent.
- [[first-consent-grant-id]] — why approving consent for this client answered 401 until the grantId was resolved with tryFind.
- [[team-ownership]] — the ownership model the team tools administer, and why a team's deletion (`group_delete` until spec 100, guessed as `team_delete` now) joined the withheld list rather than the confirmation-gated one.
