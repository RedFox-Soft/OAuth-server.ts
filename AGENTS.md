# OAuth-server.ts — Agent Guide

This file holds the rules. The reasons, the history and the traps behind them live in the wiki at
`wiki/` — each rule below names the page to read **before changing** that area.

## What this project is

A standards-compliant OAuth 2.1 / OpenID Connect authorization server written in TypeScript, running on [Bun](https://bun.sh/) + [Elysia](https://elysiajs.com/). Downstream apps import the `elysia` app and mount it; there is no init step — importing is what boots it.

It is three surfaces on one core, and knowing which one you are in matters more than anything else in this file:

1. **The protocol surface** — the OAuth/OIDC endpoints. Implemented: Authorization Code + PKCE, Client Credentials, Refresh Token, Device Flow, CIBA, PAR (RFC 9126), DPoP (RFC 9449), Resource Indicators (RFC 8707), token introspection/revocation, dynamic client registration, OIDC Core 1.0.
2. **The administrative control plane** (`lib/admin/`) — a management API and a server-rendered console for projects (stored as buckets) and the OAuth clients and APIs they hold, administrators, end-users, upstream federation providers, settings, SMTP, signing keys and an immutable audit trail. Reachable at `/admin`, authenticated by an OIDC flow against this server's own issuer.
3. **The MCP control plane** (`lib/mcp/`) — the same management API, served to an AI agent at `POST /mcp` as an OAuth 2.1 protected resource. Off by default (`mcp.enabled`).

A fourth thing follows from the first: the server is also an authorization server **for other people's MCP servers**. An administrator declares a third-party MCP server as a protected resource of a bucket (`lib/resources/`, `lib/admin/resources/`) and this server mints audience-bound tokens for it — data, not code, so no source change and no restart. See `wiki/concepts/mcp-server-authorization.md`.

The third exists because the constitution requires an agent to be able to do what a human operator can, with no privileged back door. It is built as a _consumer_ of the second: a tool rebuilds the HTTP request the console would have sent and dispatches it into the real admin routes in-process, so the permission checks, validation, invariants and audit write are the console's own code rather than a copy kept in step by review. If you are adding an administrative operation, add it to the admin routes; the parity guard will then tell you to publish it, exclude it, or explain yourself.

---

## Runtime & toolchain

| Tool       | Version | Purpose                                                                                                                            |
| ---------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Bun        | 1.5+    | Runtime, package manager, test runner, bundler, linter (`bunfig.toml`), formatter (tabs, single quotes, no trailing commas), types |
| TypeScript | 7.x     | Strict mode; `paths` aliases `lib/` and `test/` (`bun check`; `website/` stays on 6.x for `@astrojs/check`)                        |
| Elysia     | 1.4.x   | HTTP framework                                                                                                                     |

---

## Common commands

```sh
bun start               # start server (port 3000)
bun test                # run all tests
bun run format          # bun fmt (CI runs `bun fmt --check`)
bun run lint            # bun lint --no-script --fix (CI runs `bun lint --no-script` and fails on any error)
bun run typecheck       # bun check — bun test strips types without checking them
bun run build           # bundle React login client → public/
bun run watch           # watch-mode bundle for loginClient.tsx
bun run db:setup        # provision MongoDB (idempotent)
bun run db:setup:pg     # provision PostgreSQL (idempotent; --check reports only)
bun run db:migrate      # apply declared schema migrations (--plan to gate a deploy)
```

`bun test` never touches a real database: it runs on the in-memory adapter, and the verification
scripts under `database/` are scripts, not specs, precisely so the default run cannot reach them.

---

## Environment variables

| Variable        | Required       | Description                                                |
| --------------- | -------------- | ---------------------------------------------------------- |
| `ISSUER`        | yes            | Canonical server URL (e.g. `https://auth.example.com`)     |
| `MONGODB_URI`   | one of the two | MongoDB connection string — and what selects MongoDB       |
| `DATABASE_NAME` | with MongoDB   | MongoDB database name                                      |
| `POSTGRES_URL`  | one of the two | PostgreSQL connection string — and what selects PostgreSQL |
| `KEYRING`       | recommended    | Instance keyring that seals stored secrets (or a file)     |
| `KEYRING_FILE`  | optional       | Keyring file path (default `keyring/foxauth.keyring`)      |
| `NODE_ENV`      | test only      | Set to `test` to use in-memory adapter                     |

- **Exactly one connection string may be set**; both is refused at startup, neither selects the
  in-memory adapter (`lib/adapters/selectBackend.ts`). Bun loads `.env` and `.env.local` on its own, so
  a script that must run hermetically deletes all three datastore variables. The test suite loads
  `.env.test`. → `wiki/concepts/postgresql-backend.md`
- **Signing keys are not an environment variable.** They live in `bucketKeys`, provisioned by
  `db:setup`/`db:setup:pg` (and created at boot on an empty store). → `wiki/concepts/signing-keys.md`
- **The keyring is a deployment secret, not a feature switch.** `KEYRING` or the keyring file seals every
  secret the server reads back; never stored in the database, generated by first-run setup only into a
  directory that already exists. → `wiki/concepts/secrets-encryption-at-rest.md`
- **Nothing is seeded at boot.** The console's records come from the provisioning scripts, which must be
  re-run after an upgrade; seeded values are declared once in `lib/consts/admin_seed.ts`.
  → `wiki/concepts/admin-provisioning.md`

---

## Architecture

```
lib/
  index.ts              ← library entry: exports elysia, errors, eventBus, interactionPolicy
  actions/              ← per-endpoint request handlers (operate on `oidc`, the OIDCContext)
    authorization/      ← authorization endpoint pipeline (validate → interact → respond)
    grants/             ← grant type handlers (auth_code, refresh_token, device, ciba)
  models/               ← AccessToken, RefreshToken, IdToken, Grant, Session, …
    client/             ← validate, register, projection, types, checks, secret, sector, keys, schema
  addon/                ← overridable behaviour functions; index.ts is the single import seam
  helpers/              ← JWT, crypto, claims, validation utilities; errors.ts
  plugins/              ← Elysia plugins: noCache, noQueryDup, auth, feature gate, rate limit, …
  response_modes/       ← query, fragment, form_post, JWT response modes
  adapters/             ← mongodb/, postgres/, memory/ behind one contract; selectBackend.ts chooses
  migrations/           ← schema-migration state, runner, lease, startup gate (both backends)
  configs/              ← application.ts (ApplicationConfig), clientBase.ts, keys, algorithm lists
  consts/               ← import-free declarations: storage inventory, migrations, client attributes, …
  interactions/         ← login/consent/registration UI endpoints (React + Ant Design)
  shared/               ← session, the shared onError, token auth, client notifications, resource validation
  resources/            ← declared protected resources: canonical form, matching, descriptors
  end_users/            ← the end-user service (every change to an end user), canSignIn, ending access
  connected_services/   ← connected services and accounts: connect flow, revocation, cascades, token exchange, refresh, keep-alive
  client_metadata_document/ ← a client_id that is a URL: form rules, SSRF-bounded fetch, cache
  admin/                ← the administrative control plane
    routes.ts           ← THE admin API route set; mounted by the console and by lib/mcp/dispatch.ts
    auth/rbac.ts        ← session cookie OR an MCP-audience bearer token → one AdminContext
    audit/              ← append-only trail; written before the mutation, inside the handler
    bucket-groups/      ← routes over a bucket's groups of end users (the service is lib/bucket_groups/)
    super_admins.ts     ← the instance privilege: membership of Super administrators, its only writer
  mcp/                  ← catalogue.ts (published tools), dispatch.ts, confirm.ts (two-call gate)
  provisioning/         ← SCIM provisioning connections: service, the synthesized client, token policy
  scim/                 ← the SCIM 2.0 surface: principal, filter, patch, resource mapping, own errors and limiter
  bucket_groups/        ← every change to a bucket group (admin and SCIM), and the `groups` claim
  error_store/          ← the one place a fault becomes a record (capture.ts is the choke point)
  sentry/               ← optional outbound reporting; registers NO Elysia hook
  telemetry/            ← the daily anonymous usage report to FoxTrust (claim, counters, report, send)
  address_lookup/       ← owner and location of activity addresses: instance key, registration, batch, status
database/               ← provisioning (mongodb.ts, postgres.ts), migrate.ts, real-DB verify scripts
test/                   ← test_helper.ts bootstrap; one dir per feature with *.config.ts + *.spec.ts
```

### Rules by area

Each rule is the part that is easy to break. Read the named page before changing the area.

- **Action pipeline** — handlers take `OIDCContext` directly as `oidc` and **return** their response;
  there is no `{ oidc }` wrapper anywhere. Every extension function, interaction-policy check and
  request-scoped event receives the context itself, first. → `entities/addon-registry.md`,
  `entities/event-bus.md`
- **Errors** — throw an `OIDCProviderError` subclass (`lib/helpers/errors.ts`); one shared `onError`
  (`lib/shared/authorization_error_handler.ts`) formats every one. An error that ends an authorization
  request — at `/auth` or after an interaction's stored request is restored — is delivered to the
  client by `lib/shared/authorization_error_delivery.ts`, never by hand.
  → `admin-plane-error-shape.md`, `interaction-error-delivery.md`
- **Configuration** — every setting lives on exactly one of three surfaces: `ApplicationConfig`
  (flat dotted keys, applied to the running process on save), `ClientDefaults` (camelCase only), or
  `lib/addon/*` (behaviour). Import `configuration` from `lib/configs/application.ts`, never off the
  provider. A module that caches something derived from a setting registers an invalidator with
  `onSettingsApplied`. → `feature-flag-gating.md`, `settings-console-descriptor.md`
- **Behaviour functions** — import the accessor from `lib/addon/index.ts`, never the implementation;
  override through `addons.override`. An empty addon body is an extension seam, not dead code.
  → `entities/addon-registry.md`, `override-seams-vs-dead-code.md`
- **Storage** — all persistence goes through the adapter contract; declare every area in
  `lib/consts/storage_inventory.ts` and every intended backend difference in
  `lib/consts/storage_divergences.ts`. Importing `lib/adapters/postgres/` opens no connection, and a
  jsonb column is written as an object, never `JSON.stringify(...)`. A secret the server must read back is
  declared in `lib/consts/sealed_fields.ts` and sealed by the store decorators, never stored plaintext; a
  secret-looking field that is not is declared plaintext there with its reason. A connected account is deliberately not account-owned (a lock keeps it), so
  a path that deletes a person, a service or a project removes its connected accounts by hand; a person's activity
  is unowned for the same reason, and deleting the person or destroying the project removes it by hand. An upstream token
  leaves only through `upstream_exchange.ts` and is renewed only through `refresh.ts`'s lease, never by a direct
  refresh, and a jsonb key list is bound with `handle.array(keys, 'text')`, never `${keys}::text[]`. An agent's
  connect link acts only for the person the agent's token named, after that person's own recent sign-in, and a
  consent a link's connect gives travels in its `ConnectState`, never read back from the link. A sign-in keeps a
  provider's tokens only for a provider linked to a service by the same client id, only at leg three, sealed in the
  handoff, and never forces the provider's consent screen.
  → `postgresql-backend.md`, `mongodb-test-fidelity.md`, `secrets-encryption-at-rest.md`, `connected-services.md`
- **Schema migrations** — declared in `lib/consts/migrations.ts`, applied by `bun run db:migrate`;
  startup refuses a database that is behind, ahead or diverged, and never migrates it itself. A
  migration must be safe to apply twice. → `postgresql-backend.md`
- **Persisted models** — only the keys a model's TypeBox schema declares are stored; add the field to
  the schema. Read model fields through `.payload`. Use `tryFind` where absence is handled and `find`
  where it is not. → `token-payload-access-contract.md`
- **Offline refresh lifecycles** — `offline_access` grants slide `grant.payload.exp` on both rotating and
  non-rotating refreshes up to `grantAbsoluteCap`, governed by leaf `refreshLifetimePolicy()` (`lib/configs/liveTime.ts`,
  updated synchronously with `ApplicationConfig`) and `lib/shared/refresh_lifetime.ts` (`isBrowserSpaCapped`,
  `isPermittedAdminMcpAgent`, `nextSlidingGrantExpiry`). Hint lifetimes onto `RefreshToken` via its transient
  `adminMcpExempt` and `grantAbsoluteCap` fields rather than bypassing `ttl.RefreshToken`. Keep `revokeReused`
  destroying the token before `revoke(grantId)` and the post-save consumed-token fence (`revokeGrantTokensOnly`)
  intact so concurrent refresh reuse leaves zero usable tokens. For CIMD URL clients, `readCachedDocument` /
  `evictCachedDocument` (`lib/client_metadata_document/cache.ts`) honors positive `s-maxage` when `max-age=0`,
  serves stale cache only on transient outages within bounded `stale-if-error`, and evicts on authoritative `4xx`/validation
  errors. → `refresh-token-chain-bound.md`, `mcp-server-authorization.md`
- **Signing keys** — an addressable bucket signs with keys of its own: sign, verify and decrypt through
  `keysFor(bucket)` (`lib/keys/issuer_keys.ts`) with the issuing bucket, never the root `keystore`
  directly. `lib/configs/keystore.ts` holds the root set and stays a leaf module.
  → `signing-keys.md`, `per-issuer-isolation.md`, `model-graph-import-order.md`
- **Clients** — a client is a validated plain object read from `adapter('Client')` on every
  resolution; there is no boot-time `clients` option. A URL `client_id` may resolve to a metadata
  document, and that branch must stay after the adapter read. Registration attributes are declared once,
  in `lib/consts/client_attributes.ts`, and kept flat. A resolved client is frozen data: use the functions
  in `lib/models/client.ts`, read key material through `clientKeys(client)`, write only through
  `registerClient`, and in a test change the stored record (`changeClient`), never the object. A client
  belongs to the bucket in its server-only `bucketId` for life, and carries its own `corsOrigins`; neither
  is ever recognised metadata. In the console an application is edited only on its own page, and a
  "situation" is a console preset, never an API field. An application's requirement of a code is an operator base key
  (`signIn.requireCode`), kept across a registration PUT and enforced at every grant for a person through
  `codeRequiredAndMissing`, never only at the sign-in; its requirement of a passkey (`signIn.requirePasskey`) the same,
  through `passkeyRequiredAndMissing`, checked first. → `client-identity-from-database.md`,
  `client-registration-attributes.md`, `mcp-server-authorization.md`, `application-page.md`, `totp-second-factor.md`
- **The situation guide** — every situation in "What do you need?" is declared once, in
  `lib/consts/situation_guide.ts`, and the console and the site both draw from it. A change that adds, changes or
  removes something a person sets up (a grant, a setting, a console form, a provider kind, a plan feature) adds,
  corrects or removes its situation in the same change: its steps, prompt, problem, captions and needs, and the
  Russian and Chinese texts in `website/src/i18n/messages/guideSituations/`, re-stamped. The tests catch a
  situation that is incomplete, not one that is missing or no longer true. → `situation-guide.md`
- **Names at the edge** — what a person or an agent reads says project, team and group; code and storage say
  bucket, administrator group and bucket group. Rename only at the edge (paths, fields, tool names, words),
  through explicit projections — never a generic key rewriter, since customer data passes through the same
  responses — and show stored audit ids through `lib/admin/vocabulary.ts`, never by rewriting the trail.
  → `admin-audit-trail.md`
- **Buckets** — a bucket is addressed by one of a path segment, a subdomain of the instance (its slug plus
  the `subdomain` marker) or a hostname, never two, and is its own issuer. Whether a bucket is on an
  origin of its own is `hasOwnOrigin`, never `bucket.host`. The request host is read only by
  `hostOfRequest`, never from `X-Forwarded-Host`. Which bucket a sign-in uses is
  `resolveBucketForRequest`, and every caller passes the resource it has and the bucket it was addressed
  at. A client of an addressed bucket is unknown at every other issuer, the token side included
  (`assertClientServedHere`), and an artefact redeems only where it was issued (`servingBucketIdOf`). A
  declared resource is unique per issuer namespace, and only a super administrator declares at the
  root. → `project-is-an-issuer.md`, `subdomain-project-addresses.md`, `per-issuer-isolation.md`,
  `cookie-path-scoping.md`, `account-resolution.md`
- **Ownership** — a group owns buckets, a bucket holds its applications and APIs for life, and membership is
  the only grant of access;
  instance-wide things stay super-admin-only. There are no roles: the instance privilege is membership of
  Super administrators (`lib/admin/super_admins.ts`), and end users are grouped only by bucket groups, whose
  members are records — change them through `lib/bucket_groups/service.ts`, never a member list read and
  written back. A personal group has exactly one member; a bucket changes group only through its move
  route, and everything in it follows by reference. A group is joined only by accepting an invitation or by a
  super administrator, and accepting one reclaims an account whose address was never proven.
  → `team-ownership.md`, `project-groups.md`, `container-ownership-transfer.md`
- **Audit** — a mutating admin route records audit-first, after authorization, inside the handler.
  → `admin-audit-trail.md`
- **End users** — change an end user only through `lib/end_users/service.ts`, never the user store
  from a route; whether a user may sign in is `canSignIn`, and anything that makes them unable to runs
  `revokeAccountAccess`. A provisioned user is read-only to administrators except the local lock, clearing an
  authenticator and revoking passkeys. An address is recorded verified only when it was proven, whatever the project requires, because that
  is what `email_verified` says. A person's own authenticator is set up only after a fresh password sign-in and a
  mailed link bound to that browser, changed only with a fresh code, and every change mails them; a held factor is
  asked for at every password sign-in, but the password throttle reads only the project's requirement. A passkey's RP ID
  and origin come only from `relyingPartyOf(bucket)`, and its record is unowned, so deleting a person removes it by hand;
  an administrator's revocation signs the person out everywhere, and whether someone has another way in is judged only
  in `lib/passkeys/ways_in.ts`. A passkey made after a password alone is conditional: it signs in as that password does,
  any reset or "This wasn't me" removes it, and only its mailed confirmation in the session that made it, or a strong
  sign-in, makes it full. Only a full passkey reaches the phishing-resistant `acr`; contexts are compared only through
  `lib/helpers/acr_satisfaction.ts`, never by list order, and every requirement reads what the sign-in reached
  (`reachedAcr`), never the `acr` a token reports. Administrators manage their own passkeys in the console header drawer
  (`/admin/api/me/passkeys*`, no `/account/security`, `passkeyOffer` always 422 on `admin`, never `signalUnknownCredential`
  at the root host); `consolePasskeyRequired` needs a super administrator holding a working passkey who signed in with
  one, immediately refuses non-passkey console sessions and `/mcp` tokens, never offers passkey creation on the refusal
  page, and is guarded against console lockout in `lib/admin/federation/reachability.ts`. A passwordless passkey project
  (`passwordLogin: false`, `passkeyLogin: true` without an IdP) requires mail configured and either open registration or
  ≥1 working passkey holder (and on `admin`, a passkey-signed-in super admin plus `consoleStaysReachable`); passkey-only
  sign-up proves mailbox control (`verificationMethod` `link` or `code`) before creating any user record and never
  reveals existing emails. Self-service passkey recovery (`passkeyRecovery`, off by default, 422 on `admin`) uses a
  browser-bound 10-minute email link, enforces TOTP whenever enrolled, never auto-signs-in, and caps the recovered
  passkey at `multi_factor` ACR for 72 hours (`recoveredUntil`, lifted early via `clearRecoveryCaps` on signing in with
  another full passkey). Administrator-sent setup links (`/account/passkey-setup`, `project_user_passkey_link_send` and
  `admin_passkey_link_send` MCP `high`) are emailed only (`204`, never in API/MCP/audit), refused for unverified emails
  or `emailChangedAt < 7` days (`email_changed_recently`), and enforce TOTP when enrolled. The adoption campaign
  (`passkeyRequired`, 422 on `admin`) prompts password users without a working passkey (3 skips in 14 days; free
  `action=unsupported` on unsupported devices). Opt-in `passkeyForFederated` (off by default, 422 on `admin`, 409
  bidirectional guard against SCIM) lets provider-only users add a passkey via fresh sign-in + email link; unlinked
  federated sign-ins matching a passwordless passkey holder route through `pendingLink` (`lib/federation/resolve.ts`).
  → `end-user-lifecycle.md`, `totp-second-factor.md`, `passkeys.md`, `acr-satisfaction.md`, `admin-console-signin.md`
- **Enterprise-managed authorization (ID-JAG)** — trust in another issuer's assertions lives on the sign-in
  provider (`acceptsIdentityAssertions`, `plainAssertions`), never a separate store; a presented assertion
  resolves the person through the browser sign-in's ladder, never a copy; an ID-JAG may be re-submitted, a
  plain assertion is single-use; assertion tokens carry no Grant and no refresh token; no assertion ever
  reaches the administrative MCP or SCIM endpoints. → `enterprise-managed-authorization.md`
- **Administrators' applications** — an application in the administrators' project is sign-in only, registered by a
  super administrator in the console (its writes are withheld from agents), and refused every resource indicator; for
  an administrator the `groups` claim names their teams, and `groups` reaches the ID token whenever granted.
  → `administrators-applications.md`
- **SCIM provisioning** — a connection's OAuth client `scim-<id>` is synthesized from the connection and
  never stored; its tokens are opaque and only the addressed bucket's SCIM arm (ahead of MCP's) may mint
  them; a bound provider's unlinked sign-in correlates by the connection's rule and never reaches the email
  steps; SCIM routes render their own errors and are rate-limited per connection, not per origin; every
  request-format tolerance sits behind `scim.strict`. → `scim-provisioning.md`
- **Error store** — only defects (5xx) are recorded, from eight capture sites; recording never blocks a
  request; the read surface is not flag-gated. → `error-store-capture-sites.md`,
  `error-store-is-not-flag-gated.md`
- **Monthly active users** — recorded only in `executeGrant`, by `noteActivity`, at an app behind a proxy, whose
  sign-in issues no token, by `markActivity`, and at every request the proxy lets a person through, by
  `markActivityOf`, which reads the person only after the answer; never awaited; the bucket
  is the one `findAccount` resolved, never the token's `bucketId`; marks and figures are unowned and never
  swept, and a frozen figure is never rewritten. → `monthly-active-users.md`
- **Plans** — a project's plan is recorded on it (`planId`), never implied from the default; a limit is checked in
  the admin route, after authorization and before the audit write, through `lib/plans/`, never in a store, and is a
  409 `plan_limit`; a plan never refuses a sign-in, only a new creation or a new self-service sign-up.
  → `plans.md`
- **Sentry** — reporting is off the request path: `lib/sentry/` mounts nothing into Elysia, and
  `@sentry/elysia` is deliberately not a dependency. → `sentry-plugin-not-used.md`
- **Caller address** — every limit and record attributes a request to `callerAddressOf`
  (`lib/helpers/caller_address.ts`), never to a header read on the spot; a forwarded header is believed only
  from a proxy `clientAddress.source` trusts. A mail-sending request an unauthenticated caller can make calls
  `admitMailRequest` first, before any lookup. → `caller-address.md`
- **Apps behind a proxy** — the check is addressed to one project and one app; the forwarded host is only compared
  with the app's address, never used to choose anything, and the address a proxy reports is never the caller's. The
  app session is an account-owned record behind a host-only `__Host-` cookie, so every revocation path ends it; codes
  of `proxy.<bucketId>` are redeemed only inside the check, never at `/token`. The decision is one pure function the
  console shares: `decide` for an app, `decideApiCall` for an API. An API's check reads a token as the API would, never reads a grant for a JWT, refuses a token bound
  to a key, and trusts MCP headers only from 2026-07-28 clients. A person's address is read only with a valid project
  proxy key and one strict `X-Forwarded-For`, compared, and kept only on that person's activity and only when the proxy
  proves it (`proves`); conditions accumulate down the paths, and from an API to its tool rows, never replacing the API's;
  a tool row's conditions refuse apps too old to name their tool; an older release
  must fail closed on them. A condition asking for a code (`withCode`) or a passkey (`withPasskey`, which supersedes `withCode`) is judged on the app session's acr and checked again on the
  redeemed code, never on what the sign-in request said; turning passkeys off or changing to a different RP ID counts
  APIs and proxy paths requiring a passkey in the preview (`apisRequiringPasskey`, `pathsRequiringPasskey`). → `behind-your-proxy.md`, `token-checks-at-your-proxy.md`,
  `conditions-at-your-proxy.md`
- **A person's activity** — noted only by a synchronous, never-throwing call beside the decision, never through the
  event bus or a datastore read on the request path, and for the administrators' project only sign-ins, read by super
  administrators alone with every read audited; a failed sign-in is noted only where the account was already read. Nothing a request carries is stored: reasons are a closed set, a tool
  is a tools-table row name or "another tool", a browser is a family. What a person used behind the proxy is one row a
  person, place and day, never with an address or a rule, its tools a list bounded at twenty, written by a buffer of
  its own every five minutes. A write adds and is never retried; a read of the timeline, or of who an app or an API
  refused, is an audited POST. A person reads their own sign-ins on their account page only after a sign-in of any
  method within fifteen minutes, never with an address or a network category, and signing out everywhere there never
  locks the account; an administrator reads their own, never with an address, and a sign-in is never an audit entry.
  An email about a sign-in from a new network or browser is decided only in the flush, after the lookup and before
  the write, marked `alerted` on the row and sent only after the write; it never carries the address, and its "This
  wasn't me" link acts only at its own project's address, only by its POST, once.
  → `person-activity.md`, `connected-apps-page.md`, `admin-console-signin.md`, `new-sign-in-alerts.md`
- **Usage reporting** — everything a report may carry is declared in `lib/consts/telemetry_fields.ts`, and
  a new boolean setting is classified there (reported, or not with a reason) in the same change; a report
  that cannot be delivered is never an error; the console setting is the only switch, with no environment
  variable, and the destination has no override. An attack type, probe path or attack report field is declared
  in `lib/consts/attack_report_fields.ts`; an attack is counted by one synchronous `noteAttack` beside the
  refusal, only when a credential was presented, and its address never goes to a log line or a bus event. The usage
  report also carries the instance's public key, never its private half. → `instance-telemetry.md`, `attack-reports.md`
- **An API's sign-in requirement** — a code (`requireCode`), a passkey (`requirePasskey`, which clears `requireCode`
  and always reports `acr = phr` on every access token and introspection answer even when the client did not ask), or a
  recent sign-in, declared on the API and enforced by this server, never by the client: judged on the sign-in's own
  `acr` and `auth_time` through `signInRequirementUnmet`, at the sign-in, at every grant for a person (device, CIBA and
  token exchange refused for `requirePasskey`), at a refresh before it rotates, and at the proxy (`401 passkey_required`
  with `acr_values=<phr>`); a token no sign-in can fix (a machine's, an assertion's) is refused, never asked to sign in
  again. Fence `2026-11-26-passkey-api-proxy-fence` prevents older releases from ignoring `requirePasskey` / `withPasskey`.
  → `api-sign-in-requirement.md`
- **FoxTrust's network facts** — downloaded and verified per process through `lib/foxtrust/` with the same pinned keys,
  never an older pair than one accepted, and they fail CLOSED: off, not loaded or more than 26 hours old is
  `{ known: false }`, which closes every path with a network facts condition. Looked up only for the address the check
  believes, and for an address a person's activity records, and handed to the decision as facts, never as the
  snapshot; only categories and the country are read from the snapshot, and a condition never sends an address,
  never FoxTrust's risk, level or reasons. → `network-facts.md`
- **Owner and location of an address** — looked up at FoxTrust's API only in the activity flush, never on a request,
  only for public addresses on rows being written, in batches, with a key the instance registered for itself; only the
  AS number and name, the region and the city are kept, on the row with its address and following it when rows merge.
  The instance key pair is created once and never replaced, also when unreadable; a registration is signed, at most
  one a UTC day, never with an `issuedAt` at or before the last; every failure is quiet. → `address-lookup.md`
- **FoxTrust's attacker list** — the list is downloaded and verified per process against the pinned keys in
  `lib/consts/attacker_list.ts`, its build time only ever raised, and it fails open: missing, stale or unverifiable
  refuses nobody. It is asked only at the password door, only about `callerAddressOf`'s address, never a trusted
  proxy's, a Cloudflare edge's or an unattributed one; a refusal it causes is never a `noteAttack`, never reaches the
  per-email throttle, and leaves the address only on the refused person's own page. The administrators' project
  cannot refuse (hard `refuse` is 422), while post-password `step_up` is allowed with a lockout guard. → `shared-attacker-list.md`
- **Adaptive MFA (risk-based step-up)** — `lib/adaptive_mfa/` evaluates explicit factual signals only (`attacker_list`,
  `tor`, `vpn`, `hosting`, `country`, `new_country`, `new_device`), never an opaque risk score. Runs strictly **after**
  password proof (and **before** the existing `user.totp` branch inside `afterKnowledge`) and on weak existing SSO sessions
  at `/auth` (`adaptive_step_up`, `prompt=none` → `interaction_required`). Federated sign-ins and full phishing-resistant
  passkeys are never challenged; unavailable/stale FoxTrust feeds fail open. `EmailOtpChallenge` is `byAccount`-owned,
  stores only SHA-256 `codeHash` (10-min TTL, max 5 attempts, 60s cooldown, max 3 resends), reports `amr` containing
  `'email'`, and never satisfies `phishing_resistant` or explicit `signIn.requireCode`. → `adaptive-mfa.md`
- **Interaction screens** — a page is either the antd shell (inside an interaction) or plain and
  self-contained (opened from an email, no script); which one is not a style choice. Every word on them
  lives in `lib/i18n/texts/`, in all three languages in the same change, and a value inserted into a
  sentence is never a template. → `interaction-page-families.md`, `end-user-onboarding.md`,
  `end-user-languages.md`

Pages are under `wiki/concepts/` unless the path says otherwise.

---

## Testing

**Read [`test/RULES.md`](test/RULES.md) before adding a test, and use its checklist when reviewing
one.** In one line: a test proves a User Case or a Security Invariant, never that the code is the code
it is — and a test that proves neither is deleted, not reviewed. That file also holds the mechanics:
Bun matchers with Sinon (no Chai), the `*.config.ts` named exports, `bootstrap(import.meta.url)`, and
what holds for every spec (a 5 s bound per case, no real network).

---

## Adding a new grant type

1. Create `lib/actions/grants/<name>.ts` implementing the handler.
2. Register it in `lib/actions/token.ts` grant dispatch map.
3. Add a feature flag in `lib/configs/` if it should be opt-in.
4. Declare a storage area in `lib/consts/storage_inventory.ts` if the grant needs persistence — both provisioning scripts read it, and the drift guard fails until it is there.
5. Write tests under `test/<name>/` with a matching `*.config.ts`.
6. Correct any wiki page the grant falsifies, and add one if it carries a decision worth keeping. No guard fails for this — see **LLM Wiki** below.
7. Add, correct or remove its situation in the "What do you need?" guide (`lib/consts/situation_guide.ts`), as
   **The situation guide** above says.

## Adding an administrative operation

The admin routes are the definition; the MCP surface follows from them. Read
`wiki/concepts/admin-mcp-control-plane.md` before changing anything in `lib/mcp/`.

1. Add the route to a group under `lib/admin/<group>/routes.ts`, with its body schema in the group's
   `schema.ts` — **not** inline, because `lib/mcp/catalogue.ts` imports schema modules and must never
   import a route module (a route module reaches a db module that connects at import time).
2. If it mutates, add it to `lib/consts/admin_audit_routes.ts` and call `recordAdminAudit` inside the
   handler, after authorization. The only escape is `excludedAdminRoutes`, for a route that changes the
   caller's own session and no managed entity.
3. Publish it as a tool in `lib/mcp/catalogue.ts`, or name it in `excludedConsoleOperations` with the
   reason.
4. Classify a destructive or instance-wide operation as `high`; it is then gated automatically.
5. Run `bun test test/mcp/ test/admin/` — the parity, audit-classification, argument-collision and
   secrecy guards will tell you what you missed.
6. Correct any wiki page the operation falsifies. Nothing fails if you skip it.
7. Add, correct or remove its situation in the "What do you need?" guide (`lib/consts/situation_guide.ts`), as
   **The situation guide** above says.

## Adding a new endpoint

1. Create `lib/actions/<name>.ts` with an action pipeline.
2. Mount the route in the Elysia app in `lib/index.ts`.
3. Expose it in the OIDC discovery document (`lib/actions/discovery.ts`).
4. Protect it with the `auth` plugin if it requires client authentication.
5. If it takes authorization-request parameters, mount `ignoreUnknownParams(<its body/query schema>)`
   and add it to the table in `test/unknown_parameters/`; a parameter you mean to **refuse** must be
   declared with `refusedParam(name)`. Nothing fails if you forget.
   → `wiki/concepts/unknown-request-parameters.md`
6. Correct any wiki page the endpoint falsifies, and add one if it carries a decision worth keeping.
7. Add, correct or remove its situation in the "What do you need?" guide (`lib/consts/situation_guide.ts`), as
   **The situation guide** above says.

## The website

`website/` is the public site (foxauth.dev), an independent Astro project with no test suite by
decision. **Read [`website/README.md`](website/README.md) before changing it.** Two rules reach back
into this repository: reference pages are generated — document a setting in
`lib/admin/settings/catalog.ts` and a route in `lib/consts/route_classification.ts`, never on the site —
and the site build drives the real admin API, so a server change can break the site while `bun test`
stays green. Verify with `cd website && bun run check && bun run build`.

---

## Code style rules

- Tabs for indentation, single quotes, no trailing commas (Prettier enforces).
- Unused parameters are prefixed with `_`; a field dropped by rest destructuring needs none (ESLint
  enforces).
- No `any` — use proper types or `unknown` with narrowing.
- No comments explaining _what_ — only _why_ when non-obvious.
- `bun run format`, `bun run lint` and `bun run typecheck` must pass before committing; CI fails on any
  of the three.

---

## LLM Wiki

`wiki/` is an LLM-curated wiki (Karpathy's "LLM Wiki" pattern). `wiki/SCHEMA.md` holds its
conventions and is authoritative.

- **Read it before changing a subsystem, not only before answering a question about one.** Start at
  `wiki/index.md`; the pages most worth reading before a change are the ones the change is most likely
  to falsify. If the index surfaces nothing, `python wiki/bin/wiki.py search "terms" --json`.
- **A change that falsifies a wiki claim corrects it in the same change.** Before finishing,
  `grep -rn "\bterm\b" wiki/ --include=*.md` for the names you touched and fix what is now false — a
  surgical `str_replace` that says what changed and at which commit. A stale page is worse than a
  missing one.
- **New knowledge goes to the wiki, not here.** A decision worth keeping gets a page (frontmatter,
  `file:line` citations, an index entry, a `wiki/log.md` line); this file gets at most a one-line rule
  pointing to it. Wiki pages never cite `specs/`.
- Run every wiki script through `wiki/bin/wiki.py` (`search`, `lint`, `graph-query`, …); calling the
  plugin scripts with bare `python` silently downgrades search and breaks the graph scripts.

<!-- SPECKIT START -->

For additional context about technologies to be used, project structure,
shell commands, and other important information, read the current plan
<!-- SPECKIT END -->
