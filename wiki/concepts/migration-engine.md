---
type: concept
title: 'Migration engine: canonical bundle v1, plan hash, resumable checkpoints, and secret separation'
tags: [architecture, contract, security]
sources: [oauth-server-codebase]
created: 2026-12-24
updated: 2026-12-24
---

# Migration engine

Spec 149 (`lib/migration/`, `scripts/migration/`) builds the operator workflow on top of Spec 148's runtime
primitives (`importVerificationKey`, `importEndUser`, `importClient`, `isMaskedSecret`, 5-family password
verification) without adding new dependencies, storage collections, or HTTP/MCP routes.

## Why review and execution are separated by `planHash`

- **`bundle.json` v1 + streaming `users.ndjson`** (`lib/migration/stream.ts`, `lib/migration/validate.ts`):
  user lists are streamed in O(1) memory while hashing exact raw bytes. Dangling `groupMemberships[].userIds`
  references are checked in the same pass via a `Set` of referenced IDs (O(membership refs) memory).
- **Allow-listed dry-run plans** (`lib/migration/plan.ts`): `plan.json` and `plan.md` never receive raw
  secrets, password hashes, TOTP seeds, or private JWK members. `acknowledgedSteps` is excluded from
  `planHash` so signing off on `before_cutover` developer steps never invalidates the approved fingerprint.
- **Same-issuer vs new-issuer**: temporary `verify_only` keys prevent `401` rejections only when
  `sourceIssuer` matches `issuerFor(target)`. When they differ, planning emits the blocking
  `new-issuer-api-dual-trust` step.

## Resumable apply and offline provider import

- **`CheckpointStore`** (`lib/migration/checkpoint.ts`): `load / save / clear` interface backed by atomic
  `0o600` temp-file-and-rename (`FileCheckpointStore`) in CLI runs and `MemoryCheckpointStore` in tests. Spec
  152 plugs in a database-backed `MigrationJob` store without changing `applyMigration`.
- **Fresh vs `--resume` drift checks** (`lib/migration/apply.ts`): fresh runs require
  `confirmPlanHash === freshPlan.planHash` (including live `targetStateDigest`). Resumed runs validate
  `{ planHash, targetBucketId, bundleSha256, usersSha256, decisionsSha256 }` against the saved checkpoint so
  records written before an interruption never trip a false drift refusal.
- **Secret isolation** (`lib/migration/secrets_file.ts`): newly generated application secrets are written
  exclusively to a separate file opened with `O_WRONLY | O_CREAT | O_EXCL` and mode `0o600`.
- **Offline provider import** (`importFederationProvider`, `lib/admin/federation/service.ts`): reuses every
  structural validator from `createProvider`, refuses masked placeholders, forces `enabled: false` when
  required credentials are unavailable, and skips outbound OIDC discovery.

## File-based extractors (spec 150)

Offline file-to-file extractors under `lib/migration/extractors/` emit canonical v1 packages with `0o600`
mode on POSIX and zero datastore connection required:

- **`common.ts`**: `StreamingUsersWriter`, `writeBundleManifest`, `stripPrivateJwkMembers`, and
  `loadPublicJwksFile` (private JWK fields stripped unconditionally before `verifyPublicJWK`).
- **`keycloak.ts`**: single-file and split-directory (`*-users-*.json`) realm exports, partial UI export
  detection (`********` / zero users), built-in system/`bearerOnly`/SAML filtering, wildcard `redirectUris`
  filtering, canonical Argon2/PBKDF2-SHA256/512/bcrypt normalization, and standard TOTP (`HmacSHA1`, `6`,
  `30s`) Base32 seeds.
- **`firebase.ts`**: zero-dependency streaming JSON (`{ "users": [...] }`) / NDJSON parser, modified scrypt
  conversion to `$firebase-scrypt$...` (requiring `hashConfig` unless `--omit-passwords`), skipping
  anonymous/phone-only accounts honestly, and marking `federationProviders: unavailable`.
- **`csv.ts`**: zero-dependency streaming RFC 4180 parser (BOM, CRLF/LF/CR, quoted fields, configurable
  delimiter/group separator), default aliases + custom mapping, strict `verified: false` default, and
  5-family hash validation.

## Read-only SaaS extractors (spec 151)

Read-only API extractors share `http.ts` (native `fetch` with HTTPS-only production enforcement, loopback
opt-in only for explicit test/emulator overrides, `redirect: 'manual'` refusing cross-origin redirects
without forwarding credentials, bounded timeouts, and `429`/`Retry-After` + transient `5xx` + provider
throttle retries) and `aws_sigv4.ts` (zero-dependency `AWS4-HMAC-SHA256` signer with an explicit 6-action
read-only Cognito allowlist). CLI wrappers (`migration:extract-{auth0,cognito,clerk}`) read credentials
exclusively from environment variables (`AUTH0_MGMT_TOKEN`, `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/
`AWS_SESSION_TOKEN`, `CLERK_SECRET_KEY`) and never connect to FoxAuth's database:

- **`auth0.ts`**: public JWKS (no `Authorization` header, private members stripped), skips global/system
  clients and Auth0's Management API, detects masked secrets via `isMaskedSecret`, skips `samlp`
  connections honestly, maps roles/memberships, preserves sole social/OIDC `identities[]`, streams paginated
  users, and merges optional JSON/NDJSON support password-hash exports (otherwise `passwordHashes: unavailable`).
- **`cognito.ts`**: public pool JWKS, signed read-only client/resource-server/group/user calls, skips
  email-less/phone-only accounts honestly (`users: partial`), and always marks `passwordHashes: unavailable`.
- **`clerk.ts`**: public JWKS, OAuth applications, organizations/memberships, paginated streaming users
  resolving primary email via `primary_email_address_id`, `banned || locked` → `active: false`, external
  federated accounts, and optional supported `password_digest` values.

## Persistent jobs, console wizard & MCP parity (spec 152)

- **Storage & sealing**: `STORE_AREAS.migrationJobs` across Memory, MongoDB, and PostgreSQL with atomic
  CAS run locking (`tryAcquireRunLock`), bucket-destruction cleanup inside `destroyBucket`
  (`lib/admin/buckets/destroy.ts`), and keyring sealing of temporary `stagedPackage` payloads
  (`SealKind = 'migrationStagedPackage'`, scanned and re-sealed across all three `sealingStore` backends).
  Purged unconditionally when `status === 'completed'` or when a job is deleted; live cutover checks use
  the non-secret `MigrationVerifySpec` via shared `verifyAgainstTarget`.
- **Database checkpoints & single-delivery secrets**: `DatabaseCheckpointStore`
  (`lib/migration/db_checkpoint.ts`) plugs into Spec 149's `applyMigration`; `returnRotatedSecrets`
  captures newly generated client secrets strictly in memory for the single completion response without
  writing them to server disk, job records, or audit entries.
- **Admin API & MCP**: 7 routes under `/admin/api/projects/:id/migrations` (mounted standalone via
  `adminApiRoutes.use(migrationAdminRoutes)`, refusing `ADMIN_BUCKET_ID`, audit-first on all 4 mutating
  routes) published 1:1 in `mcpCatalogue` as `migration_job_*` with `consequence: 'high'` two-step
  confirmation on `migration_job_apply` and `migration_job_delete`.
- **Console wizard, situation guide & docs**: 4-step Ant Design wizard (`BucketMigrationsPanel.tsx`)
  with secret-free `renderCutoverPrompt` (`lib/migration/cutover_prompt.ts`), `'migrate'` situation in
  `lib/consts/situation_guide.ts`, RU/ZH-CN texts, and EN/RU/ZH-Hans `migrate-a-project.mdx` docs.

## Pre-seeded lazy password migration (spec 153)

- **Storage & sealing**: single embedded `UserBucket.lazyPasswordMigration` profile (stripped in
  `presentBucket`, zero new collections/migrations) with one unified sealed leaf `connectorSecret`
  (`SealKind = 'lazyMigrationSecret'`). Per-user `lazyPasswordPending?: true` and
  `lazyPasswordMigratedAt?: Date` power live `{ pending, migrated }` queries across Memory, MongoDB,
  and PostgreSQL with zero ghost counts or hot-row contention on `UserBucket`.
- **Connectors & egress safety** (`lib/migration/lazy/`): AWS Cognito (`USER_PASSWORD_AUTH` + optional
  `SECRET_HASH`), Auth0/OIDC form grant, and signed HTTPS webhook (`X-FoxAuth-Timestamp` +
  `X-FoxAuth-Signature: t=<ts>,v1=<hex>`) all run through `lib/shared/egress.ts` (`https:` only,
  `maxRedirects: 0`, 1–15 s timeout, 32 KiB cap) with zero new npm dependencies.
- **Sign-in CAS & resets**: triggered in `lib/interactions/index.ts` strictly after `passwordDoorClosed`,
  `isThrottled`, `recordAttempt`, `canSignIn`, and local `verifyPassword` failure. Upgrades atomically
  via `completeLazyPasswordUpgrade` (matching `password === expectedHash && lazyPasswordPending === true`);
  a CAS miss re-verifies against the latest hash so a concurrent password reset is never overwritten or
  bypassed. Both self-service (`lib/password_reset/challenge.ts`) and admin (`resetEndUserPassword`)
  resets clear `lazyPasswordPending` and set `lazyPasswordMigratedAt`.
- **Finalization, Admin API, MCP & UI**: 5 routes under `/admin/api/projects/:id/migrations/lazy-password*`
  (`migration.lazy.{configure,toggle,delete,finalize}` audit-first) mirrored in `mcpCatalogue` as
  `migration_lazy_*` (`delete` and `finalize` `high`-gated). Finalization removes the connector profile
  and secret before running bounded `invite()` outreach (`maxEmails` 1–500, default 200) and clearing all
  remaining pending markers. Managed in `LazyPasswordPanel.tsx` alongside `BucketMigrationsPanel.tsx`.

## Related

- [[signing-keys]] — `verify_only` keys and independent `MAX_VERIFICATION_KEYS = 12` limit.
- [[end-user-lifecycle]] — atomic `importEndUser` and 5-family password verification.
- [[secrets-encryption-at-rest]] — store-level sealing preserved across imported clients, providers, and TOTP.
