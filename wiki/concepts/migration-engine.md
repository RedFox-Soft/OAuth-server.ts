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

## Related

- [[signing-keys]] — `verify_only` keys and independent `MAX_VERIFICATION_KEYS = 12` limit.
- [[end-user-lifecycle]] — atomic `importEndUser` and 5-family password verification.
- [[secrets-encryption-at-rest]] — store-level sealing preserved across imported clients, providers, and TOTP.
