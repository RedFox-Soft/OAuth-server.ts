---
type: concept
title: "A browser application's refresh-token chain is bounded by its first lifetime"
tags: [contract, gotcha, oauth]
sources: [oauth-server-codebase]
created: 2026-09-23
updated: 2026-12-14
---

# A browser application's refresh-token chain is bounded by its first lifetime

A public web client — a single-page application, `applicationType: 'web'` with
`token_endpoint_auth_method: 'none'` — whose refresh tokens are **not** sender-constrained has its
tokens rotated on every use (`rotateRefreshToken`, `lib/addon/tokens.ts:91-113`). Rotation alone does
not bound anything: if every rotated token got a fresh lifetime, a stolen token could be kept alive
indefinitely just by using it. So for exactly these clients the rotated token inherits the *remaining*
lifetime of its chain, and the chain ends when its first token would have.

A confidential client, or a public one whose refresh token is DPoP- or mTLS-bound, gets a full lifetime
on rotation: a stolen token is useless without the key, so there is nothing to bound.

## Decided from the token's own record

The rule lives in `ttl.RefreshToken` (`lib/configs/liveTime.ts`) and reads only the token being
minted and its client, aided by transient (non-persisted) hints set on the `RefreshToken` instance
(`lib/models/refresh_token.ts`):

- `payload.iiat` — the chain's first issuance, set once and copied by every rotation;
- `payload.rotations` — incremented by every rotation;
- `adminMcpExempt` — true for permitted `admin:mcp` CIMD agents when `mcp.enabled` is true
  (`isPermittedAdminMcpAgent`, `lib/shared/refresh_lifetime.ts`), exempting them from the browser SPA cap
  while keeping ordinary browser public clients bounded;
- `grantAbsoluteCap` — remaining seconds until the parent grant's hard absolute ceiling (`grantAbsoluteCap`).

A rotated token (`rotations >= 1`) of a browser-capped client lives `iiat + browserMaxTtlSeconds - now`,
floored at one second and clamped by `grantAbsoluteCap`. The 1-second floor is not cosmetic:
`RefreshToken#expiration` treats a falsy `expiresIn` as "not computed yet", so a zero would be
recomputed rather than honoured. (Setting `adminMcpExempt` and `grantAbsoluteCap` on the instance rather
than assigning `expiresIn` ahead of time preserves the single `ttl.RefreshToken(token, client)` hook.)

It is decided from the record, not from the request context, because a lifetime is computed lazily — the
first time `expiration` is read — and that is not guaranteed to be inside a request.

## Bounded sliding `offline_access` grants (2026-12-14)

Initially (`Grant` via `BaseToken#save()`), grant expiry was fixed at issuance (`remainingTTL`) and
matched the 14-day `RefreshToken` default. This broke long-lived `offline_access` agents — notably MCP
clients that reconnect across idle periods — because active renewal still stopped dead at day 14, while
long-running confidential or agent clients had no separate inactivity vs absolute cap controls.

Three live-reloadable settings (`ApplicationConfig`, synced to leaf `refreshLifetimePolicy()` in
`lib/configs/liveTime.ts` via `reloadConfiguration()` in `lib/configs/application.ts`) now govern offline
sessions:

- `refreshToken.idleTtlSeconds` (default 14 days) — inactivity window per refresh token and sliding step
  for `offline_access` grants;
- `refreshToken.maxTtlSeconds` (default 90 days) — hard absolute ceiling from the grant's original
  issuance (`iat`), unless capped tighter by `refreshToken.browserMaxTtlSeconds` (default 14 days) for
  non-sender-constrained browser SPAs (`isBrowserSpaCapped`, `lib/shared/refresh_lifetime.ts`).

On every rotating **and** non-rotating `offline_access` grant execution (`lib/actions/grants/refresh_token.ts`),
`grant.payload.exp` is slid forward via `nextSlidingGrantExpiry(grant)` and `grant.save()` persists it.
Existing chains and grants enforce tightened settings immediately on their next refresh (`grantAbsoluteCap`,
`browserMaxTtlSeconds`, and `rotateRefreshToken` ceiling checks). Non-`offline_access` (session-bound) grants
never slide.

## Atomic concurrent reuse revocation

Rotating refresh tokens under concurrent network retries triggers a reuse race if token destruction,
grant revocation, and successor persistence interleave. To leave zero usable tokens regardless of task
ordering:

1. `revokeReused` (`lib/shared/refresh_token_validation.ts`) destroys the replayed `refreshToken` strictly
   **before** calling `revoke(grantId, oidc)`.
2. `lib/actions/grants/refresh_token.ts` runs a post-save consumed-token fence after issuing a rotated
   token: if the just-consumed token ID can still be resolved by `RefreshToken.tryFind(..., { ignoreExpiration: true })`
   (meaning `consume()` or a concurrent race invalidated it), `revokeGrantTokensOnly(grantId)`
   (`lib/helpers/revoke.ts`) revokes the entire grant and all minted tokens.

## Upgrade consequence

A browser chain extended while the rule was dead may already be older than its first lifetime. Its
next rotation after the upgrade is bounded by `iiat`, so it ends and the end user signs in again.
With default lifetimes such a chain cannot exist (its grant would have expired first), so this only
reaches deployments that changed a lifetime.

## Related

- [[token-payload-access-contract]] — the same class of defect: a read that yields `undefined`
  silently instead of failing.
- [[addon-registry]] — `rotateRefreshToken` is an overridable seam; the bound applies to whatever it
  decides to rotate.
