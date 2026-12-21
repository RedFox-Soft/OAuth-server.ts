# Benchmarks

What a single-host Docker benchmark says about **FoxAuth** beside **Keycloak**, **authentik**,
**Ory Hydra**, and **Zitadel** — measured sequentially against a fresh **PostgreSQL 17** database,
with the harness checked in so anyone can re-run it on their own hardware.

## Environment

Measured **2026-12-21** with [`scripts/benchmark_compare.ts`](scripts/benchmark_compare.ts):

| Field         | Value                                               |
| ------------- | --------------------------------------------------- |
| Host          | Docker Desktop on Windows (`linux/x86_64` VM)       |
| Docker Engine | `29.10.2`                                           |
| VM resources  | 20 CPUs, 15.5 GiB RAM (`16,595,988,480` bytes)      |
| Load driver   | Bun `1.5.0`, 20 concurrent keep-alive HTTP workers  |
| Database      | Fresh `postgres:17` container per target (isolated) |

### Images tested

| Server          | Image tag                                   | Resolved version      | Digest                                                                                                        | Size (MB, decimal) |
| --------------- | ------------------------------------------- | --------------------- | ------------------------------------------------------------------------------------------------------------- | ------------------ |
| FoxAuth         | `foxauth-bench:local` (`Dockerfile`)        | `main` (`9519b98e`)\* | `foxauth-bench@sha256:283a4745999beb44b6e658ef73e9dadfbdf2deaba62428b39740cd0854da21fa`                       | 274.2 MB           |
| FoxAuth (prior) | `ghcr.io/redfox-soft/oauth-server-ts:2.5.0` | `2.5.0`               | `ghcr.io/redfox-soft/oauth-server-ts@sha256:9b87655a48e607e1ae2a9a258f8281f50fa617d118e7c62110a0b1b2a033ad99` | 570.2 MB           |
| Keycloak        | `quay.io/keycloak/keycloak:latest`          | `26.8.4`              | `quay.io/keycloak/keycloak@sha256:787cf57bff6f1b363a17e15bb87e08b9807159c67c22dc643cf794b740157504`           | 750.8 MB           |
| authentik       | `ghcr.io/goauthentik/server:2026.11.1`      | `2026.11.1`           | `ghcr.io/goauthentik/server@sha256:14657b22a2a406c7f33bf4884c6bef5ae69ac328fd9e8df183adccd9b28f1c9d`          | 2,115.3 MB         |
| Ory Hydra       | `oryd/hydra:latest`                         | `26.2.0`              | `oryd/hydra@sha256:ff67c7fb5f95074fa53374d41151713554960504b340cd3f95b09e65deaea2a9`                          | 73.7 MB            |
| Zitadel         | `ghcr.io/zitadel/zitadel:latest`            | `v4.22.1`             | `ghcr.io/zitadel/zitadel@sha256:51439038cac3dfeaf866581875ef38152538cc9068f66eed8066581f303cb228`             | 237.9 MB           |
| Postgres        | `postgres:17`                               | `17`                  | `postgres@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675`                            | 639.7 MB           |

\* Built from this repository's `Dockerfile` after `2.5.0` at commit `9519b98e` (discovery/passkey
caching, lazy Sentry & MCP loading, and bundled server/CLI output with no `node_modules` in the
runtime image). Competitors used their pinned release images.

Image sizes are uncompressed on-disk sizes from `docker image inspect` (`Size` in decimal MB, matching `docker images`).

## Results

Every measured endpoint returned **0 errors** across all 10-second load windows. Memory values are
app containers only (in MiB, matching `docker stats`); PostgreSQL 17 memory is reported separately.

| Server        | Image size | App containers | Cold start (median of 3) | Idle RAM (app) | PG idle RAM | Load RAM (app) | Discovery RPS (p50 / p95) | JWKS RPS (p50 / p95)     |
| ------------- | ---------- | -------------- | ------------------------ | -------------- | ----------- | -------------- | ------------------------- | ------------------------ |
| **FoxAuth**   | 274.2 MB   | 1              | 1,389 ms                 | 73.2 MiB       | 36.6 MiB    | 83.9 MiB       | 9,865 (1.84 / 3.43 ms)    | 11,578 (1.57 / 2.75 ms)  |
| **Keycloak**  | 750.8 MB   | 1              | 10,039 ms                | 628.6 MiB      | 51.2 MiB    | 3,292.2 MiB    | 4,927 (3.32 / 8.57 ms)    | 7,294 (2.56 / 4.05 ms)   |
| **authentik** | 2,115.3 MB | 2              | 14,297 ms                | 386.4 MiB      | 85.3 MiB    | 372.4 MiB      | 160 (121.70 / 156.64 ms)  | 106 (180.19 / 251.84 ms) |
| **Ory Hydra** | 73.7 MB    | 1              | 441 ms                   | 17.6 MiB       | 38.1 MiB    | 42.3 MiB       | 496 (39.39 / 55.97 ms)    | 2,240 (8.56 / 13.83 ms)  |
| **Zitadel**   | 237.9 MB   | 1              | 887 ms                   | 73.6 MiB       | 65.7 MiB    | 122.3 MiB      | 4,654 (3.98 / 6.93 ms)    | 3,428 (5.22 / 10.18 ms)  |

### FoxAuth before vs after optimization (`2.5.0` → `9519b98e`)

| Metric         | `2.5.0` (unbundled) | `9519b98e` (bundled + cache + lazy) | Change        |
| -------------- | ------------------- | ----------------------------------- | ------------- |
| Image size     | 570.2 MB            | 274.2 MB                            | 2.1× smaller  |
| Cold start     | 4,301 ms            | 1,389 ms                            | 3.1× faster   |
| Idle RAM (app) | 168.7 MiB           | 73.2 MiB                            | 2.3× less RAM |
| Load RAM (app) | 189.8 MiB           | 83.9 MiB                            | 2.3× less RAM |
| PG idle RAM    | 66.8 MiB            | 36.6 MiB                            | 1.8× less RAM |
| Discovery RPS  | 3,877 (p95 8.42 ms) | 9,865 (p95 3.43 ms)                 | 2.5× faster   |
| JWKS RPS       | 7,483 (p95 4.66 ms) | 11,578 (p95 2.75 ms)                | 1.55× faster  |

The three changes behind the jump: (1) 30 s per-bucket caching for `acceptsPasskeys` and discovery
metadata in production (`lib/actions/discovery_cache.ts`), (2) lazy loading of `@sentry/bun` and
`@modelcontextprotocol/server` + the MCP tool catalogue on demand, and (3) bundling the server and
database CLI scripts with `bun scripts/build_server.ts` (`splitting: true`, tree-shaking unused
Ant Design icons/components and dropping `node_modules` from the runtime image).

### Individual cold-start runs (DB ready)

| Server    | Run 1     | Run 2     | Run 3     | Median    |
| --------- | --------- | --------- | --------- | --------- |
| FoxAuth   | 1,335 ms  | 1,389 ms  | 1,770 ms  | 1,389 ms  |
| Keycloak  | 11,507 ms | 9,811 ms  | 10,039 ms | 10,039 ms |
| authentik | 13,580 ms | 16,417 ms | 14,297 ms | 14,297 ms |
| Ory Hydra | 479 ms    | 424 ms    | 441 ms    | 441 ms    |
| Zitadel   | 891 ms    | 887 ms    | 870 ms    | 887 ms    |

### Per-container memory breakdown (authentik)

authentik runs two containers sharing the `ghcr.io/goauthentik/server:2026.11.1` image:

| Container | Idle RAM  | Load RAM  |
| --------- | --------- | --------- |
| `server`  | 243.3 MiB | 229.2 MiB |
| `worker`  | 143.1 MiB | 143.2 MiB |
| **Total** | 386.4 MiB | 372.4 MiB |

### Total requests completed (10 s measured window, 20 workers)

| Server    | Discovery requests | Errors | JWKS requests | Errors |
| --------- | ------------------ | ------ | ------------- | ------ |
| FoxAuth   | 98,663             | 0      | 115,794       | 0      |
| Keycloak  | 49,276             | 0      | 72,947        | 0      |
| authentik | 1,616              | 0      | 1,077         | 0      |
| Ory Hydra | 4,974              | 0      | 22,414        | 0      |
| Zitadel   | 46,553             | 0      | 34,307        | 0      |

## Methodology and fairness notes

- **Strict isolation:** Targets run one at a time on a fresh Docker bridge network (`foxauth-bench-net`)
  with a fresh `postgres:17` container, removed after each target finishes. No two servers ever share
  CPU or memory during timing.
- **Cold start excludes first-time migrations:** Schema setup and initial migrations run before timing.
  Each cold start stops the app container(s), starts them with `docker start`, and polls the OIDC
  Discovery document every 50 ms until it returns HTTP `200` with a JSON object containing `jwks_uri`
  (and for authentik, while `worker` is also running).
- **Idle RAM:** After the third start completes, the harness sends 10 warmup requests to Discovery and
  10 to `jwks_uri`, waits 30 seconds, and samples `docker stats --no-stream`. Load RAM is sampled
  immediately after the JWKS load test.
- **HTTP load:** For each endpoint (`discovery`, then `jwks`), the harness runs a 2-second warmup at
  20 concurrent keep-alive workers followed by a 10-second measured window.
- **FoxAuth rate limiter:** FoxAuth enables a per-origin public rate limiter (`1,200 req/60s`) by
  default. Because none of the other four enable a per-origin limiter on Discovery or JWKS by default,
  the setup step sets `rateLimit.enabled: false` in `serviceConfig` strictly for the synthetic
  localhost load test.
- **Keycloak production mode:** Keycloak is pre-built with `kc.sh build --db=postgres` and started with
  `start --optimized` (not `start-dev`). The image size reported is the stock
  `quay.io/keycloak/keycloak:latest` image. Under load without an explicit `-Xmx` cap on a 15.5 GiB VM,
  the JVM expanded its memory footprint to 3,292.2 MiB — capping the heap would lower that figure, at
  the cost of more frequent garbage collection.
- **authentik PostgreSQL-only deployment:** authentik 2025.10+ dropped Redis, so this benchmark runs
  only `server`, `worker`, and PostgreSQL 17. A minimal OAuth2Provider and Application blueprint
  (`bench`) is installed before timing so Discovery and JWKS return HTTP `200`.
- **Ory Hydra scope difference:** Hydra is an OAuth 2.0 / OIDC core server only — it ships no user
  store, no login or consent UI, and no admin console. Pairing it with a separate login app or Ory
  Kratos adds containers and memory that are not included here.
- **Zitadel initialization:** One-time `init zitadel` and `setup` run before timing; timed starts run
  `start --tlsMode disabled` against PostgreSQL 17.
- **Local bridge / WSL2 overhead:** Measurements ran on Docker Desktop for Windows, so absolute
  latencies include local bridge/VM overhead. Relative comparisons on the same host are consistent;
  native Linux numbers will typically show lower absolute latency.
- **What this does not measure:** Token issuance (`/token` with `client_credentials` or PKCE), password
  hashing, database-heavy admin writes, or multi-node clustering.

## Reproduce

```sh
# All five targets sequentially (requires Docker)
bun scripts/benchmark_compare.ts --out bench-results.json

# Against a locally built FoxAuth image
bun scripts/benchmark_compare.ts --only foxauth --foxauth-image foxauth-bench:local --out bench-foxauth.json

# A single target or subset
bun scripts/benchmark_compare.ts --only foxauth,keycloak --out bench-subset.json
```
