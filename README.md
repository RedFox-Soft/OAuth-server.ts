<div align="center">
  <img src="public/logo.svg" alt="OAuth-server.ts logo" width="120" />
  <h1>FoxAuth (OAuth-server.ts)</h1>
  <p><strong>Self-hosted and cloud-ready OAuth 2.1, OpenID Connect, and MCP authorization server — built with Bun and TypeScript.</strong></p>

  <p>
    <a href="https://github.com/RedFox-Soft/OAuth-server.ts/actions/workflows/ci.yml">
      <img src="https://github.com/RedFox-Soft/OAuth-server.ts/actions/workflows/ci.yml/badge.svg" alt="CI status" />
    </a>
    <a href="https://codecov.io/gh/RedFox-Soft/OAuth-server.ts">
      <img src="https://codecov.io/gh/RedFox-Soft/OAuth-server.ts/branch/main/graph/badge.svg" alt="Coverage status" />
    </a>
    <a href="https://github.com/RedFox-Soft/OAuth-server.ts/actions/workflows/security.yml">
      <img src="https://github.com/RedFox-Soft/OAuth-server.ts/actions/workflows/security.yml/badge.svg" alt="Security scanning status" />
    </a>
    <a href="https://scorecard.dev/viewer/?uri=github.com/RedFox-Soft/OAuth-server.ts">
      <img src="https://api.scorecard.dev/projects/github.com/RedFox-Soft/OAuth-server.ts/badge" alt="OpenSSF Scorecard" />
    </a>
  </p>

  <p>
    <a href="https://foxauth.dev">Website</a> ·
    <a href="https://foxauth.dev/features/">Features</a> ·
    <a href="https://foxauth.dev/docs/">Docs</a> ·
    <a href="https://foxauth.dev/compare/">Compare</a> ·
    <a href="CONFORMANCE.md">Conformance</a> ·
    <a href="https://foxauth.dev/pricing/">FoxAuth Cloud</a> ·
    <a href="https://datatracker.ietf.org/doc/html/rfc6749">OAuth 2.0</a> ·
    <a href="https://openid.net/specs/openid-connect-core-1_0.html">OpenID Connect</a> ·
    <a href="https://bun.sh/">Bun</a> ·
    <a href="LICENSE">FSL-1.1-ALv2 License</a>
  </p>
</div>

---

**FoxAuth** (`OAuth-server.ts`) is a standards-compliant **OAuth 2.1**, **OpenID Connect**, and **MCP** authorization server written in TypeScript on [Bun](https://bun.sh/) and [Elysia](https://elysiajs.com/), backed by **PostgreSQL** or **MongoDB**.

- **Verified conformance:** Passes **14,860+ OpenID Foundation conformance conditions** across OIDC Core, Logout, Dynamic, Relying Party, and **FAPI 2.0 (Security Profile & Message Signing with DPoP — 0 failures)** on the hosted suite ([CONFORMANCE.md](CONFORMANCE.md)).
- **MCP & AI agents:** Protects third-party MCP servers with audience-bound tokens (`RFC 8707`, `RFC 9728`, `CIMD`, `ID-JAG`, `DPoP`) and exposes its own administration console to AI agents over `POST /mcp`.
- **License in plain English:** Source-available under [FSL-1.1-ALv2](LICENSE) — free to self-host, modify, and use commercially inside your own company and products, converting to Apache 2.0 two years after each release (only competing commercial auth-as-a-service resale is excluded). Also available on [FoxAuth Cloud](https://foxauth.dev/pricing/) (free beta, no user limits).

## Features

Most protocol capabilities are governed by a named feature flag, and **a flag that is off means the
capability's endpoint is not served at all**. So this list is split by what you get on a default
install versus what you switch on deliberately — the distinction is load-bearing, not editorial.

### Out of the box

- **Authorization Code flow with PKCE** — PKCE is mandatory for every client, public or confidential, per OAuth 2.1
- **OpenID Connect** — OIDC Core 1.0 with ID tokens, UserInfo endpoint, and discovery
- **Authorization-response issuer identification** — `iss` on every authorization response ([RFC 9207](https://datatracker.ietf.org/doc/html/rfc9207))
- **Resource Indicators** — audience-restricted tokens via `resource` ([RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707))
- **Refresh Token grant** — with rotation, atomic reuse detection, and bounded sliding `offline_access` lifetimes (`refreshToken.idleTtlSeconds`, `maxTtlSeconds`, `browserMaxTtlSeconds`); offered while `offline_access` is among the supported `scopes`, which it is by default
- **RP-initiated logout** — by GET or form POST, with a confirmation step
- **JWT tokens** — access and ID tokens signed with the algorithms your key store holds; `bun run db:setup` provisions an initial RS256 key, and ES256 and EdDSA keys are supported. Keys live in the database, are generated on first run, and are published at `/jwks` — and each project with an address of its own publishes its own at its own `jwks_uri`
- **Database-backed clients** — clients live in this server's own store and are created through the admin API, dynamic registration, or `bun run db:setup`. There is no static client configuration file
- **Per-project issuers** — each project can have its own address (path segment, subdomain, or custom hostname) with isolated discovery metadata, signing keys, and sign-in cookies
- **Administration console** — projects, teams, OAuth clients and APIs, administrators, end-users and their groups, upstream identity providers, SCIM provisioning connections, settings, SMTP, signing keys and an append-only audit trail
- **End-user self-service** — email verification and password reset, each with per-identity attempt and cooldown caps
- **TOTP second factor** — per-project, optionally enforced for the admin console ([RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238))
- **Passkeys (WebAuthn / FIDO2)** — per-project sign-in with passkeys, including passwordless projects, phishing-resistant ACR, self-service recovery, administrator-sent setup links, adoption prompts, and optional console passkey enforcement (off per project until enabled, no global flag required; see [Let people sign in with a passkey](https://foxauth.dev/docs/get-started/let-people-sign-in-with-a-passkey/))
- **Issuer-only client assertion audience** — client assertions (`private_key_jwt` / `client_secret_jwt`) must name the issuer as their sole `aud` ([RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html)), closing audience-injection attacks by default
- **Reverse-proxy app & API protection** — put web apps or MCP servers/APIs behind Caddy, Traefik, or nginx with per-path group rules, per-tool MCP scope checks, step-up authentication ([RFC 9470](https://datatracker.ietf.org/doc/html/rfc9470)), and network, hours, and attribute conditions
- **Pairwise subject identifiers** — per-sector `sub` values, salted from the database
- **Per-origin rate limiting** — tiered by route class, on by default
- **Sign-in brute-force throttle** — persisted per-address failure counters with escalating lockouts, and no way to tell a throttled refusal from a wrong password
- **Security headers** — HSTS, `Permissions-Policy`, framing and content-type protections
- **CORS closed by data** — an origin is readable only if it is listed on the project owning the calling client
- **Pluggable storage** — adapter architecture with MongoDB, PostgreSQL and in-memory implementations
- **Consent & login UI** — built-in authentication and consent screens (React + Ant Design)
- **Scope-based access control** — fine-grained, per-client scope enforcement
- **Extensible** — 31 named behaviour seams (account lookup, interaction policy, refresh-token rotation, resource resolution, pairwise identifiers, RAR handling and more) replaced at call time via `addons.override()`

### Opt-in capabilities

Implemented, and off until the flag is set. Set them in the console under **Settings** or on
`ApplicationConfig`; a change saved in the console applies at once.

| Capability                                                                                                                                                                                   | Flag                                |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------- |
| Client Credentials grant                                                                                                                                                                     | `clientCredentials.enabled`         |
| **JWT bearer grant**, for ID-JAG ([RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523))                                                                                                 | `jwtBearer.enabled`                 |
| **Token exchange** — issue ID-JAG ([RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693))                                                                                                | `tokenExchange.enabled`             |
| **DPoP** — sender-constrained tokens, including nonces ([RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449))                                                                           | `dpop.enabled`                      |
| **Pushed Authorization Requests** ([RFC 9126](https://datatracker.ietf.org/doc/html/rfc9126))                                                                                                | `par.enabled`                       |
| Token introspection ([RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662))                                                                                                              | `introspection.enabled`             |
| Token revocation ([RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009))                                                                                                                 | `revocation.enabled`                |
| JWT-response introspection ([RFC 9701](https://datatracker.ietf.org/doc/html/rfc9701))                                                                                                       | `jwtIntrospection.enabled`          |
| Signed UserInfo responses                                                                                                                                                                    | `jwtUserinfo.enabled`               |
| Dynamic client registration ([RFC 7591](https://datatracker.ietf.org/doc/html/rfc7591))                                                                                                      | `registration.enabled`              |
| Registration management ([RFC 7592](https://datatracker.ietf.org/doc/html/rfc7592))                                                                                                          | `registrationManagement.enabled`    |
| Device Authorization Grant ([RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628))                                                                                                       | `deviceFlow.enabled`                |
| CIBA — backchannel authentication                                                                                                                                                            | `ciba.enabled`                      |
| JARM — JWT-secured authorization response                                                                                                                                                    | `responseMode.jwt.enabled`          |
| Request objects (`request` / `request_uri`)                                                                                                                                                  | `requestObjects.enabled`            |
| Rich Authorization Requests ([RFC 9396](https://datatracker.ietf.org/doc/html/rfc9396))                                                                                                      | `richAuthorizationRequests.enabled` |
| mTLS client authentication and certificate-bound tokens ([RFC 8705](https://datatracker.ietf.org/doc/html/rfc8705))                                                                          | `mTLS.enabled`                      |
| FAPI profile behaviours                                                                                                                                                                      | `fapi.enabled`                      |
| Backchannel logout                                                                                                                                                                           | `backchannelLogout.enabled`         |
| The `claims` request parameter                                                                                                                                                               | `claimsParameter.enabled`           |
| Token and response encryption                                                                                                                                                                | `encryption.enabled`                |
| Sign in with Google, Microsoft, Apple or GitHub, or any other OIDC provider by hand                                                                                                          | `federation.enabled`                |
| Administration over MCP — the same management API, served to an AI agent                                                                                                                     | `mcp.enabled`                       |
| **Client ID Metadata Documents** (`draft-ietf-oauth-client-id-metadata-document-03`, URL-based `client_id` recommended by MCP `2026-07-28`, SSRF-guarded fetch and `stale-if-error` caching) | `clientIdMetadataDocument.enabled`  |
| **IPSIE SL1 enterprise profile** (OpenID Foundation draft enterprise security profile with pre-switch readiness checks)                                                                      | `ipsieSl1.enabled`                  |
| SCIM 2.0 provisioning of a project's users and groups from Microsoft Entra ID, Okta or any SCIM client                                                                                       | `scim.enabled`                      |
| Okta Universal Logout — global token revocation (an expired individual draft, hence opt-in)                                                                                                  | `globalTokenRevocation.enabled`     |
| Error-store recording (its read surface is always served, deliberately)                                                                                                                      | `errorStore.enabled`                |

## Quick Start

### With Docker Compose

**Prerequisites:** Docker with Compose v2. Pick either PostgreSQL or MongoDB (the two files are alternatives, not combined):

**PostgreSQL:**

```bash
curl -O https://raw.githubusercontent.com/RedFox-Soft/OAuth-server.ts/main/docker-compose.postgres.yml
docker compose -f docker-compose.postgres.yml up
```

**MongoDB:**

```bash
curl -O https://raw.githubusercontent.com/RedFox-Soft/OAuth-server.ts/main/docker-compose.yml
docker compose up
```

Either file starts the database, runs the idempotent schema provisioning and migrations step (`db:setup:pg` or `db:setup`, followed by `db:migrate`), and serves the server at `http://localhost:3000`. Open `http://localhost:3000/admin` — the first visit shows a one-time setup screen that creates the initial super administrator. Discovery is at `http://localhost:3000/.well-known/openid-configuration`. Set `ISSUER` in the Compose file to its final public URL before this first `up`: the seeded admin client's redirect URI is derived from it once, and a later change is not repaired by re-running setup.

Images are published to `ghcr.io/redfox-soft/oauth-server-ts` on every release, tagged with the version and `latest`. To upgrade, pull and run `docker compose up` again; the setup and migration steps re-run and are safe to repeat.

### From source

**Prerequisites:** [Bun](https://bun.sh/) v1.5+ and a running PostgreSQL or MongoDB instance.

```bash
git clone https://github.com/RedFox-Soft/OAuth-server.ts.git
cd OAuth-server.ts
bun install

# Create .env — set ISSUER and either POSTGRES_URL, or MONGODB_URI + DATABASE_NAME

bun run db:setup:pg   # PostgreSQL: schema, initial RS256 signing key, admin panel seed
# bun run db:setup    # MongoDB equivalent
bun run db:migrate    # apply declared schema migrations
bun run build         # bundles the console and sign-in screens into public/
bun start             # http://localhost:3000
```

Schema provisioning creates the initial signing key, so no key configuration is required. If the
server ever starts against an empty key store it also generates and persists one automatically.

### Admin panel provisioning

`bun run db:setup` (MongoDB) and `bun run db:setup:pg` (PostgreSQL) also provision the admin panel: the reserved "Administrators" project and the
first-party `admin-panel` OAuth client. The seed is idempotent — **re-run the setup script after
upgrading an existing install** so the admin client and project exist.
On first visit to `/admin`, a one-time setup screen creates the first administrator and makes them a
member of Super administrators; the setup route is closed once that team has an active member. The admin panel requires a database-backed deployment, PostgreSQL or MongoDB
(the in-memory adapter does not persist seeded data across restarts).

## Configuration

A deployment sets **either** `POSTGRES_URL` **or** `MONGODB_URI` + `DATABASE_NAME` — setting both is refused at startup.

| Variable        | Description                                   | Example                                       |
| --------------- | --------------------------------------------- | --------------------------------------------- |
| `POSTGRES_URL`  | PostgreSQL connection string                  | `postgres://oauth:oauth@localhost:5433/OAuth` |
| `MONGODB_URI`   | MongoDB connection string                     | `mongodb://localhost:27017`                   |
| `DATABASE_NAME` | Name of the MongoDB database to use           | `OAuth`                                       |
| `ISSUER`        | Canonical URL of your authorization server    | `https://auth.example.com`                    |
| `KEYRING`       | Instance keyring that encrypts stored secrets | `bun run keyring new`                         |
| `KEYRING_FILE`  | Keyring file, when not given as `KEYRING`     | `/run/secrets/foxauth.keyring`                |

### Keyring

Secrets the server must read back (application secrets, sign-in provider credentials, the SMTP password,
private signing keys, authenticator secrets) are stored encrypted with the instance keyring. Supply it as
`KEYRING` or a keyring file; without one, first-run setup generates it, writing it to `keyring/` only when
that directory exists, and shows it once. Keep it in a secrets manager and back it up apart from the
database: a backup cannot be read without it. `bun run keyring add` and `bun run keyring write <kid>` rotate
it in two steps.

### Signing keys

Signing keys are stored in the database, not in an environment variable — every issuer's in the
`bucketKeys` area, the instance's included. The initial RS256 signing key is created when you
provision the schema (`bun run db:setup`); the server also generates and persists one automatically
if it starts against an empty store. Rotation needs no restart: generate a key (it is published
first), promote it to sign once every instance serves it, and retire the old one, which keeps
verifying for a day — in the console, the admin API, or over MCP (`jwks_generate`, `jwks_promote`,
`jwks_retire`). One key signs per algorithm, so RS256 and PS256 can sign side by side.

### Rate limiting

Requests are counted per calling origin and refused with `429` once an origin exceeds its allowance
inside a window. The refusal happens before the endpoint does any work, and carries `Retry-After`
with the seconds remaining; the body is the standard OAuth error shape, the admin plane's own shape,
or an HTML page, depending on which surface was addressed. No `RateLimit-*` headers are emitted —
they would tell a caller probing for the threshold exactly where it is.

Allowances are tiered by route class rather than being one blanket number, because a limit tight
enough to protect the token endpoint would refuse the console's asset burst:

| Class      | Applies to                                                                                                                         | Default       |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------- | ------------- |
| `strict`   | Token, authorization, dynamic registration, PAR, device, CIBA, and every end-user door that checks a secret or sends mail          | 60 / 60s      |
| `ordinary` | Everything not otherwise classified — userinfo, introspection, revocation, the admin API, MCP, the rest of the interaction screens | 300 / 60s     |
| `public`   | Static assets, discovery metadata, the key set, and every cross-origin preflight                                                   | 1200 / 60s    |
| exempt     | `GET /health` only — a refused liveness probe would take the machine out of the load balancer                                      | never counted |

All of it is settable from the admin console under **Settings → Rate limiting**, or directly on
`ApplicationConfig`. A change saved in the console applies at once, like every other server setting.

| Setting                       | Default     | Notes                                    |
| ----------------------------- | ----------- | ---------------------------------------- |
| `rateLimit.enabled`           | `true`      | Incident kill switch                     |
| `clientAddress.source`        | `automatic` | How the server is reached; see below     |
| `rateLimit.maxTrackedOrigins` | `10000`     | Per class; caps the limiter's own memory |
| `rateLimit.strict.max`        | `60`        | With `.windowSeconds`, default `60`      |
| `rateLimit.ordinary.max`      | `300`       | With `.windowSeconds`, default `60`      |
| `rateLimit.public.max`        | `1200`      | With `.windowSeconds`, default `60`      |

The server refuses to start if any of these is not a positive integer, rather than serving with
limiting silently absent or silently total.

**Who a request is counted against is decided once**, by `clientAddress.source`: a proxy header is believed only
on a connection from a proxy the choice trusts, because a caller can write any header. `automatic` (the default)
fits a server reached directly and one behind nginx, an Ingress or a load balancer on a private network, and reads
`X-Forwarded-For` from the right; `fly` reads Fly's own `Fly-Client-IP` (the shipped `fly.toml` needs it);
`cloudflare` and `listed` add Cloudflare's ranges or your own proxy addresses; `direct` believes no header. The
console card under the setting shows which address the server sees for you. See
[Behind a reverse proxy](https://foxauth.dev/docs/deploy/reverse-proxy/).

**Two properties to know before relying on this.** Counting is per instance and held in memory, so
with N machines serving concurrently the effective allowance is N times the configured value, and an
instance restart clears every counter. This is a resource protection — it bounds what one source can
cost the server — and not a security boundary. The limits that must hold absolutely are the
per-identity throttles: verification codes cap at five attempts, resends and password-reset requests
are cooldown- and daily-capped, and the password sign-in door has the brute-force throttle below —
all independently of anything here.

**Tuning.** Raise `strict.max` if a legitimate server-to-server integration behind one address, or
many users behind one corporate NAT, start seeing refusals. Raise `public.max` if the admin console
stutters while loading. Lower `maxTrackedOrigins` under memory pressure. Set `rateLimit.enabled` to
`false` to switch the whole thing off during an incident; it applies on save.

### Sign-in brute-force throttle

Failed password attempts are counted per project and address. Once an address reaches the cap, the
sign-in door is shut for that address and refuses every further attempt — **including one carrying
the correct password** — until the window ends. Each further exhaustion shuts it for longer, doubling
to the ceiling: 15 → 30 → 60 minutes by default, which holds a sustained attack to roughly 120
guesses a day. The counter is forgotten after 24 hours without a failure.

The refusal is the ordinary "invalid username or password" page. It never says that a throttle
exists, how many attempts remain, or when the door reopens, because saying any of it would tell an
attacker that the address they are guessing is real. For the same reason attempts are counted for
addresses that have no account at all — a counter's existence means somebody typed that address,
nothing more. And because the refusal happens before the account lookup, a refused attempt costs no
password hashing: a flood against one address stops being a CPU cost as well as stopping being a
guessing opportunity.

Unlike the per-origin limiter above, these counters are **persisted**, so the limit holds across
restarts and across every machine serving concurrently. That is what makes this a security boundary
rather than a resource protection — and why there is deliberately no switch to turn it off.

| Setting                              | Default | Notes                                                  |
| ------------------------------------ | ------- | ------------------------------------------------------ |
| `loginThrottle.failureCap`           | `5`     | Attempts per window; at most `100`                     |
| `loginThrottle.windowSeconds`        | `900`   | First lockout, and the base the curve doubles from     |
| `loginThrottle.windowCeilingSeconds` | `3600`  | Longest lockout; never below the first, never over 24h |

Two counters are cleared immediately rather than waiting out the window: a password that verifies,
and a **completed** password reset. The second is the escape hatch — consuming the emailed secret
proves control of the address, which is exactly what an attacker guessing passwords does not have —
so a locked-out user is never stuck waiting. Merely _requesting_ a reset clears nothing.

**A project that requires a one-time code stays at the first window** however often it is tripped: a
guessed password there does not sign anyone in, so the deeper lockouts buy little. This matters most
for the reserved Administrators project, whose operators sign in through this same door and have no
self-service reset to escape with — their worst case is a 15-minute wait, and the way to make that
door properly hard is to require the second factor on it (**Admins → Require an authenticator app**).

## Docker

Published image:

```bash
docker pull ghcr.io/redfox-soft/oauth-server-ts:latest
docker run -p 3000:3000 --env-file .env ghcr.io/redfox-soft/oauth-server-ts:latest
```

Run `bun run db:setup` against the same database once before the first start (the Compose file
above does this for you).

Every published image is signed over its digest, and carries an SBOM and a build provenance
attestation. The signing is keyless, so verification names the workflow that is allowed to have
produced it rather than a key:

```bash
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/RedFox-Soft/OAuth-server\.ts/\.github/workflows/release\.yml@refs/tags/v' \
  ghcr.io/redfox-soft/oauth-server-ts:latest
```

Reading the SBOM, the build record and the signed SLSA provenance is
[three more commands](https://foxauth.dev/docs/security/assurance/#the-released-image-and-how-to-check-it-is-ours).

To build locally instead:

```bash
docker build -t oauth-server-ts .
docker run -p 3000:3000 --env-file .env oauth-server-ts
```

## Endpoints

**Most endpoints are governed by a feature flag, and a flag that is off means the endpoint is not
served at all** — not merely that discovery stops advertising it. The refusal is deliberately
indistinguishable from a path the server does not have, so if a request below returns `404`, check the
flag before suspecting a defect. Flags are set in the admin console under **Settings**, or directly on
`ApplicationConfig`, and a change saved in the console applies at once.

### Always available

| Endpoint                                       | Description                                                                                                               |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `GET  /health`                                 | Liveness probe                                                                                                            |
| `GET  /.well-known/openid-configuration`       | OpenID Connect discovery document (contents reflect enabled capabilities)                                                 |
| `GET  /.well-known/oauth-authorization-server` | Authorization server metadata for plain OAuth clients (RFC 8414); the same document minus the OpenID-Connect-only members |
| `GET  /.well-known/security.txt`               | Security contact and disclosure policy (RFC 9116)                                                                         |
| `GET  /jwks`                                   | JSON Web Key Set                                                                                                          |
| `GET, POST /auth`                              | Authorization endpoint                                                                                                    |
| `POST /token`                                  | Token endpoint                                                                                                            |

### Enabled by default

Flag-governed, but on unless you turn them off.

| Endpoint               | Description         | Flag                        |
| ---------------------- | ------------------- | --------------------------- |
| `GET, POST /userinfo`  | UserInfo endpoint   | `userinfo.enabled`          |
| `GET, POST /logout`    | RP-initiated logout | `rpInitiatedLogout.enabled` |
| `POST /logout/confirm` | Logout confirmation | `rpInitiatedLogout.enabled` |

### Opt-in

Absent from a default install until the flag is set.

| Endpoint                                         | Description                                        | Flag                             |
| ------------------------------------------------ | -------------------------------------------------- | -------------------------------- |
| `POST /par`                                      | Pushed Authorization Requests (RFC 9126)           | `par.enabled`                    |
| `POST /token/introspect`                         | Token introspection (RFC 7662)                     | `introspection.enabled`          |
| `POST /token/revocation`                         | Token revocation (RFC 7009)                        | `revocation.enabled`             |
| `POST /reg`                                      | Dynamic client registration (RFC 7591)             | `registration.enabled`           |
| `GET  /reg/:clientId`                            | Read a client's own registration                   | `registration.enabled`           |
| `PUT, DELETE /reg/:clientId`                     | Update / delete a registration (RFC 7592)          | `registrationManagement.enabled` |
| `POST /device/auth`                              | Device authorization (RFC 8628)                    | `deviceFlow.enabled`             |
| `GET, POST /device`                              | User-code entry page for the device flow           | `deviceFlow.enabled`             |
| `POST /backchannel`                              | Client-Initiated Backchannel Authentication (CIBA) | `ciba.enabled`                   |
| `POST, GET /mcp`                                 | Administration over MCP                            | `mcp.enabled`                    |
| `GET  /.well-known/oauth-protected-resource/mcp` | Protected resource metadata for `/mcp` (RFC 9728)  | `mcp.enabled`                    |
| `GET, POST /federation/callback`                 | Upstream identity provider callback                | `federation.enabled`             |
| `/scim/v2/*` (Users, Groups and discovery)       | SCIM 2.0 provisioning, at each project's address   | `scim.enabled`                   |
| `POST /global-token-revocation`                  | Okta Universal Logout, at each project's address   | `globalTokenRevocation.enabled`  |

Reading your own registration follows `registration.enabled` rather than
`registrationManagement.enabled`: the registration response hands the client that URI, so refusing the
read while registration is on would break the capability that issued it. Only the mutating methods
need the management flag.

### Route families

Reached by redirect or through the console rather than called directly, so these are described as
families rather than enumerated.

| Family                       | Entry point                                                                         | Description                                                                                                                                                       |
| ---------------------------- | ----------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| End-user interaction screens | `/ui/:uid/…`                                                                        | Login, consent, registration, TOTP challenge and enrolment, forgot-password, flow resume. The federation legs (`/ui/:uid/federation/…`) need `federation.enabled` |
| Email verification           | `/verify-email`                                                                     | Verify, code entry, resend                                                                                                                                        |
| Password reset               | `/reset-password`                                                                   | Self-service reset                                                                                                                                                |
| End-user account & security  | `/account/security`, `/account/passkey-setup`, `/account/apps`, `/account/services` | Passkey management, authenticator setup, connected apps & services                                                                                                |
| Administration console + API | `/admin`, `/admin/api`                                                              | Projects, teams, clients, administrators, end-users, federation providers, settings, SMTP, signing keys, audit trail, error store                                 |
| Static assets                | `/public/…`                                                                         | Console assets                                                                                                                                                    |

The interaction and self-service families are unconditional by design — a user locked out of their
account cannot be asked to wait for a capability toggle. The console is unconditional too, even though
`/mcp` is gated: switching MCP off must not take the console with it.

## Administration

The server administers itself. `GET /admin` is a console for projects, teams, OAuth clients,
administrators, end-users, upstream identity providers, settings, signing keys and an
append-only audit trail. Administrators sign in through an OpenID Connect flow against this server's
own issuer, so there is no second password store.

<p align="center">
  <img src="https://foxauth.dev/screenshots/admin-project-applications.png" alt="The administration console: a project's applications" width="900" />
</p>

### Administration from an AI agent (MCP)

The same management API is available to an AI agent over the Model Context Protocol, as an OAuth 2.1
protected resource of this server. It is **off by default** — the capability hands an agent the
authority of the administrator who authorized it, so a deployment should switch it on deliberately:

1. Open **Agent access** (`/admin/agent-access`) in the console — super administrators can enable the administrative MCP control plane in place (it applies on save), and every signed-in administrator gets ready-to-copy configs for Claude Code, Claude Desktop, Cursor, VS Code, Codex, and Antigravity, curated CIMD presets, and 24-hour blocked-attempt diagnostics.
2. Point your MCP client at `https://your-server/mcp` with client id **`admin-mcp`** and resource
   `https://your-server/mcp`. DPoP-bound access tokens are supported across MCP tool calls when `dpop.enabled` is on.

An agent then acts as the administrator who signed in, with exactly that account's permissions. Every
change it makes runs through the same routes, the same checks and the same audit trail as the console's,
and each audit entry names both the operator and the agent.

A few things it deliberately cannot do: **delete a project or a team**, **purge the fault
store**, and **change which client identities may administer the instance**. The deletions destroy a
container with nothing left afterwards to inspect, and the last is a privilege-escalation path, so they
stay console-only.
Everything else destructive takes two steps — the agent describes what would change and you confirm that
specific operation.

> **Which client identity works here.** The reserved `client_id` above always works and needs no setup
> beyond the toggle. An agent host that cannot be told a `client_id` can use this surface too, provided
> it identifies itself with an [OAuth Client ID Metadata
> Document](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03) — an
> HTTPS URL naming a document that describes it — and a super administrator has named that identity
> under **Agent access** in the console. A client that registered itself through Dynamic Client
> Registration cannot administer the instance under any configuration: its identity is minted on demand
> by whoever asked for it, so there is nothing an operator could meaningfully allowlist.

## Protecting your own MCP server

The same protocol surface works for an MCP server that is not this one. Declare it as a **protected
resource** of a project — its canonical URI, the scopes it recognises, how its tokens are verified —
and this server mints tokens whose audience is exactly that resource, with no code change here and no
restart. An agent host discovers it, signs your end-users in, and comes back with a token your MCP
server verifies against the `jwks_uri` its issuer's metadata names, without asking anything.

[**Protect your MCP server with OAuth**](https://foxauth.dev/docs/get-started/protect-your-mcp-server/)
walks it end to end — including what a correct refusal looks like, so you can tell "protected" from
"not reached yet".

## Conformance

Results measured against the [OpenID Foundation conformance suite](https://www.certification.openid.net/) on both the root issuer and named per-project issuers (path and hostname):

- **OIDC Core & Logout** (Config, Basic, Form Post, RP-Initiated Logout, Back-Channel Logout, 3rd-Party Initiated Login, and Relying Party Basic & Config): **0 server failures**.
- **FAPI 2.0 Security Profile** (4,049 conditions) and **FAPI 2.0 Message Signing** (5,445 conditions) with `private_key_jwt`, ES256, and DPoP: **0 failures** (hosted suite, v2.1.0).

These are self-run results on the hosted conformance suite; formal paid OpenID Foundation certification has not yet been applied for. See [CONFORMANCE.md](CONFORMANCE.md) for full plan tables, browser runs, and notes.

## Implemented Standards

The **Flag** column names the capability's governing flag; `—` means always on. See
[Features](#features) for defaults.

| Specification                                                                                                     | Description                                                                                                          | Flag                                              |
| ----------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| [OAuth 2.1](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1)                                          | The profile targeted (`draft-18` aligned): PKCE for all clients, exact redirect-URI matching, refresh-token rotation | —                                                 |
| [RFC 9700](https://datatracker.ietf.org/doc/html/rfc9700)                                                         | OAuth 2.0 Security Best Current Practice                                                                             | —                                                 |
| [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749)                                                         | OAuth 2.0 Authorization Framework                                                                                    | —                                                 |
| [RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636)                                                         | PKCE                                                                                                                 | —                                                 |
| [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519)                                                         | JSON Web Token (JWT)                                                                                                 | —                                                 |
| [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517)                                                         | JSON Web Key (JWK)                                                                                                   | —                                                 |
| [RFC 9068](https://datatracker.ietf.org/doc/html/rfc9068)                                                         | JWT Profile for OAuth 2.0 Access Tokens                                                                              | —                                                 |
| [OIDC Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)                                            | OpenID Connect Core                                                                                                  | —                                                 |
| [OIDC Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)                                  | OpenID Connect Discovery                                                                                             | —                                                 |
| [OIDC RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)                      | A client starts sign-out and gets the user back                                                                      | `rpInitiatedLogout.enabled`                       |
| [OIDC Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)                      | Clients told of sign-out server to server, and upstream providers' sign-outs received                                | `backchannelLogout.enabled`, `federation.enabled` |
| [RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414)                                                         | OAuth 2.0 Authorization Server Metadata                                                                              | —                                                 |
| [RFC 9207](https://datatracker.ietf.org/doc/html/rfc9207)                                                         | Authorization Server Issuer Identification                                                                           | —                                                 |
| [RFC 9470](https://datatracker.ietf.org/doc/html/rfc9470)                                                         | OAuth 2.0 Step-Up Authentication Challenge Protocol (`acr_values`, `max_age`, `insufficient_user_authentication`)    | —                                                 |
| [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707)                                                         | Resource Indicators                                                                                                  | `resourceIndicators.enabled`                      |
| [RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009)                                                         | OAuth 2.0 Token Revocation                                                                                           | `revocation.enabled`                              |
| [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662)                                                         | OAuth 2.0 Token Introspection                                                                                        | `introspection.enabled`                           |
| [RFC 9701](https://datatracker.ietf.org/doc/html/rfc9701)                                                         | JWT Response for OAuth Token Introspection                                                                           | `jwtIntrospection.enabled`                        |
| [RFC 9126](https://datatracker.ietf.org/doc/html/rfc9126)                                                         | Pushed Authorization Requests (PAR)                                                                                  | `par.enabled`                                     |
| [RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449)                                                         | DPoP, including nonces                                                                                               | `dpop.enabled`                                    |
| [RFC 7591](https://datatracker.ietf.org/doc/html/rfc7591)                                                         | Dynamic Client Registration                                                                                          | `registration.enabled`                            |
| [RFC 7592](https://datatracker.ietf.org/doc/html/rfc7592)                                                         | Dynamic Client Registration Management                                                                               | `registrationManagement.enabled`                  |
| [RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628)                                                         | Device Authorization Grant                                                                                           | `deviceFlow.enabled`                              |
| [RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523)                                                         | JWT bearer authorization grant, as updated by RFC 10070; also `jwt-dpop`                                             | `jwtBearer.enabled`                               |
| [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html)                                                         | JWT client authentication: the issuer is a client assertion's sole audience                                          | `clientAuth.issuerOnlyAudience` (on)              |
| [RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693)                                                         | Token Exchange, as the ID-JAG profile                                                                                | `tokenExchange.enabled`                           |
| [ID-JAG](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant)                   | Identity Assertion JWT Authorization Grant (-06), both roles: MCP enterprise-managed authorization                   | `jwtBearer.enabled`, `tokenExchange.enabled`      |
| [RFC 8705](https://datatracker.ietf.org/doc/html/rfc8705)                                                         | mTLS Client Authentication and Certificate-Bound Tokens                                                              | `mTLS.enabled`                                    |
| [RFC 9396](https://datatracker.ietf.org/doc/html/rfc9396)                                                         | Rich Authorization Requests                                                                                          | `richAuthorizationRequests.enabled`               |
| [RFC 9728](https://datatracker.ietf.org/doc/html/rfc9728)                                                         | OAuth 2.0 Protected Resource Metadata                                                                                | `mcp.enabled`                                     |
| [FAPI 2.0](https://openid.net/specs/fapi-security-profile-2_0-final.html)                                         | Financial-grade API Security Profile & Message Signing                                                               | `fapi.enabled`                                    |
| [IPSIE SL1](https://openid.github.io/ipsie-openid-sl1/draft-openid-ipsie-sl1-profile.html)                        | Interoperability Profiling for Secure Identity in the Enterprise (draft)                                             | `ipsieSl1.enabled`                                |
| [RFC 7643](https://datatracker.ietf.org/doc/html/rfc7643)                                                         | SCIM Core Schema                                                                                                     | `scim.enabled`                                    |
| [RFC 7644](https://datatracker.ietf.org/doc/html/rfc7644)                                                         | SCIM Protocol                                                                                                        | `scim.enabled`                                    |
| [CIBA](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html)                 | Client-Initiated Backchannel Authentication                                                                          | `ciba.enabled`                                    |
| [JARM](https://openid.net/specs/oauth-v2-jarm.html)                                                               | JWT-Secured Authorization Response Mode                                                                              | `responseMode.jwt.enabled`                        |
| [RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238)                                                         | TOTP second factor                                                                                                   | —                                                 |
| [WebAuthn Level 2](https://www.w3.org/TR/webauthn-2/)                                                             | Passkeys / FIDO2 sign-in and phishing-resistant authentication                                                       | per-project                                       |
| [Client ID Metadata Document](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document) | A client identified by a URL to a document it hosts (`-03`, recommended by MCP `2026-07-28`)                         | `clientIdMetadataDocument.enabled`                |

## Security

Report a vulnerability to **security@foxauth.dev** or through
[private vulnerability reporting](https://github.com/RedFox-Soft/OAuth-server.ts/security/advisories/new);
[SECURITY.md](SECURITY.md) has the scope, the response times and the safe harbour.

The same file says what stands behind the code: a published
[threat model](https://foxauth.dev/docs/security/threat-model/), CodeQL, dependency and container
scanning on every push and every week ([what runs and where to read it](https://foxauth.dev/docs/security/assurance/)),
[signed images with an SBOM and build provenance](https://foxauth.dev/docs/security/assurance/#the-released-image-and-how-to-check-it-is-ours),
and an [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/RedFox-Soft/OAuth-server.ts).
It also says what does not exist yet — no external audit, no paid bounty, no OpenID Foundation
certification — because a security page that only lists the good news is not one you can trust.

## Contributing

Questions and ideas go to [GitHub Discussions](https://github.com/RedFox-Soft/OAuth-server.ts/discussions):
Q&A for how-do-I, Ideas for proposals.

Contributions are welcome! Please open an issue or pull request. For significant changes, open an issue first to discuss your proposal.

## License

FoxAuth (OAuth-server.ts) is licensed under the [Functional Source License, Version 1.1, ALv2 Future
License](LICENSE) (`FSL-1.1-ALv2`) — the same license Sentry uses. In short: you may use, modify,
self-host and redistribute it for any purpose except offering it to others in a commercial product or
service that competes with it, and each version converts to the Apache License 2.0 two years after its release.

This project began in April 2025 as a fork of [node-oidc-provider](https://github.com/panva/node-oidc-provider)
by Filip Skokan, distributed under the MIT License. Its notice is preserved in [NOTICE](NOTICE).
