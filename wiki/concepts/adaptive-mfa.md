# Adaptive MFA (Risk-Based Step-Up) & Email OTP

Adaptive MFA adds transparent, fact-based step-up challenges to password sign-ins, conditional passkey sign-ins, and weak existing SSO sessions at `/auth` (`specs/155-adaptive-mfa-step-up`).

## Core Rules

1. **Explicit factual signals only (no opaque risk score)** — consistent with GDPR Art. 22 considerations in `wiki/concepts/network-facts.md`, every challenge is governed by explicit operator-selected signals:
   - `attacker_list`: FoxTrust known password-guessing attacker list (`passwordGuessing.mode: 'step_up'`).
   - `tor`, `vpn`, `hosting`: FoxTrust local network facts applied directly on OAuth/OIDC sign-ins.
   - `country`: ISO-2 country rules (`only` or `not`).
   - `new_country`, `new_device`: compared against the user's successful sign-ins in the last 90 days (`personActivity`), evaluated only when comparable history exists on both sides.
2. **Unconditional exclusions**:
   - **Federated sign-ins** are never challenged (upstream IdP owns authentication risk and MFA).
   - **Full phishing-resistant passkeys** are never downgraded or challenged.
3. **Timing & enumeration safety**:
   - Unfamiliar-context queries and step-up challenges execute strictly **after** password verification (and **before** the existing `user.totp` branch inside `afterKnowledge`).
4. **Fail-open resilience**:
   - If FoxTrust feeds are disabled, loading, stale, or unreadable, adaptive triggers skip silently rather than locking legitimate users out.
   - Unattributed, private, trusted proxy, and Cloudflare edge addresses are skipped via `listedCandidate()`.
5. **Factor ladder (single challenge per sign-in)**:
   1. Working full passkey (`/ui/:uid/step-up-passkey`, account-bound `PasskeyCeremony`, optional switch to TOTP).
   2. Enrolled TOTP authenticator app (`/ui/:uid/totp`).
   3. Password-only fallback (`email_otp` default when mail delivery is configured, or `totp_enroll`). Unverified accounts never receive Email OTP codes.
6. **Email OTP assurance**:
   - Stored in account-owned, 10-minute expiring `EmailOtpChallenge` as SHA-256 `codeHash`, max 5 attempts, 60s resend cooldown, max 3 resends.
   - Reports `amr: ['pwd', 'otp', 'mca', 'mfa']` (or `['pop', 'user', 'otp', 'mca', 'mfa']` after conditional passkey, using RFC 8176 §2 `mca` — multiple-channel authentication) with `acr: multi_factor`.
   - Never satisfies `phishing_resistant` or explicit authenticator-app requirements (`signIn.requireCode`).
7. **Rollout & observability**:
   - Per-project mode `off` (default) | `count` (dry-run observation) | `step_up`, reusing `passwordGuessing.exempt` CIDR ranges.
   - Tightening into or within `step_up` requires counted confirmation preview (`409`).
   - Allowed on the reserved `admin` project with lockout guard (hard `refuse` stays forbidden with `422`).
   - Non-PII daily counters flow into `SecurityTally`, `/admin/security`, Project Overview, and MCP read tools; closed-union `riskSignals` and `stepUpMethod` show on each user's Activity timeline.
