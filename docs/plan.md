# middLLMan — Version 1 Plan

middLLMan is a self-hosted middleman between AI inference servers and end users.
An administrator registers one or more upstream inference servers (URL + optional
API key), issues virtual keys to teams or individuals, and invites users via link.
Users log in, retrieve their virtual key, and call middLLMan's OpenAI-compatible
proxy endpoint; middLLMan forwards the request to the right upstream with the real
API key and streams the response back.

## Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Scope of v1 | Management UI + proxy with token metering, budgets, and QoS queueing | No rate limiting or model routing in v1; metering exists to feed budgets/QoS |
| Backend | Go (stdlib net/http + pgx) + PostgreSQL | Single static binary (`CGO_ENABLED=0`) for self-hosting; stdlib net/http is purpose-built for proxies; fastest, most reliable iteration |
| Frontend | React + Vite + Tailwind SPA, embedded in the Go binary via `go:embed` | Modern minimal UI; same effort regardless of backend choice |
| Data model | Teams hold shared virtual keys; every key binds to exactly one upstream server | Personal (user-specific) keys exist in the schema but are an enterprise feature |
| Editions | Open core: OSS (team keys, password auth) and Enterprise (Entra ID SSO, personal keys), unlocked by a signed license | One codebase, one binary; the license gates the enterprise features at runtime |
| QoS and budgets | Token metering + per-owner budgets + fair-share priority queues (SLURM-style); optional hard cap | The differentiator: over-budget owners are deprioritized, never excluded |
| Invitations | Link-based; user sets a password on first visit and must be logged in to retrieve the key | Stronger than link-as-secret, without a full signup flow |
| Persistence | PostgreSQL via pgx/v5, SQL migrations embedded in the binary | Migrations ship inside the single binary — no external files needed at deploy time |
| Admin auth | Username + password (argon2id), server-side sessions in httpOnly cookies | Simple and revocable |
| Secrets at rest | Upstream API keys and virtual keys encrypted with AES-GCM; key from `MLLM_ENCRYPTION_KEY` env or an auto-generated key file on first run | |
| Invite delivery | Admin copies the invite link and sends it out-of-band (Slack, email, ...) | No mail server dependency in v1 |
| OSS license | Apache-2.0 (`LICENSE` + `NOTICE` in the repo root) | Permissive with an explicit patent grant; standard for open-core products |

### Why Go

- Self-hosting: `CGO_ENABLED=0` produces a single static binary that runs in a
  scratch Docker image on any Linux host — no runtime, no glibc/musl concerns.
- Proxy core: the workload is I/O-bound; the stdlib `net/http` was built for
  exactly this, and streaming pass-through is simple, obviously-correct code.
- Development speed and reliability: seconds-long compiles, built-in testing,
  mechanical error handling, and no async/lifetime/Send-Sync footguns. The admin
  CRUD half (sessions, invites, teams, keys) builds fast and stays easy to verify.
  Iteration speed matters because development is largely automated — Go gives
  the fastest compile-test-fix loop.
- Contributors: Go has a much larger web-dev pool than Rust, which matters for a
  long-term self-hosted project.
- Stack: stdlib `net/http` with Go 1.22+ pattern routing, `pgx/v5` for Postgres,
  embedded SQL migrations, `golang.org/x/crypto/argon2` for passwords, stdlib
  AES-GCM for secrets at rest, `go:embed` for the SPA.

Rust was considered and set aside: its advantages (minimal memory, no GC) never
materialize for an I/O-bound CRUD+proxy app, while its costs (borrow-checker and
async friction on the streaming proxy, sqlx compile-time DB checks, thinner CRUD
ecosystem, slower compile loop) are paid on every iteration. TypeScript and
Python were set aside because they need a runtime installed on the host.

## Architecture

```
browser (admin / end user)
        │
        ▼
┌──────────────────────────┐
│  middLLMan (Go)          │
│  ├── /          SPA      │
│  ├── /api/*     REST API │
│  └── /v1/*      proxy    │
└──────────┬───────────────┘
           ▼
      PostgreSQL
```

Proxy path: `Authorization: Bearer mllm_…` → look up virtual key → resolve
upstream server + real API key → forward method/path/body → stream response back.

## Editions and licensing

Open core: one codebase, one binary. The same artifact serves both editions; a
signed license unlocks the enterprise features at runtime.

| | OSS | Enterprise |
|---|---|---|
| Admin auth | Username + password (single admin) | Username + password, multiple admins with roles (viewer / operator / admin) |
| Upstream servers, teams, team-shared virtual keys | Yes | Yes |
| Personal (user-specific) virtual keys | No | Yes |
| End-user login | Password set via invitation | Password via invitation **or** Entra ID SSO (OIDC) |
| Proxy (`/v1/*` pass-through) + token metering | Yes | Yes |
| Guardrails, audit log, model catalog, upstream risk scoring | Yes | Yes |
| QoS: budgets, RPM/TPM limits, concurrency caps, fair-share priority, shadow mode | Yes | Yes |
| QoS: reserved shares, per-provider spend budgets, custom priority tiers | No | Yes |
| Security: AI inventory, posture, red teaming, NL policies, intent, alerts, compliance | No | Yes |

### License artifact

- A license is a single string, delivered as a file (`MLLM_LICENSE_FILE`) or
  directly as an env var (`MLLM_LICENSE`). The admin UI shows license status.
- Payload (canonical JSON): `customer`, `customer_email`, `edition`
  (`"enterprise"`), `issued_at`, `expires_at`, `features`.
- Feature flags (individually gateable, so the vendor can sell subsets):
  `sso`, `personal_keys`, `admin_roles`, `inventory`, `posture`, `redteam`,
  `nl_policies`, `intent`, `alerts`, `compliance`, `qos_reservations`,
  `upstream_budgets`, `tier_management`.
- The payload is signed with Ed25519. The vendor's private key never ships;
  the binary embeds only the public key and verifies the signature on startup
  and on every gated request (verification is microseconds).
- Licenses are time-limited (subscription model) and renewable; a short grace
  period (default 7 days) keeps enterprise features active after expiry while
  the customer renews. Perpetual licenses are possible with a far-future
  `expires_at`.

### Issuing licenses

A small vendor tool ships with the repo: `cmd/licensor`. The vendor generates a
key pair once (`licensor init`), keeps the private key secret, and issues
licenses per customer:

    go run ./cmd/licensor issue \
        --customer "Acme Corp" --email billing@acme.com \
        --expires 2027-12-31 --key licensor.key

### Enforcement

- `internal/license` loads and verifies the license, exposes `Current()`
  (edition, valid, customer, expiry, feature set), and provides a gate helper.
- Gated API endpoints return `402 Payment Required` with a clear message;
  gated UI controls are hidden and replaced with an "Enterprise" upsell.
- On expiry the enterprise features lock while all OSS features keep working;
  the admin UI and logs show a prominent warning.
- Honest limitation: runtime gating is a trust boundary, not a hard technical
  barrier — a determined party could patch the check out of a self-built
  binary. If hard protection is ever required, the enterprise code moves to a
  private repository overlaid at build time.

### Entra ID / SSO (enterprise)

- End users log in via OpenID Connect against Microsoft Entra ID (authorization
  code flow with PKCE). Libraries: `coreos/go-oidc/v3` + `golang.org/x/oauth2`.
- Config (enterprise-gated admin UI, or `MLLM_OIDC_*` env): tenant ID, client
  ID, client secret; single tenant in v1.
- On callback the ID token is validated (issuer, audience, JWKS signature,
  expiry). The user is JIT-provisioned from the `email` claim; Entra `groups`
  claims map to teams via an admin-configured group-to-team mapping.
- SSO users can hold personal virtual keys — this is how the two enterprise
  features compose.
- Admin SSO is out of scope for v1; admins keep username + password.

### Data model impact

- The schema is unchanged: `virtual_keys` already supports `team_id` XOR
  `user_id`. Enforcement is in the service layer — OSS rejects personal-key
  creation (a team is required); enterprise allows both.
- Invitations stay team-based in OSS. Enterprise adds personal invites and
  SSO-provisioned users (no invite needed).
- New tables when implementing SSO (migration 000003_oidc.sql): `oidc_settings`
  (singular config row) and `team_group_mappings` (Entra group ID → team ID).

## QoS and budgets (the differentiator)

Other gateways answer one question: allowed or denied. middLLMan answers a
better one: how soon? The motivating scenario: a team running its own local
inference cluster burns through its token budget while the GPUs sit idle.
Classic gateways exclude that team (429) even though nobody else is waiting.
middLLMan instead reduces their priority — they keep full access when
capacity is free and wait only when others contend for it. This is SLURM's
fair-share idea applied to an inference proxy.

### Three layers

1. **Metering** — every proxied request is counted in tokens (prompt +
   completion) and attributed to the virtual key's owner (team or user).
2. **Budgets** — a classic token allowance per team or user per period
   (calendar month by default, daily optional), set by the admin.
3. **QoS priority** — the owner's consumption ratio drives a priority weight;
   requests are queued per upstream server and dispatched highest-weight
   first. QoS never rejects — it only delays, and only under contention.

### Weight function

usage_ratio = tokens consumed this period / budget

- ratio ≤ 0.5 → weight 1.0 (full priority)
- 0.5 < ratio ≤ 1.0 → linear decay 1.0 → 0.5
- ratio > 1.0 → linear decay 0.5 → 0.1 (reaching the floor at ratio 2.0)
- floor 0.1: over-budget owners keep 10% priority — served whenever the
  upstream has free capacity, last in line under contention
- admin `priority_multiplier` per owner scales the weight (e.g. paid tiers)
- aging: effective weight grows slightly with queue wait (default up to +0.5
  over 10 minutes), so sustained contention cannot starve low-priority owners

### Queue architecture

- One priority queue per upstream server; a team hammering upstream A never
  delays users of upstream B.
- Each upstream has `max_concurrent_requests` (0 = unlimited); a dispatcher
  goroutine per upstream acquires a slot, then pops the highest effective
  weight (FIFO within equal weight), then forwards and streams the response.
- The slot is held for the whole streaming response and released on
  completion; token usage is recorded at completion (partial usage on error).
- Queued requests hold the client connection; they carry
  `X-middLLMan-Queue-Position` and `X-middLLMan-Weight` headers. Client
  timeouts must account for queue wait.
- Optional `max_queue_wait_seconds` per upstream: requests waiting longer are
  rejected with 503 (default: unlimited).
- Per-upstream `queue_bypass` toggle for direct pass-through (e.g. dedicated
  single-tenant servers).

### Hard budget (classic, optional)

- Optional `hard_cap_tokens` per owner: beyond it, requests are rejected with
  `429` and a `Retry-After` header (seconds until the period resets).
- Default: no hard cap — budget exhaustion decays priority instead of
  excluding the owner. Admins who want classic gateway behavior set the cap.
- The hard-cap check runs at enqueue time and again at dispatch time.

### Token counting

- Preferred: the response `usage` field (`prompt_tokens`, `completion_tokens`,
  `total_tokens`) — present on non-streaming responses and on streaming
  responses with `stream_options.include_usage` (vLLM, Ollama, LiteLLM).
- Fallback: estimate — prompt tokens from request body content (~4 chars per
  token), completion tokens from streamed content length. Estimates are fine
  for QoS/budget purposes and are marked as such in the admin UI.
- Embeddings and other `/v1/*` endpoints report usage the same way.

### Admin controls and UI

- Set budget, period, hard cap, and priority multiplier per team/user.
- Set `max_concurrent_requests`, `queue_bypass`, and `max_queue_wait_seconds`
  per upstream.
- QoS dashboard: consumption vs budget per owner, current weights, queue
  depth and in-flight per upstream.

### Data model additions (migrations 000004 + 000005)

- `usage_events` (000004_usage_events.sql): id, virtual_key_id, owner_type
  ('team'|'user'), owner_id, upstream_server_id, prompt_tokens,
  completion_tokens, estimated (bool), created_at — indexed on
  (owner_type, owner_id, created_at)
- `budgets` (000005_budgets_qos.sql): id, UNIQUE(owner_type, owner_id),
  tokens_limit, period ('monthly'|'daily'), hard_cap_tokens (nullable),
  priority_multiplier (default 1), created_at
- `upstream_servers` gains (000005_budgets_qos.sql):
  `max_concurrent_requests` (default 0 = unlimited), `queue_bypass`
  (default false), `max_queue_wait_seconds` (nullable)

Consumption for the current period is computed lazily
(`SUM(usage_events) WHERE owner AND created_at >= period_start`) — no
background reset job needed.

## Data model

```sql
admins            id, username UNIQUE, password_hash, created_at
upstream_servers  id, name, base_url, api_key_encrypted, created_at,
                  max_concurrent_requests (default 0 = unlimited),
                  queue_bypass (default false), max_queue_wait_seconds (nullable)
teams             id, name, created_at
users             id, email UNIQUE, password_hash, team_id REFERENCES teams NULL, created_at
virtual_keys      id, key_encrypted, label, upstream_server_id REFERENCES upstream_servers,
                  team_id REFERENCES teams NULL, user_id REFERENCES users NULL,
                  created_at, revoked_at NULL
invitations       id, token_hash, email, team_id REFERENCES teams NULL,
                  expires_at, used_at NULL, created_at
sessions          id, token_hash, subject ('admin'|'user'), subject_id, expires_at
usage_events      id, virtual_key_id, owner_type ('team'|'user'), owner_id,
                  upstream_server_id, prompt_tokens, completion_tokens,
                  estimated (bool), created_at
budgets           id, UNIQUE(owner_type, owner_id), tokens_limit, period
                  ('monthly'|'daily'), hard_cap_tokens (nullable),
                  priority_multiplier (default 1), created_at
```

Invariants:

- A virtual key belongs to exactly one of: a team (shared, OSS) or a user
  (personal, enterprise only).
- A virtual key is bound to exactly one upstream server.
- An invitation is single-use and expiring (default 7 days).

## Core flows

1. Admin registers an upstream server (name, base URL, optional API key).
2. Admin creates a team (optional) and an invitation for a team or an individual;
   copies the invite link and sends it out-of-band.
3. Invited user opens the link, sets a password, and is logged in. From `/me`
   they retrieve their virtual key(s): their team's shared key(s) (OSS), plus
   their personal key in the enterprise edition. Enterprise users can also log
   in via Entra ID SSO instead of an invitation.
4. The user calls the proxy: `POST /v1/chat/completions` with
   `Authorization: Bearer mllm_…`. Any `/v1/*` path is forwarded to the key's
   upstream (covers vLLM, Ollama, LiteLLM, llama.cpp-style servers), with
   streaming (SSE) pass-through. Requests pass through the QoS dispatcher:
   queued per upstream at the owner's fair-share priority, dispatched
   highest-priority-first up to the upstream's concurrency limit, and metered
   in tokens on completion.

## HTTP API (v1)

Admin (session cookie):

- `POST /api/admin/login`, `POST /api/admin/logout`, `GET /api/admin/me`
- `GET/POST /api/admin/upstreams`, `PATCH/DELETE /api/admin/upstreams/:id`
- `GET/POST /api/admin/teams`, `PATCH/DELETE /api/admin/teams/:id`
- `GET/POST /api/admin/keys`, `POST /api/admin/keys/:id/revoke`
- `POST /api/admin/invitations`, `GET /api/admin/invitations`, `DELETE /api/admin/invitations/:id`

Public / end user:

- `GET /api/invitations/:token` — validate token, show team/email context
- `POST /api/invitations/:token/redeem` — set password, create user, return session
- `POST /api/users/login`, `POST /api/users/logout`, `GET /api/users/me`
- `GET /api/me/keys` — the logged-in user's keys (personal + team)

Proxy:

- `ANY /v1/*` — auth via `Authorization: Bearer <virtual key>`; 401 on
  unknown/revoked key, 502 on upstream failure.

Enterprise additions (gated by license, 402 without the feature flag):

- `GET /api/admin/license` — license status (edition, customer, expiry, feature flags, grace period)
- `GET /login/sso`, `GET /api/auth/sso/callback` — Entra ID OIDC login for end users (`sso`)
- Personal-key creation/retrieval endpoints return `402` without a valid license (`personal_keys`)
- `GET/POST/PATCH/DELETE /api/admin/admins*` — admin account + role management (`admin_roles`; admin role only)
- `GET /api/admin/inventory`, `GET /api/admin/inventory/shadow` — AI inventory + shadow usage (`inventory`)
- `GET /api/admin/posture`, `/api/admin/posture/coverage`, `/api/admin/posture/gaps` — posture score, OWASP coverage, gaps (`posture`)
- `GET/POST /api/admin/redteam/corpus|runs`, `GET /api/admin/redteam/runs/:id`, `/runs/:id/findings`, `POST /runs/:id/cancel`, `POST /findings/:id/policy` — red-team runs + purple-team policy creation (`redteam`)
- `POST /api/admin/policies/compile` — NL policy compilation via a judge model; `GET/POST /api/admin/behavioral-specs`, `PATCH /api/admin/behavioral-specs/:id` (`nl_policies`)
- `GET /api/admin/intent/baselines`, `POST /api/admin/intent/baselines/recompute`, `GET /api/admin/intent/anomalies` (`intent`)
- `GET/POST /api/admin/alert-channels`, `PATCH/DELETE /api/admin/alert-channels/:id`, `POST /api/admin/alert-channels/:id/test` (`alerts`)
- `GET/POST /api/admin/compliance/reports`, `GET /api/admin/compliance/reports/:id`, `GET /api/admin/compliance/reports/:id/export?format=csv|html` (`compliance`)
- `GET/POST/DELETE /api/admin/upstream-budgets` — per-provider token-spend budgets (`upstream_budgets`)
- `GET/POST /api/admin/priority-tiers`, `PATCH/DELETE /api/admin/priority-tiers/:id`, `GET /api/admin/priority-tiers/audit` — custom tier definitions + audit (`tier_management`)
- `POST /api/admin/budgets` accepts `reserved_share` — reserved minimum share in the fair-share weight (`qos_reservations`)

QoS and budgets (admin):

- `GET/POST /api/admin/budgets`, `PATCH/DELETE /api/admin/budgets/:owner` — per team/user budgets
- `GET /api/admin/usage?owner=…&from=…&to=…` — consumption events/aggregates
- `GET /api/admin/qos` — live view: weights, queue depths, in-flight per upstream
- `PATCH /api/admin/upstreams/:id` — includes `max_concurrent_requests`, `queue_bypass`, `max_queue_wait_seconds`

Client-facing QoS semantics:

- Queued requests carry `X-middLLMan-Queue-Position` and `X-middLLMan-Weight` headers
- Hard-cap exhaustion returns `429` with `Retry-After` (seconds until period reset)
- QoS deprioritization never rejects; it only delays under contention

## Pages

```
/            modern minimal landing: what it is, "Admin login", "Redeem invite"
/login       admin login
/invite/:t   redeem: set password → /me
/app         admin dashboard, nav grouped by concern:
             · traffic: overview · providers · teams · keys · budgets · usage & QoS
             · security: overview · policies · audit log · model catalog
             · enterprise (license-gated, upsell when unlicensed): inventory ·
               posture · red team · NL policies · intent · alerts · compliance
             · settings: invitations · SSO · license · admins
/me          end user: your virtual key(s) with copy button
```

## Security notes

- Passwords: argon2id.
- Sessions: random tokens, stored hashed in Postgres, httpOnly + SameSite
  cookies, server-side expiry and revocation.
- Invitation tokens: 32 random bytes, stored hashed, single-use, expiring.
- Virtual keys: format `mllm_<random>`, stored encrypted at rest, visible to the
  owning user (logged in) and the admin.
- Upstream API keys: stored encrypted at rest; never returned by the API after
  creation.
- TLS: terminate at a reverse proxy in front (documented); the app itself
  listens on plain HTTP internally.

## Milestones

1. Scaffold: Go module, docker-compose (app + Postgres), embedded SQL migrations, env config — done
2. Admin auth: first admin via `MLLM_ADMIN_USERNAME` / `MLLM_ADMIN_PASSWORD`, argon2id, DB sessions — done
3. SPA shell + landing page + admin login — done
4. Upstream servers + teams CRUD (API + UI)
5. Virtual keys (team-shared, OSS) + invitations + invite redeem flow (API + UI)
6. Proxy pass-through with streaming
7. Licensing core: `internal/license` (Ed25519 verify, status), `cmd/licensor` issue tool, `MLLM_LICENSE` / `MLLM_LICENSE_FILE`, gate middleware, admin license-status endpoint
8. Enterprise: personal (user-specific) virtual keys behind the license gate
9. Enterprise: Entra ID SSO — OIDC login, JIT user provisioning, group-to-team mapping (migration 000003_oidc.sql)
10. Polish + Dockerfile + README — LICENSE (Apache-2.0) and NOTICE are already in place
11. Token metering: usage_events (migration 000004_usage_events.sql), streaming-aware token counting, attribution to key owner — done
12. Budgets: budgets table, admin CRUD + UI, consumption views, optional hard cap with 429 + Retry-After (migration 000005_budgets_qos.sql) — done
13. QoS dispatcher: per-upstream priority queues, max-concurrent, fair-share weights with aging, queue headers, QoS dashboard (upstream QoS settings columns in migration 000005_budgets_qos.sql) — done
14. v2 guardrails: policy/rule engine, detectors, audit log, model catalog, upstream risk scoring, Security UI section — done (`docs/plan-v2-guardrails.md`, all 9 milestones)
15. v2.5 industry parity: RPM/TPM limits, concurrency caps, per-key budgets, shadow mode, per-owner queue visibility, enterprise QoS gates (reserved shares, upstream-spend budgets, tier management) — done (`docs/plan-v2.5-industry-parity.md`, milestones A–E)
16. v3 enterprise: RBAC, AI inventory, posture, red teaming, NL policies, intent detection, alerting, compliance reports, enterprise UI + license plumbing — done (`docs/plan-v3-enterprise.md`, all 10 milestones; UI per `docs/plan-ui.md`)

## Non-goals for v1

- Analytics dashboards / cost tracking beyond QoS consumption views (usage_events leaves room to add them)
- Rate limiting (requests-per-minute); model routing/allowlists
- Email sending (invites are copied manually)
- User self-registration without an invitation
- Roles beyond a single admin
- Admin SSO (admins keep username + password in v1)
- Seat or usage limits inside the license (edition + expiry + customer identity only)
- Hard anti-tamper protection for enterprise features (runtime gating only; a private-repo overlay is possible future hardening)
