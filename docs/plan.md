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
| Scope of v1 | Management UI + minimal pass-through proxy | No usage metering, rate limiting, or model routing in v1 |
| Backend | Go (stdlib net/http + pgx) + PostgreSQL | Single static binary (`CGO_ENABLED=0`) for self-hosting; stdlib net/http is purpose-built for proxies; fastest, most reliable iteration |
| Frontend | React + Vite + Tailwind SPA, embedded in the Go binary via `go:embed` | Modern minimal UI; same effort regardless of backend choice |
| Data model | Teams hold shared virtual keys; users hold personal keys; every key binds to exactly one upstream server | Supports both shared-team and individual usage |
| Invitations | Link-based; user sets a password on first visit and must be logged in to retrieve the key | Stronger than link-as-secret, without a full signup flow |
| Persistence | PostgreSQL via pgx/v5, SQL migrations embedded in the binary | Migrations ship inside the single binary — no external files needed at deploy time |
| Admin auth | Username + password (argon2id), server-side sessions in httpOnly cookies | Simple and revocable |
| Secrets at rest | Upstream API keys and virtual keys encrypted with AES-GCM; key from `MLLM_ENCRYPTION_KEY` env or an auto-generated key file on first run | |
| Invite delivery | Admin copies the invite link and sends it out-of-band (Slack, email, ...) | No mail server dependency in v1 |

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

## Data model

```sql
admins            id, username UNIQUE, password_hash, created_at
upstream_servers  id, name, base_url, api_key_encrypted, created_at
teams             id, name, created_at
users             id, email UNIQUE, password_hash, team_id REFERENCES teams NULL, created_at
virtual_keys      id, key_encrypted, label, upstream_server_id REFERENCES upstream_servers,
                  team_id REFERENCES teams NULL, user_id REFERENCES users NULL,
                  created_at, revoked_at NULL
invitations       id, token_hash, email, team_id REFERENCES teams NULL,
                  expires_at, used_at NULL, created_at
sessions          id, token_hash, subject ('admin'|'user'), subject_id, expires_at
```

Invariants:

- A virtual key belongs to exactly one of: a team (shared) or a user (personal).
- A virtual key is bound to exactly one upstream server.
- An invitation is single-use and expiring (default 7 days).

## Core flows

1. Admin registers an upstream server (name, base URL, optional API key).
2. Admin creates a team (optional) and an invitation for a team or an individual;
   copies the invite link and sends it out-of-band.
3. Invited user opens the link, sets a password, and is logged in. From `/me`
   they retrieve their virtual key(s): their personal key and/or their team's
   shared key(s).
4. The user calls the proxy: `POST /v1/chat/completions` with
   `Authorization: Bearer mllm_…`. Any `/v1/*` path is forwarded to the key's
   upstream (covers vLLM, Ollama, LiteLLM, llama.cpp-style servers), with
   streaming (SSE) pass-through.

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

## Pages

```
/            modern minimal landing: what it is, "Admin login", "Redeem invite"
/login       admin login
/invite/:t   redeem: set password → /me
/app         admin dashboard: upstreams · teams · virtual keys · invitations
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

1. Scaffold: Go module, docker-compose (app + Postgres), embedded SQL migrations, env config
2. Admin auth: first admin via `MLLM_ADMIN_USERNAME` / `MLLM_ADMIN_PASSWORD`, argon2id, DB sessions
3. SPA shell + landing page + admin login
4. Upstream servers + teams CRUD (API + UI)
5. Virtual keys + invitations + invite redeem flow (API + UI)
6. Proxy pass-through with streaming
7. Polish + Dockerfile + README

## Non-goals for v1

- Usage metering / analytics / cost tracking (schema leaves room for a request log later)
- Rate limiting, quotas, model routing/allowlists
- Email sending (invites are copied manually)
- User self-registration without an invitation
- Roles beyond a single admin
