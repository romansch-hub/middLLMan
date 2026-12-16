# middLLMan
<img width="415" height="386" alt="image" src="https://github.com/user-attachments/assets/4f03608b-aecd-4e60-bd84-c5aa113bde4a" />

> A self-hosted MiddLLMan between AI inference servers and your users.

middLLMan, made by a German guy together with a French AI in Europe, is a self-hosted **AI inference proxy with API key management**. An
administrator registers one or more upstream inference servers (URL + optional
API key), issues **virtual keys** to teams or individuals, and invites users by
link. Users log in, retrieve their virtual key, and call any OpenAI-compatible
endpoint through middLLMan — the real upstream API key never leaves the server.

## Why middLLMan

- **Self-hosted, single binary** — one static Go binary (`CGO_ENABLED=0`) plus PostgreSQL. No runtime to install, no Docker required in production.
- **Virtual keys, not real keys** — users and teams receive `mllm_…` virtual keys; upstream API keys stay on the server, encrypted at rest.
- **Teams and invitations** — share one key per team or issue personal keys; onboard users with a single-use invite link.

## Features (v1)

- Admin authentication: username + password, argon2id hashing, server-side sessions in httpOnly cookies
- Upstream server registry: name, base URL, optional API key (encrypted at rest with AES-GCM)
- Teams: group users and share virtual keys
- Virtual keys: per-team (shared) in OSS, plus per-user (personal) in the enterprise edition; each bound to exactly one upstream server, revocable
- Invitations: single-use, expiring links; the invited user sets a password and logs in to retrieve their key(s)
- OpenAI-compatible pass-through proxy: any `/v1/*` request is forwarded to the key's upstream with the real API key; streaming (SSE) supported
- QoS and budgets: token metering per team/user, classic token budgets, and SLURM-style fair-share priority queues — over-budget owners are deprioritized, never excluded (optional hard cap available)
- Guardrails and security: scoped policies (global / provider / team / key) with built-in detectors for PII, secrets, prompt injection, and toxicity; actions block, mask, warn, or log on request and response bodies (SSE-aware masking); per-key and per-team model allowlists; provider risk scoring and quarantine; a per-request audit log with CSV export; unified model catalog across providers
- Modern minimal admin UI (React SPA embedded into the binary)
- Works with vLLM, Ollama, LiteLLM, llama.cpp server, and other OpenAI-compatible inference servers

## Editions

middLLMan uses an open-core model: one codebase, one binary. A signed license
unlocks the enterprise features at runtime.

| | OSS | Enterprise |
|---|---|---|
| Admin auth | Username + password (single admin) | Username + password, multiple admins with roles (viewer / operator / admin) |
| Upstream servers, teams, team-shared keys | Yes | Yes |
| Personal (user-specific) keys | — | Yes |
| End-user login | Password via invitation | Password via invitation or Entra ID SSO (OIDC) |
| Proxy pass-through + token metering | Yes | Yes |
| Guardrails, audit log, model catalog, upstream risk scoring | Yes | Yes |
| QoS: budgets, RPM/TPM limits, concurrency caps, fair-share priority, shadow mode | Yes | Yes |
| QoS: reserved shares, per-provider spend budgets, custom priority tiers | — | Yes |
| Security: AI inventory, posture assessment, red teaming, NL policies, intent detection, alerting, compliance reports | — | Yes |

Enterprise licenses are signed (Ed25519) and time-limited; provide them via the
`MLLM_LICENSE` or `MLLM_LICENSE_FILE` environment variables. Each license
carries an individual feature-flag list (`sso`, `personal_keys`, `admin_roles`,
`inventory`, `posture`, `redteam`, `nl_policies`, `intent`, `alerts`,
`compliance`, `qos_reservations`, `upstream_budgets`, `tier_management`); the
admin UI shows the active flags on the License page. See
[docs/plan.md](docs/plan.md#editions-and-licensing) for the full licensing design
and [docs/plan-v3-enterprise.md](docs/plan-v3-enterprise.md) for the enterprise
feature plan.

## How it works

1. The admin registers an upstream server (name, base URL, optional API key).
2. The admin creates a team (optional) and an invitation, then sends the invite link out-of-band (Slack, email, …).
3. The invited user opens the link, sets a password, and retrieves their virtual key(s) at `/me`.
4. The user calls middLLMan with their virtual key; middLLMan forwards the request to the upstream with the real API key and streams the response back.

```
user ── Bearer mllm_… ──► middLLMan ── Bearer <real key> ──► upstream inference server
                              │
                              ▼
                         PostgreSQL
```

### Proxy example

```bash
curl http://localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer mllm_your_virtual_key" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "your-model",
    "messages": [{"role": "user", "content": "Hello"}],
    "stream": true
  }'
```

Any `/v1/*` path is forwarded, e.g. `/v1/chat/completions`, `/v1/completions`,
`/v1/embeddings`, `/v1/models`.

## QoS and budgets

middLLMan does not exclude users when they exhaust their tokens — it
deprioritizes them.

- **Token metering**: every proxied request is counted in tokens (prompt + completion) and attributed to the owning team or user.
- **Budgets**: admins set a classic token budget per team or user (e.g. 10M tokens per calendar month).
- **Fair-share priority**: as consumption approaches and passes the budget, the owner's priority decays down to a 10% floor. Requests are queued per upstream server and dispatched highest-priority-first, so over-budget owners still get full access when capacity is free and only wait when others contend for the GPUs. Inspired by SLURM fair-share.
- **Optional hard cap**: an absolute ceiling per team/user; beyond it, requests are rejected with `429` and a `Retry-After` header (classic gateway behavior, off by default).

## Guardrails and security

middLLMan inspects every proxied request and response against admin-managed
guardrail policies, and records one audit event per request.

- **Policies and rules**: a policy is scoped (global, provider, team, or
  virtual key) and holds rules. Built-in detectors cover PII (emails, phones,
  SSNs, credit cards, IBANs, IPs), secrets (AWS/GCP/Azure/GitHub/OpenAI/Slack
  tokens, private keys, JWTs, connection strings), prompt injection/jailbreak,
  and toxicity; custom regex and keyword rules are supported too.
- **Actions**: `block` (403), `mask` (rewrite the body — JSON-aware for
  requests, per-SSE-event for streaming responses), `warn` (allow + audit),
  `log`. Request-side actions run before rate limiting and QoS queueing, so
  blocked traffic never burns a queue slot.
- **Model allowlists**: per virtual key, with per-team fallback (the key's
  list wins when set); empty means all models.
- **Provider risk**: risk score (0–100), notes, and a quarantine flag that
  rejects all traffic to a provider with 503.
- **Audit log**: verdict (allowed/warned/masked/blocked), matched rules,
  owner, provider, and token usage per request — filterable in the UI and
  exportable as CSV. Findings never store the matched secret material.
- **Fail mode**: guardrail engine errors fail open by default (allow + log);
  set `MLLM_GUARDRAILS_FAIL_MODE=closed` to reject instead.

See [docs/plan-v2-guardrails.md](docs/plan-v2-guardrails.md) for the full
design.

## Quick start

### Development (Docker)

```bash
git clone https://github.com/romansch-hub/middLLMan.git
cd middLLMan
docker compose up
```

This starts PostgreSQL 16 and the app (via `go run`, with a module cache
volume) on http://localhost:8080.

### Production (Docker)

```bash
docker compose -f docker-compose.prod.yml up -d --build
```

This builds a multi-stage image: the React SPA is built with Node, the Go
binary is compiled with `CGO_ENABLED=0`, and the final image is a distroless
static binary running as nonroot. Set `MLLM_ADMIN_USERNAME` and
`MLLM_ADMIN_PASSWORD` in a `.env` file or the environment.

### Without Docker

Requires a reachable PostgreSQL:

```bash
go run ./cmd/server
```

## Configuration

Environment variables (a `.env` file in the working directory is also read;
see `.env.example`):

| Variable | Default | Description |
|---|---|---|
| `MLLM_ADDR` | `:8080` | Address the HTTP server listens on |
| `MLLM_DATABASE_URL` | `postgres://middllman:middllman@localhost:5432/middllman?sslmode=disable` | PostgreSQL connection string |
| `MLLM_ADMIN_USERNAME` | — | Initial admin username (created on first run) |
| `MLLM_ADMIN_PASSWORD` | — | Initial admin password (created on first run) |
| `MLLM_ENCRYPTION_KEY` | generated key file | Base64-encoded 32-byte key; encrypts virtual keys and upstream API keys at rest |
| `MLLM_LICENSE` | — | Enterprise license string (alternative: `MLLM_LICENSE_FILE`) |
| `MLLM_LICENSE_FILE` | — | Path to a file containing the enterprise license |
| `MLLM_GUARDRAILS_FAIL_MODE` | `open` | `closed` rejects requests when the guardrail engine errors (default: allow + log) |
| `MLLM_GUARDRAILS_MAX_BODY_BYTES` | `10485760` (10 MiB) | Bodies over the cap are proxied and metered but not inspected |

TLS is terminated at a reverse proxy in front of the app; middLLMan itself
listens on plain HTTP internally.

## Architecture

- **Backend:** Go, stdlib `net/http`, `pgx/v5` for PostgreSQL
- **Frontend:** React + Vite + Tailwind SPA, embedded into the binary with `go:embed`
- **Migrations:** SQL files embedded in the binary, applied transactionally on startup
- **Secrets at rest:** AES-GCM (stdlib `crypto/aes`); passwords hashed with argon2id
- **Deployment:** single static binary (`CGO_ENABLED=0`), typically behind a TLS reverse proxy

## Project status

v1 is in active development. The full plan — decisions, data model, core flows,
HTTP API surface, and milestones — is in [docs/plan.md](docs/plan.md).

| Milestone | Status |
|---|---|
| 1. Scaffold (Go module, docker-compose, migrations, config) | Done |
| 2. Admin auth (argon2id, DB sessions) | Done |
| 3. SPA shell + landing page + admin login | Done |
| 4. Upstream servers + teams CRUD | Done |
| 5. Team-shared virtual keys + invitations + invite redeem | Done |
| 6. Proxy pass-through with streaming | Done |
| 7. Licensing core (signed licenses, feature gate) | Planned |
| 8. Enterprise: personal user keys | Planned |
| 9. Enterprise: Entra ID SSO | Planned |
| 10. Polish + Dockerfile + README + LICENSE | Done |
| 11. Token metering (usage events, streaming-aware counting) | Planned |
| 12. Budgets (per team/user allowances, admin UI, optional hard cap) | Done |
| 13. QoS dispatcher (priority queues, fair-share weights, dashboard) | Done |

## Development

```bash
docker compose up                          # Postgres + app (go run, module cache volume)
go build ./...                             # build all packages
go vet ./...                               # vet
go test ./...                              # tests
cd web && npm install && npm run build     # build the SPA into internal/web/dist
cd web && npm run dev                      # frontend dev server (proxies /api to :8080)
```

Layout:

```
cmd/server/           entrypoint: config → connect → migrate → serve
internal/config/      environment configuration
internal/db/          PostgreSQL connection pool
internal/migrations/  embedded SQL migrations + runner
internal/server/      HTTP router (health, API, proxy)
internal/web/         embedded SPA build output (dist/, built from web/)
web/                  React + Vite + Tailwind SPA source
docs/plan.md          v1 plan
```

## Documentation

- [docs/plan.md](docs/plan.md) — v1 plan: decisions, data model, core flows, HTTP API, milestones
- [llms.txt](llms.txt) — machine-readable index of this repository for AI assistants

## Contributing

Issues and pull requests are welcome.

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
