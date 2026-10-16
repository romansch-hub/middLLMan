# middLLMan — v2 Plan: Guardrails & Security (Lasso OSS parity)

Goal: give middLLMan the same feature set as the open-source part of
[Lasso Security](https://www.lasso.security/) — their MIT-licensed MCP Gateway
(`github.com/lasso-security/mcp-gateway`). Lasso's commercial platform
(Discover / Assess / Test / Enforce / Protect — shadow-AI discovery, red
teaming, intent security) is sales-gated and out of scope; the OSS gateway is
the reference feature set.

middLLMan is an LLM inference proxy; Lasso's OSS tool is an MCP gateway. The
feature mapping is direct — both are "one secured endpoint in front of many AI
backends" — and is spelled out below.

## Lasso OSS feature parity map

| Lasso OSS (MCP Gateway) feature | middLLMan v2 equivalent | Status |
|---|---|---|
| Plugin-based gateway fronting many backends, unified discovery, guardrails applied consistently to all traffic | Already the core product (many upstreams behind `/v1/*`, virtual keys). Adds: unified model catalog across upstreams + per-key/per-team model allowlists (the LLM analog of tool allowlists) | partial — extend |
| Basic guardrail: secret/token masking (12 built-in patterns) in requests and responses | **Secret masking guardrail**: regex library for cloud/provider API keys, tokens, private keys, JWTs, connection strings; rewrites request bodies, masks responses | new |
| Presidio guardrail: PII detection & masking | **PII guardrail**: Go-native (stdlib-only) detection + masking of emails, phones, SSNs, credit cards (Luhn-checked), IBANs, IPs. No Python/Presidio sidecar — see Decisions | new |
| Lasso guardrail: prompt-injection / jailbreak / harmful-content detection (paid API; OSS parity = local heuristics) | **Injection guardrail**: local heuristic detector — instruction override, role hijack, DAN-style jailbreaks, encoding obfuscation (base64/hex/rot13/homoglyph/zero-width), delimiter attacks, system-prompt extraction, toxicity/harmful content (keyword/heuristic). Actions: block / warn / log | new |
| Security Scanner: server reputation scoring (GitHub/NPM/Smithery), tool-description scanning, auto-block by risk threshold | **Upstream risk assessment**: per-upstream risk score + quarantine toggle, computed signals (TLS, auth required, reachable, model inventory anomalies) + admin-set score/notes; model-level risk flags in the catalog | new |
| Dashboard: all servers in one interface, risk scores, real-time status, performance metrics | **Security pages**: upstream risk table + health, model catalog, live guardrail event feed, per-owner consumption | new |
| Audit logging: detailed logs of every request/response per guardrail; tool-usage tracking | **Audit log**: every proxied request recorded with verdict (allowed/masked/blocked/warned), matched rules, owner, key, upstream, tokens, latency; filterable UI + CSV export | new |
| Centralized credential management (gateway holds upstream OAuth/shared credentials) | Already exists: encrypted upstream API keys + virtual keys | parity — nothing to do |
| Plugin architecture for custom guardrails | **Guardrail engine**: `Rule`/`Engine` abstraction, rule sets stored in DB, composable scopes (global → upstream → team → key) with precedence | new |

## Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Scope of v2 | Guardrails + audit + risk assessment + model catalog/allowlists on the existing LLM proxy path | Direct parity with Lasso's OSS gateway features; MCP-server pass-through is a separate product direction (see Open questions) |
| Guardrail engine | New `internal/guardrails` package: pure-Go rule registry + inspection pipeline, no external process | middLLMan ships as one static Go binary (`CGO_ENABLED=0`); a Python/Presidio sidecar would break the deployment model. Go regex + heuristics cover the OSS feature set |
| PII detection | Stdlib regex/heuristics (emails, phones, SSN, credit cards with Luhn check, IBAN, IP) | Presidio is Python; a Go-native detector keeps the single-binary promise. NER-based detection (names, addresses) is a possible later enterprise add-on |
| Request-side actions | block (403) + mask (rewrite body) + warn (log only), applied **before** QoS queueing | Blocking before the queue means malicious traffic never burns a fair-share slot; masking must happen before forwarding |
| Response-side actions | mask only for streaming (headers already sent — terminate-and-log is the worst case); block + mask for non-streaming (decided before `WriteHeader`) | Honest streaming semantics; SSE masking is per-event, chunk-boundary safe |
| Fail mode | Fail-open by default (guardrail error → allow + log); `MLLM_GUARDRAILS_FAIL_MODE=closed` opts into fail-closed | A security layer must never take down inference by accident; strict mode is explicit |
| Inspection size cap | Bodies larger than `MLLM_GUARDRAILS_MAX_BODY_BYTES` (default 10 MiB) skip inspection but are still proxied and metered | Bounds guardrail latency; Lasso advertises sub-50ms — we target the same order of magnitude |
| Audit vs metering | Separate `audit_events` table (security view) alongside `usage_events` (billing/QoS view) | Different retention, different queries, different consumers (security team vs finance) |
| Model allowlists | Per virtual key, with per-team fallback (key's list wins when set); `NULL` = all models allowed | The LLM analog of Lasso's per-identity tool allowlists; finest grain is the key |
| Editions | All v2 features are OSS | Guardrails are the security differentiator of the OSS product; enterprise could later gate managed policy packs / SIEM export (not planned) |
| Performance budget | Guardrail inspection p99 < 20ms for bodies < 1 MiB; measured in tests | Lasso markets sub-50ms classification; we stay comfortably inside that |

## Architecture

```
client ── Bearer mllm_… ──► middLLMan ──► guardrails (request) ──► rate limits (v2.5) ──► QoS queue
                                                              │
                              ┌─────────────────────────────┘
                              ▼
                    upstream inference server
                              │
                              ▼
                    guardrails (response: mask) ◄── SSE-aware / buffered
                              │
                              ▼
                    audit_events + usage_events (PostgreSQL)
```

Proxy path changes in `internal/server/proxy.go`:

1. Auth (unchanged) → 2. read request body (moved up from `forwardToUpstream`)
   → 3. **model allowlist check** (403 on non-allowed model) → 4. **request
   guardrails** (block → 403 + audit; mask → rewrite body; warn → audit) →
   5. rate limits (v2.5 B1/B2) → hard-cap + QoS queue (the queue closure
   captures the rewritten body) → 6. forward (`forwardToUpstream` now takes
   the pre-read body) → 7. **response guardrails** → 8. audit event insert
   (every request) alongside the existing usage recording.

The guardrail engine (`internal/guardrails`):

```go
type Verdict int // VerdictAllow, VerdictWarn, VerdictMask, VerdictBlock

type Finding struct {
    RuleID   int64
    RuleType string // "secret" | "pii" | "injection" | "toxicity" | "custom_regex" | "keyword"
    Kind     string // e.g. "aws_access_key", "email", "prompt_injection"
    Detail   string // human-readable, no raw secret material
    Span     [2]int // byte offsets in the inspected text (for masking)
}

type Rule struct { /* id, type, pattern/kind, target (request|response|both), action, enabled */ }

type Engine struct { rules []Rule } // resolved per request from DB policy scope chain

func (e *Engine) InspectRequest(body []byte) (verdict Verdict, findings []Finding, masked []byte)
func (e *Engine) InspectResponse(body []byte) (verdict Verdict, findings []Finding, masked []byte)
```

Streaming response masking reuses the `sseUsageParser` pattern: buffer per
complete SSE event (`\n\n` boundary), rewrite the `data:` JSON payload, then
forward. Non-matching content passes through untouched.

## Data model (migration 000006)

```sql
-- 000006_guardrails.sql

CREATE TABLE guardrail_policies (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    scope_type  TEXT NOT NULL CHECK (scope_type IN ('global','upstream','team','key')),
    scope_id    BIGINT,              -- NULL for global
    enabled     BOOLEAN NOT NULL DEFAULT true,
    priority    INTEGER NOT NULL DEFAULT 0,  -- higher wins on conflict
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (scope_type, scope_id, name)
);

CREATE TABLE guardrail_rules (
    id          BIGSERIAL PRIMARY KEY,
    policy_id   BIGINT NOT NULL REFERENCES guardrail_policies(id) ON DELETE CASCADE,
    type        TEXT NOT NULL CHECK (type IN ('secret','pii','injection','toxicity','custom_regex','keyword')),
    kind        TEXT,                -- built-in kind, e.g. 'aws_access_key', 'email'; NULL for custom
    pattern     TEXT,                -- regex/keyword for custom rules
    target      TEXT NOT NULL CHECK (target IN ('request','response','both')),
    action      TEXT NOT NULL CHECK (action IN ('block','mask','warn','log')),
    mask_with   TEXT,                -- mask template, default '[REDACTED]'
    enabled     BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE audit_events (
    id                  BIGSERIAL PRIMARY KEY,
    virtual_key_id      BIGINT REFERENCES virtual_keys(id),
    owner_type          TEXT,            -- 'team' | 'user'; NULL for rejected-before-auth
    owner_id            BIGINT,
    upstream_server_id  BIGINT,
    method              TEXT NOT NULL,
    path                TEXT NOT NULL,
    verdict             TEXT NOT NULL CHECK (verdict IN ('allowed','warned','masked','blocked')),
    matched_rules       TEXT[],          -- rule kinds that fired
    prompt_tokens       BIGINT,
    completion_tokens   BIGINT,
    latency_ms          INTEGER,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ON audit_events (created_at);
CREATE INDEX ON audit_events (owner_type, owner_id, created_at);
CREATE INDEX ON audit_events (verdict, created_at);

-- Upstream risk assessment ("scanner" analog).
ALTER TABLE upstream_servers ADD COLUMN IF NOT EXISTS risk_score INTEGER;      -- 0-100, NULL = unrated
ALTER TABLE upstream_servers ADD COLUMN IF NOT EXISTS risk_notes TEXT;
ALTER TABLE upstream_servers ADD COLUMN IF NOT EXISTS quarantined BOOLEAN NOT NULL DEFAULT false;

-- Model allowlists (NULL = all models allowed).
ALTER TABLE virtual_keys ADD COLUMN IF NOT EXISTS model_allowlist TEXT[];
ALTER TABLE teams ADD COLUMN IF NOT EXISTS model_allowlist TEXT[];
```

Invariants:

- A quarantined upstream rejects all proxied traffic with 503 until the admin
  clears it (the "automatic blocking" analog of Lasso's scanner threshold).
- Policy scope precedence: key > team > upstream > global; within a scope,
  higher `priority` wins; conflicting actions resolve to the most severe
  (block > mask > warn > log).
- Audit events are written for every proxied request, including `allowed` —
  the audit log is the complete record, not just the violations.

## HTTP API additions

Admin (session cookie):

- `GET/POST /api/admin/guardrails/policies`, `PATCH/DELETE /api/admin/guardrails/policies/:id`
- `GET/POST /api/admin/guardrails/policies/:id/rules`, `PATCH/DELETE /api/admin/guardrails/rules/:id`
- `GET /api/admin/guardrails/kinds` — built-in rule kinds catalog (secret types, PII kinds, injection categories) for the UI
- `POST /api/admin/guardrails/test` — dry-run a rule set against a sample payload, returns findings without proxying (the "try before you enforce" loop)
- `GET /api/admin/audit?verdict=…&owner=…&rule=…&from=…&to=…&limit=…` — audit event query (JSON)
- `GET /api/admin/audit/export?…` — CSV export
- `GET /api/admin/catalog/models` — unified model inventory across upstreams (queries each upstream's `/v1/models`), with risk/quarantine flags
- `PATCH /api/admin/upstreams/:id` — extended with `risk_score`, `risk_notes`, `quarantined`
- `PATCH /api/admin/keys/:id`, `PATCH /api/admin/teams/:id` — extended with `model_allowlist`

Proxy (bearer key):

- Request-side block → `403` with `{"error": "blocked by guardrail policy", "rules": [...]}`
- Model allowlist violation → `403` with `{"error": "model not allowed for this key"}`
- Quarantined upstream → `503` with `{"error": "upstream quarantined by administrator"}`
- Masked requests/responses carry `X-middLLMan-Guardrails: masked(<rule-kinds>)`;
  warned requests carry `X-middLLMan-Guardrails: warned(<rule-kinds>)`

## Pages

```
/app/security            Security overview: event counts by verdict, top rules,
                         top owners, upstream risk table with quarantine toggles
/app/security/policies   Guardrail policy + rule CRUD (scope, target, action)
/app/security/audit      Audit log viewer (filters, pagination, CSV export)
/app/security/catalog    Unified model catalog across upstreams
```

Nav: new "Security" section in `DashboardLayout` (overview, policies, audit,
catalog). Existing pages unchanged except Providers/Keys/Teams/Budgets gaining
the new fields (risk/quarantine on Providers; allowlist on Keys and Teams).

## Security notes

- Guardrail findings and audit rows never store the matched secret/PII
  material — only rule kind, offsets, and a detail string. The masked body is
  the only place redaction appears.
- Masking rewrites JSON structurally (parse → rewrite message content strings
  → re-encode) rather than regex-replacing the raw body, so offsets and JSON
  validity are preserved. Non-JSON bodies fall back to regex masking.
- Response masking on SSE rewrites `data:` payloads per event; `data: [DONE]`
  and non-JSON events pass through.
- The guardrail test endpoint (`POST /api/admin/guardrails/test`) is
  admin-only and never touches upstreams.
- Fail-open logs include the guardrail error; fail-closed returns 500.

## Milestones

All nine milestones are shipped.

1. **Guardrail engine core** — `internal/guardrails`: `Verdict`/`Finding`/`Rule`/`Engine`,
   scope resolution (global → upstream → team → key), unit tests. No DB, no HTTP yet.
   *(shipped)*
2. **Secret + PII + toxicity rule library** — built-in kinds: AWS/GCP/Azure/GitHub/OpenAI/Slack
   tokens, private keys, JWTs, connection strings; emails, phones, SSNs, credit
   cards (Luhn), IBANs, IPs; keyword/heuristic toxicity (request + response
   targets, per v2.5 C1). JSON-aware masking + regex fallback. Unit tests.
   *(shipped)*
3. **Injection detector** — heuristic rule set (instruction override, role hijack,
   DAN/jailbreak, obfuscation: base64/hex/rot13/homoglyph/zero-width, delimiter
   attacks, system-prompt extraction). Unit tests with a labeled sample corpus
   seeded from the garak / promptfoo probe sets (v2.5 C2); the corpus pipeline
   is shared with the v3 red-team corpus (`docs/plan-v3-enterprise.md` milestone 4).
   *(shipped — 44-entry labeled corpus in `internal/guardrails/testdata`)*
4. **Schema (migration 000006)** — `guardrail_policies`, `guardrail_rules`,
   `audit_events`, upstream risk/quarantine columns, model allowlist columns.
   *(shipped — see partial unique indexes note below)*
5. **Policy + audit API** — admin CRUD for policies/rules, kinds catalog, test
   endpoint, audit query + CSV export. Handlers + tests. *(shipped)*
6. **Proxy integration** — body read moved before QoS; allowlist check; request
   guardrails (block/mask/warn); response guardrails (SSE-aware + buffered);
   audit event on every request; quarantine check. Integration tests with
   `cmd/mockupstream`. *(shipped)*
7. **Model catalog** — admin unified `/v1/models` aggregation across upstreams,
   risk flags, quarantine toggle in Providers UI. *(shipped — hybrid registry +
   live fetch, see notes below)*
8. **Security UI** — Security overview, Policies, Audit, Catalog pages; nav
   section; new fields on Providers/Keys/Teams pages. *(shipped)*
9. **Config + docs** — `MLLM_GUARDRAILS_*` env vars in `.env.example`, README
   features section, `llms.txt` update, latency benchmark test. *(shipped)*

## Implementation notes (shipped)

Decisions made while building M1–M9 that refine the plan above:

- **Audit/header kind vocabulary is the bare kind name** — `email`,
  `aws_access_key`, `keyword`. Custom rules report their type
  (`custom_regex`/`keyword`) as the kind. Headers look like
  `X-middLLMan-Guardrails: masked(email)`.
- **Migration 000006 uses partial unique indexes** for policy names: a global
  unique index on `name WHERE scope_id IS NULL`, and a scoped unique index on
  `(scope_type, scope_id, name) WHERE scope_id IS NOT NULL`. A plain `UNIQUE`
  treats NULLs as distinct, which would allow duplicate global policy names.
  Duplicate names surface as HTTP 409 via the Postgres unique violation.
- **Policy update is a full replace** (name/scope/enabled/priority, like
  `updateTeam`); rule update is a PATCH merge-then-validate; key update is a
  PATCH with pointer fields. An empty `model_allowlist` clears the list
  (normalized to NULL = all models).
- **Engine is built per request** (no cache): policy edits take effect
  immediately. Rule compile errors fail open (log + empty engine) by default;
  `MLLM_GUARDRAILS_FAIL_MODE=closed` rejects with 500 and audits
  `engine_error`. Policy-load (DB) errors are always 500.
- **Streaming response masking** (`sseMasker`) frames on all three SSE blank-line
  forms (`\n\n`, `\r\n\r\n`, `\r\r`) — deliberately broader than
  `sseUsageParser`'s `\n\n`-only framing — and preserves the original line
  endings. `data: [DONE]` and non-JSON events pass through. A blocking rule on
  a streaming response drops the offending event and terminates the stream
  (headers are already sent). The `X-middLLMan-Guardrails` header is set from
  the first chunk's verdict only.
- **Audit writes are deferred and race-safe**: one `audit_events` row per
  authenticated request, written after the response with
  `context.WithoutCancel` so client disconnects cannot lose the event;
  cancellation paths wait for the queued write before returning.
- **Model catalog is hybrid**: a bounded in-memory registry (max 1000 models
  per upstream) of models observed in proxied traffic, merged with a live
  parallel `/v1/models` fetch per upstream (3s timeout, per-upstream error
  capture). Observed models are flagged `observed: true`.
- **Performance**: request inspection measured at ~31 ms/MiB (36 MB/s) in
  `TestInspectRequestLargeBodyPerformance`; the test bound is 500 ms normally
  and 15 s under `-race` (build-tag `raceDetectorEnabled`).
- **LEFT JOIN scans use nullable targets** (`*string`/`*bool`) in
  `loadGuardrailPolicies`/`getGuardrailPolicy` — a policy with zero rules
  previously broke row scanning.

## Non-goals for v2

- MCP-server pass-through (proxying MCP/JSON-RPC backends as a new upstream
  type) — see Open questions
- Shadow-AI discovery, red teaming, intent/behavioral baselining (Lasso
  commercial pillars Discover/Assess/Test) — not part of the OSS tool
- NER-based PII (names/addresses), LLM-based classification — needs a model
  sidecar; possible enterprise add-on later
- SIEM export / webhook notifications for audit events — possible enterprise
  gate later
- Per-request guardrail overrides by end users (admin-managed only)
- Rate limiting — shipped in v1.x (v2.5 Milestone B); not a v2 item

## Open questions

1. **MCP pass-through**: should v2 also proxy MCP servers (a new upstream type
   speaking JSON-RPC, guardrails applied to tool calls/results — the literal
   Lasso gateway), or is the LLM-proxy feature set above the right scope?
   Recommendation: LLM-proxy scope for v2; MCP pass-through as v3.
