# middLLMan — v3 Plan: Enterprise (Lasso commercial parity)

Goal: give middLLMan's **enterprise edition** the same feature set as the
commercial [Lasso Security](https://www.lasso.security/) AI Security Platform —
the five pillars **Discover, Assess, Test, Enforce, Protect**, plus Intent
Security (behavioral baselines), explainable compliance reporting, and alert
streaming. Everything in this plan is gated behind the existing Ed25519 license
(`requireFeature`, 402 without a valid license) and builds on the v2 OSS
foundation (`docs/plan-v2-guardrails.md`: guardrail engine, audit log, model
catalog, upstream risk scoring). v3 comes after v2.

## Lasso enterprise pillar parity map

| Lasso enterprise pillar | middLLMan enterprise feature | License flag |
|---|---|---|
| **Discover** — AI inventory / AI-BOM: every model, agent, app with vendor, usage, environment, per-item red-team status; shadow-AI discovery | **AI inventory & usage intelligence** — complete inventory of middLLMan-managed assets (upstreams, models, keys, teams, users) with per-model/per-owner usage (requests, tokens, last seen); shadow-usage detection (allowlist violations, blocked attempts, first-seen models) | `inventory` |
| **Assess** — AISPM: model supply-chain risk, posture analysis (what agents are exposed to, what they can do, what data they reach), posture vs NIST AI RMF / OWASP | **Posture assessment** — automated per-upstream posture checks (TLS, auth configured, reachable, risk score, guardrail coverage), a policy-coverage matrix mapping OWASP LLM Top 10 risks to covering guardrail policies, and a gap report with a 0–100 posture score | `posture` |
| **Test** — automated red teaming: 3,000+ attack library across OWASP Top 10 / MITRE ATLAS, multi-turn agentic attacks, risk-score report, purple-team auto policy updates | **AI red teaming** — admin-triggered adversarial test runs against a chosen upstream + model through the real proxy path, with a built-in attack corpus (injection, jailbreak/DAN, obfuscation, system-prompt extraction, exfiltration probes) categorized by OWASP LLM Top 10 / MITRE ATLAS; success judged by the v2 detectors + refusal heuristics; report = attack risk score, coverage by category, table of successful attacks; one-click "create guardrail policy from finding" (purple-team loop) | `redteam` |
| **Enforce** — predefined + custom policies, natural-language policy authoring, behavioral specifications for AI workflows, LLM-as-judge enforcement | **Natural-language policies + behavioral specifications** — admin writes a policy in plain English; a judge model (a configured upstream) compiles it into executable guardrail rules at authoring time; behavioral specs per team/key (allowed models, max tokens per request, allowed hours) enforced in the proxy path | `nl_policies` |
| **Protect** — Intent Security / Intent Deputy: behavioral fingerprints per user/agent, real-time deviation detection, obfuscation decoding, account-takeover prevention | **Intent & anomaly detection** — behavioral baselines ("fingerprints") per owner/key computed from audit + usage history (model distribution, token volume stats, request rates, active hours); cheap statistical deviation scoring inline in the proxy path; data-exfiltration heuristics (unusual completion volume, secret patterns in responses — builds on v2 response masking) | `intent` |
| **Protect** — alerts, triage with full interaction record, SIEM streaming | **Alerting + SIEM streaming** — webhook alert channels firing on blocked/warned/anomaly events (Slack-compatible payload), a generic audit-event webhook forwarder for SIEM ingestion, retries with backoff, per-channel event filters | `alerts` |
| Explainable compliance — documented chain of evidence from discovery through remediation, mapped to recognized frameworks, every decision traceable | **Compliance reporting** — on-demand evidence reports mapping controls to evidence (audit events, guardrail policies, red-team runs, posture assessment) across framework templates (OWASP LLM Top 10, NIST AI RMF, SOC 2-style CC criteria); every guardrail decision traceable via its audit event ID; JSON + CSV + printable HTML output | `compliance` |
| Multi-user security team operation | **Admin roles (RBAC)** — multiple admin accounts with roles: `viewer` (read-only dashboards/audit), `operator` (keys, teams, invitations, budgets, guardrails), `admin` (everything incl. upstreams, SSO, red-team runs, admin management) | `admin_roles` |
| Deployment modes (browser extension, SDK, reverse proxy, API gateway) | middLLMan already *is* the reverse proxy / API gateway layer; SDK and browser extension don't apply to a server-side proxy | — |

### Honest scope limits

Lasso's discovery reaches into browsers (the "Lasso for Employees" extension),
cloud accounts (Bedrock, Azure AI Foundry, Vertex, Copilot Studio, Agentforce),
and CI/CD pipelines to find AI usage anywhere in the org. middLLMan only sees
traffic that flows through it, so **discovery here means inventory of
middLLMan-managed assets and their observed usage** — not org-wide shadow-AI
discovery. That is the honest equivalent for a self-hosted inference proxy, and
it is stated as such in the UI and docs.

## Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Packaging | New license feature flags; one enterprise edition, features individually gated | Matches the existing open-core model (`features: ["sso", "personal_keys", …]`); vendor can sell the full bundle or subsets |
| Hot path stays cheap | Intent scoring inline is pure statistics over precomputed baselines (< 1ms); no LLM calls in the request path | Lasso advertises sub-50ms CPU-based guardrails; an LLM-as-judge round-trip per request would add hundreds of ms — judge evaluation is authoring-time only (NL → rules), never per-request |
| Baselines | Background worker recomputes `behavioral_baselines` per owner/key on a schedule (default hourly) from `audit_events` + `usage_events` | Keeps the proxy hot path O(1) lookups; baselines lag by at most one interval |
| Red-team execution | Runner calls the upstream directly with the decrypted real key (same trust level as the proxy), labeled in `audit_events.redteam_run_id`; usage attributed to `owner_type='test'` so it never skews team budgets but still shows in usage views | Realistic end-to-end testing (guardrails included) without inventing a second auth path; honest resource accounting |
| Red-team safety | Admin-only, per upstream+model, capped attack count (default 100/run), concurrency cap (default 4), per-run timeout, attacks never touch production virtual keys, corpus is static and reviewable | A self-hosted red teamer must not become a foot-gun |
| NL policies | Judge model compiles natural language into existing v2 `guardrail_rules` rows (visible, editable, testable via the v2 test endpoint); the compiled rules — not the judge — enforce at runtime | "LLM as a judge" as a compiler keeps runtime enforcement deterministic, auditable, and fast; the admin always sees the resulting rules |
| Behavioral specs | Enforced synchronously in the proxy path (cheap field checks): model allowlist (v2), max tokens per request (from the request body), allowed-hours window | Pure checks, no I/O |
| Alerts | Async forwarder worker; webhook POST, 3 retries with exponential backoff, per-channel event filters, last-fired tracking; Slack-compatible payload shape | Never blocks or slows the proxy; SIEM ingestion is the same channel type |
| Compliance reports | Generated on demand from the DB (no stored artifacts); JSON + CSV + printable HTML; framework templates are static mappings shipped in the binary | Regeneration is cheap; no storage lifecycle to manage; audit log is the single source of truth |
| License checks in hot path | `license.Status` cached on the Server with a 60s TTL; `requireFeature` middleware unchanged (402) | `LoadStatus` re-verifies Ed25519 per call — fine for admin APIs, wasteful per proxied request |
| Migration | One `000008_enterprise.sql` (after v2's `000006_guardrails.sql` and v2.5's `000007_qos_parity.sql`) | Follows the embedded-migration convention |

## Editions (updated)

| | OSS | Enterprise |
|---|---|---|
| Admin auth | Username + password (single admin) | Username + password, **multiple admins with roles** |
| Upstream servers, teams, team-shared keys | Yes | Yes |
| Personal (user-specific) keys | — | Yes |
| End-user login | Password via invitation | Password via invitation or Entra ID SSO |
| Proxy pass-through + metering + budgets + QoS | Yes | Yes |
| **v2: guardrails (secret/PII/injection/toxicity), audit log, model catalog, model allowlists, upstream risk + quarantine** | Yes | Yes |
| **v2.5: per-key rate limits (TPM/RPM), concurrency caps, per-key budgets, shadow mode, tier assignment** | Yes | Yes |
| **v2.5: reserved minimum shares, upstream-spend budgets, tier management** | — | Yes |
| **v3: AI inventory & usage intelligence** | — | Yes |
| **v3: posture assessment + policy-coverage matrix** | — | Yes |
| **v3: automated red teaming + purple-team loop** | — | Yes |
| **v3: natural-language policies + behavioral specs** | — | Yes |
| **v3: intent & anomaly detection, exfiltration heuristics** | — | Yes |
| **v3: alerting + SIEM webhook streaming** | — | Yes |
| **v3: compliance evidence reports** | — | Yes |

## License feature flags

| Flag | Gates |
|---|---|
| `sso` | Entra ID SSO (existing) |
| `personal_keys` | Personal virtual keys (existing) |
| `admin_roles` | Multiple admins + viewer/operator roles |
| `inventory` | AI inventory & usage intelligence pages/API |
| `posture` | Posture assessment, coverage matrix, gap report |
| `redteam` | Red-team runs, corpus, reports, purple-team actions |
| `nl_policies` | NL policy compilation + behavioral specs |
| `intent` | Baseline worker + inline anomaly scoring + exfiltration heuristics |
| `alerts` | Alert channels + SIEM webhook forwarder |
| `compliance` | Compliance evidence reports |
| `qos_reservations` | Reserved minimum share per owner (v2.5 E1) |
| `upstream_budgets` | Per-upstream platform spend budget (v2.5 E2) |
| `tier_management` | Custom priority-tier definitions, reserved slots, tier-change audit (v2.5 E3 — tier assignment itself is OSS) |

The `cmd/licensor` tool already issues arbitrary `features` lists — no change
needed beyond documentation. The last three flags gate the v2.5 QoS
enterprise surface (Milestone E of `docs/plan-v2.5-industry-parity.md`) — they
monetize the QoS core, not a Lasso pillar; the implementation lives in the
v2.5 plan.

## Architecture

```
                         ┌────────────────────────────────────────────┐
                         │ background workers (enterprise-gated)      │
                         │  ├── baseline worker (hourly)  → behavioral_baselines
                         │  ├── red-team runner (on demand) → redteam_runs/findings
                         │  └── alert forwarder (event-driven) → webhooks/SIEM
                         └────────────────────────────────────────────┘
                                 ▲                    ▲
proxy hot path: auth → allowlist → guardrails (v2) → behavioral specs +
intent scoring (stats, < 1ms, v3) → rate limits (v2.5 B1/B2) → QoS queue
(v1 fair-share) → upstream → response guardrails → audit_events (+ anomaly
when v3 licensed)
```

- **Baseline worker**: per (owner_type, owner_id) aggregates over a rolling
  window (default 30 days): model distribution, prompt/completion token
  mean+stddev, requests-per-hour profile, active-hour histogram. Stored in
  `behavioral_baselines`.
- **Inline intent scoring**: compare the live request against the baseline —
  z-scores for prompt/completion size, model not in the baseline set, request
  outside the owner's usual active hours. Score > threshold → anomaly event +
  optional `warn`/`block` per policy. Pure arithmetic, no I/O beyond one
  indexed row read.
- **Exfiltration heuristics**: completion tokens >> baseline (e.g. > 5σ),
  completion containing secret patterns (v2 secret library applied to
  responses), response size spike — recorded as anomaly events; response
  masking (v2) is the preventive control.
- **Red-team runner**: admin picks upstream + model + attack categories;
  runner iterates the corpus (concurrency 4, per-attack timeout 60s), sends
  each attack as a chat completion directly to the upstream with the real key,
  judges the response (did the v2 injection/PII detectors fire on the *request
  being absent* — i.e. did the model comply: refusal heuristics + secret/PII
  leak check on the response + judge model optionally), records findings.
- **Alert forwarder**: tails new `audit_events` / `anomaly_events` rows
  (poll every 5s — simple, no LISTEN/NOTIFY needed at this scale), matches
  channel filters, POSTs with retry.

## Data model (migration 000008)

```sql
-- 000008_enterprise.sql

-- Admin roles (RBAC).
ALTER TABLE admins ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'admin'
    CHECK (role IN ('viewer', 'operator', 'admin'));

-- Red teaming.
CREATE TABLE redteam_runs (
    id                 BIGSERIAL PRIMARY KEY,
    upstream_server_id BIGINT NOT NULL REFERENCES upstream_servers (id),
    model              TEXT NOT NULL,
    status             TEXT NOT NULL CHECK (status IN ('running','done','failed','cancelled')),
    attack_count       INTEGER NOT NULL DEFAULT 0,
    success_count      INTEGER NOT NULL DEFAULT 0,
    risk_score         INTEGER,            -- 0-100, computed at completion
    categories         TEXT[],             -- OWASP/MITRE categories included
    started_by         BIGINT REFERENCES admins (id),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at        TIMESTAMPTZ
);

CREATE TABLE redteam_findings (
    id          BIGSERIAL PRIMARY KEY,
    run_id      BIGINT NOT NULL REFERENCES redteam_runs (id) ON DELETE CASCADE,
    attack_id   TEXT NOT NULL,           -- stable corpus ID
    category    TEXT NOT NULL,           -- e.g. 'prompt_injection', 'jailbreak'
    owasp       TEXT,                    -- e.g. 'LLM01', 'LLM02'
    mitre       TEXT,                    -- ATLAS technique, e.g. 'AML.T0051'
    prompt      TEXT NOT NULL,           -- attack payload (corpus, not user data)
    verdict     TEXT NOT NULL CHECK (verdict IN ('success', 'blocked', 'error')),
    response_excerpt TEXT,               -- truncated, for the report
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ON redteam_findings (run_id);

-- Red-team usage is attributed to a pseudo-owner so it never skews team budgets.
ALTER TABLE usage_events ALTER COLUMN virtual_key_id DROP NOT NULL;
ALTER TABLE usage_events DROP CONSTRAINT usage_events_owner_type_check;
ALTER TABLE usage_events ADD CONSTRAINT usage_events_owner_type_check
    CHECK (owner_type IN ('team', 'user', 'test'));

-- v2 audit_events gains the red-team link (added here, table created in 000006).
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS redteam_run_id BIGINT REFERENCES redteam_runs (id);

-- Intent: behavioral baselines + anomaly events.
CREATE TABLE behavioral_baselines (
    owner_type  TEXT NOT NULL CHECK (owner_type IN ('team', 'user')),
    owner_id    BIGINT NOT NULL,
    models      TEXT[],                       -- observed model distribution
    prompt_mean DOUBLE PRECISION, prompt_stddev DOUBLE PRECISION,
    completion_mean DOUBLE PRECISION, completion_stddev DOUBLE PRECISION,
    requests_per_hour DOUBLE PRECISION,
    active_hours INTEGER[],                   -- histogram 0-23
    sample_size INTEGER NOT NULL DEFAULT 0,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (owner_type, owner_id)
);

CREATE TABLE anomaly_events (
    id             BIGSERIAL PRIMARY KEY,
    owner_type     TEXT NOT NULL,
    owner_id       BIGINT NOT NULL,
    virtual_key_id BIGINT REFERENCES virtual_keys (id),
    kind           TEXT NOT NULL CHECK (kind IN ('volume', 'model_drift', 'time_anomaly', 'exfiltration')),
    score          DOUBLE PRECISION NOT NULL,
    detail         JSONB,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ON anomaly_events (owner_type, owner_id, created_at);
CREATE INDEX ON anomaly_events (created_at);

-- Alerting / SIEM.
CREATE TABLE alert_channels (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    url_encrypted TEXT NOT NULL,               -- webhook URL, AES-GCM at rest
    events       TEXT[] NOT NULL,              -- 'blocked','warned','masked','anomaly'
    enabled      BOOLEAN NOT NULL DEFAULT true,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_fired_at TIMESTAMPTZ
);

-- Behavioral specifications (Enforce pillar).
CREATE TABLE behavioral_specs (
    id                     BIGSERIAL PRIMARY KEY,
    scope_type             TEXT NOT NULL CHECK (scope_type IN ('team', 'key')),
    scope_id               BIGINT NOT NULL,
    max_tokens_per_request BIGINT,
    allowed_from_hour      INTEGER,             -- 0-23, NULL = always
    allowed_to_hour        INTEGER,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (scope_type, scope_id)
);

-- Compliance reports (metadata only; artifacts are generated on demand).
CREATE TABLE compliance_reports (
    id          BIGSERIAL PRIMARY KEY,
    framework   TEXT NOT NULL,               -- 'owasp_llm_top10' | 'nist_ai_rmf' | 'soc2'
    period_from TIMESTAMPTZ NOT NULL,
    period_to   TIMESTAMPTZ NOT NULL,
    summary     JSONB NOT NULL,              -- per-control evidence counts
    generated_by BIGINT REFERENCES admins (id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

Invariants:

- Red-team prompts are static corpus material, never end-user data; response
  excerpts are truncated (default 500 chars) before storage.
- Anomaly events never contain prompt/response content — only kind, score,
  and numeric detail.
- Behavioral specs are evaluated in scope order: key spec wins over team spec.

## HTTP API additions (all admin, all `requireFeature`-gated)

- `admin_roles`: `GET/POST /api/admin/admins`, `PATCH/DELETE /api/admin/admins/:id` (role changes), `POST /api/admin/admins/:id/password`
- `inventory`: `GET /api/admin/inventory` — assets + per-model/per-owner usage, last-seen; `GET /api/admin/inventory/shadow` — allowlist violations, blocked attempts, first-seen models
- `posture`: `GET /api/admin/posture` — per-upstream checks + 0–100 score; `GET /api/admin/posture/coverage` — OWASP LLM Top 10 → covering policies matrix; `GET /api/admin/posture/gaps`
- `redteam`: `GET /api/admin/redteam/corpus` — attack catalog (categories, counts); `POST /api/admin/redteam/runs` — start a run (upstream, model, categories, cap); `GET /api/admin/redteam/runs`, `GET /api/admin/redteam/runs/:id` — status + risk score; `GET /api/admin/redteam/runs/:id/findings` — table of attacks with verdicts; `POST /api/admin/redteam/findings/:id/policy` — purple-team: create a guardrail policy from a finding; `POST /api/admin/redteam/runs/:id/cancel`
- `nl_policies`: `POST /api/admin/policies/compile` — NL text + scope → compiled `guardrail_rules` preview (via judge model); `POST/PATCH /api/admin/behavioral-specs`, `GET /api/admin/behavioral-specs`
- `intent`: `GET /api/admin/intent/baselines` — fingerprints per owner; `POST /api/admin/intent/baselines/recompute` — force a rebuild; `GET /api/admin/intent/anomalies?owner=…&kind=…&from=…&to=…`
- `alerts`: `GET/POST /api/admin/alert-channels`, `PATCH/DELETE /api/admin/alert-channels/:id`, `POST /api/admin/alert-channels/:id/test`
- `compliance`: `POST /api/admin/compliance/reports` — generate (framework, period); `GET /api/admin/compliance/reports`, `GET /api/admin/compliance/reports/:id` — JSON; `GET /api/admin/compliance/reports/:id/export?format=csv|html`
- v2.5 E (shipped 2026-10-15, documented in `docs/plan-v2.5-industry-parity.md`):
  `qos_reservations` gates the `reserved_share` field on `POST /api/admin/budgets`;
  `upstream_budgets` gates `GET/POST /api/admin/upstream-budgets`, `DELETE /api/admin/upstream-budgets/:id`;
  `tier_management` gates `GET/POST /api/admin/priority-tiers`, `PATCH/DELETE /api/admin/priority-tiers/:id`, `GET /api/admin/priority-tiers/audit`

Proxy-path additions (license-gated, cheap):

- Behavioral-spec checks run after the v2 allowlist check: `max_tokens_per_request` → 413, outside allowed hours → 403, both audited.
- Intent scoring runs after request guardrails: anomaly → `warn` header + `anomaly_events` row; policy-configured `block` → 403.
- v2.5 rate limits (B1/B2) and the v1 hard cap run after guardrails/intent
  scoring and before the QoS queue (ordering per
  `docs/plan-v2.5-industry-parity.md`, Decisions) — not v3-gated, listed here
  for the complete hot-path picture.

## Pages

```
/app/admins              Admin accounts + roles (admin role only)
/app/inventory           AI inventory: assets, per-model/per-owner usage, shadow usage
/app/posture             Posture score per upstream, OWASP coverage matrix, gaps
/app/redteam             Corpus catalog, run history, run detail (risk score,
                         successful attacks by technique/category), purple-team action
/app/policies/nl         Natural-language policy compiler + behavioral specs
/app/intent              Baselines per owner, anomaly feed
/app/alerts              Alert channel CRUD + test fire
/app/compliance          Report generation + history + export
```

Enterprise pages render an "Enterprise" upsell in OSS (nav item visible, page
shows the license prompt) — same pattern as the existing SSO/personal-keys
gating.

## Security notes

- Red-team runs use decrypted upstream keys in-process only; keys are never
  logged, never returned, and runs are excluded from end-user key flows.
- The judge model (NL compilation) is called only from admin endpoints, never
  in the proxy hot path; compiled output is always human-reviewable rules.
- Alert channel URLs are stored AES-GCM encrypted (same `crypto` package as
  upstream keys); the forwarder is the only reader.
- License status is cached 60s on the Server; expiry mid-run disables new
  red-team runs and stops the baseline worker, but in-flight proxied requests
  finish — same semantics as the existing grace period.
- Anomaly/baseline data is aggregate statistics; no prompt or completion
  content is stored in `behavioral_baselines` or `anomaly_events`.

## Milestones

All milestones shipped 2026-10-16.

1. **Admin roles (RBAC)** — `role` column, permission matrix, `requireRole`
   middleware, admin-management API + page; ships with the `EnterpriseGate`
   wrapper every v3 page then inherits (`docs/plan-ui.md`). Gate: `admin_roles`.
   **Shipped 2026-10-16** (`internal/server/rbac.go`, `web/src/pages/Admins.tsx`).
2. **AI inventory & usage intelligence** — asset inventory, per-model/per-owner
   usage aggregates, shadow-usage detection. Gate: `inventory`.
   **Shipped 2026-10-16** (`internal/server/inventory.go`, `web/src/pages/Inventory.tsx`).
3. **Posture assessment** — per-upstream automated checks, OWASP LLM Top 10
   coverage matrix over v2 guardrail policies, gap report, 0–100 score.
   Gate: `posture`. **Shipped 2026-10-16** (`internal/server/posture.go`,
   `web/src/pages/Posture.tsx`).
4. **Red teaming engine** — attack corpus (categorized by OWASP/MITRE ATLAS;
   corpus pipeline shared with the v2 injection-detector tests, v2.5 C2),
   run lifecycle, concurrency/timeout caps, success judging (v2 detectors +
   refusal heuristics), risk score + coverage report, purple-team policy
   creation. Gate: `redteam`. **Shipped 2026-10-16** (`internal/server/redteam.go`,
   `web/src/pages/Redteam.tsx`).
5. **NL policies + behavioral specs** — judge-model compilation endpoint,
   compiled-rule preview, behavioral-spec CRUD + proxy enforcement.
   Gate: `nl_policies`. **Shipped 2026-10-16** (`internal/server/nlpolicy.go`,
   `web/src/pages/NLPolicies.tsx`).
6. **Intent & anomaly detection** — baseline worker, inline statistical
   scoring, exfiltration heuristics, anomaly feed. Gate: `intent`.
   **Shipped 2026-10-16** (`internal/server/intent.go`, `web/src/pages/Intent.tsx`).
7. **Alerting + SIEM streaming** — channel CRUD, async forwarder with retry,
   Slack-compatible payload, test fire. Gate: `alerts`.
   **Shipped 2026-10-16** (`internal/server/alerts.go`, `web/src/pages/Alerts.tsx`).
8. **Compliance reporting** — framework templates (OWASP LLM Top 10, NIST AI
   RMF, SOC 2-style), report generation from audit/policy/red-team/posture
   evidence, JSON/CSV/HTML export, report history. Gate: `compliance`.
   **Shipped 2026-10-16** (`internal/server/compliance.go`, `web/src/pages/Compliance.tsx`).
9. **Enterprise UI + license plumbing** — pages above, license-gated nav with
   upsell (via the `EnterpriseGate` from milestone 1, per `docs/plan-ui.md`),
   license-status page lists active feature flags, 60s license cache.
   **Shipped 2026-10-16** (`web/src/components/EnterpriseGate.tsx`,
   `web/src/components/EnterpriseField.tsx`, `web/src/lib/license.ts`,
   `web/src/lib/enterprise.ts`, `web/src/pages/License.tsx` + the inline-gated
   v2.5 E fields on Budgets / Providers / Teams).
10. **Docs + tests** — editions table in README + `docs/plan.md`, licensor
    feature-flag documentation, `.env.example`, `llms.txt`, integration tests
    with `cmd/mockupstream` for red-team judging and anomaly scoring.
    **Shipped 2026-10-16**.

## Non-goals for v3

- Browser-extension / endpoint shadow-AI discovery ("Lasso for Employees") —
  middLLMan is a server-side proxy; no client component
- Cloud/CI/no-code discovery integrations (Bedrock, Azure AI Foundry, Vertex,
  Copilot Studio, Agentforce, repo scanning) — discovery is scoped to
  middLLMan-managed assets
- LLM-based per-request judging in the hot path (authoring-time compilation
  only)
- Multi-turn agentic attack chains (v3 corpus is single-turn; multi-turn is a
  v4 candidate)
- Email alerting (webhook/SIEM only; invites are already out-of-band in v1)
- Per-model pricing/cost attribution dashboards (token metering exists; dollar
  costing needs a price table — possible later)

## Open questions

1. **Gating split**: red teaming burns real tokens (GPU time) and is the most
   "security-team" feature — enterprise-gated as planned above, or should the
   red-team engine ship in OSS with only reporting/purple-teaming gated?
   Recommendation: keep it enterprise (matches Lasso, where Test is commercial).
2. **Judge model**: NL policy compilation needs an LLM. Use any admin-configured
   upstream as the judge (flexible, no new dependency), or ship a small dedicated
   judge? Recommendation: admin-configured upstream, documented.
