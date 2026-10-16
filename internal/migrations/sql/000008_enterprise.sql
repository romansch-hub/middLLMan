-- 000008_enterprise.sql — v3 enterprise (docs/plan-v3-enterprise.md) plus the
-- license-gated half of v2.5 Milestone E (docs/plan-v2.5-industry-parity.md:
-- E1 reserved minimum shares, E2 upstream-spend budgets, E3 custom tier
-- definitions + tier-change audit).

-- ── v3 M1: admin roles (RBAC) ────────────────────────────────────────
ALTER TABLE admins ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'admin'
    CHECK (role IN ('viewer', 'operator', 'admin'));

-- ── v3 M2: per-model usage attribution (inventory) ───────────────────
ALTER TABLE usage_events ADD COLUMN IF NOT EXISTS model TEXT;
CREATE INDEX IF NOT EXISTS usage_events_model_idx ON usage_events (model, created_at);
-- The attempted model on audit rows powers shadow-usage reporting (allowlist
-- violations, blocked attempts). NULL on rows predating v3.
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS model TEXT;

-- ── v3 M4: red teaming ───────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS redteam_runs (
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

CREATE TABLE IF NOT EXISTS redteam_findings (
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
CREATE INDEX IF NOT EXISTS redteam_findings_run_idx ON redteam_findings (run_id);

-- Red-team usage is attributed to a pseudo-owner so it never skews team
-- budgets (docs/plan-v3-enterprise.md, Decisions).
ALTER TABLE usage_events ALTER COLUMN virtual_key_id DROP NOT NULL;
ALTER TABLE usage_events DROP CONSTRAINT IF EXISTS usage_events_owner_type_check;
ALTER TABLE usage_events ADD CONSTRAINT usage_events_owner_type_check
    CHECK (owner_type IN ('team', 'user', 'test'));

-- v2 audit_events gains the red-team link (table created in 000006).
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS redteam_run_id BIGINT REFERENCES redteam_runs (id);

-- ── v3 M6: intent & anomaly detection ────────────────────────────────
CREATE TABLE IF NOT EXISTS behavioral_baselines (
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

CREATE TABLE IF NOT EXISTS anomaly_events (
    id             BIGSERIAL PRIMARY KEY,
    owner_type     TEXT NOT NULL,
    owner_id       BIGINT NOT NULL,
    virtual_key_id BIGINT REFERENCES virtual_keys (id),
    kind           TEXT NOT NULL CHECK (kind IN ('volume', 'model_drift', 'time_anomaly', 'exfiltration')),
    score          DOUBLE PRECISION NOT NULL,
    detail         JSONB,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS anomaly_events_owner_idx ON anomaly_events (owner_type, owner_id, created_at);
CREATE INDEX IF NOT EXISTS anomaly_events_created_idx ON anomaly_events (created_at);

-- ── v3 M7: alerting / SIEM streaming ─────────────────────────────────
CREATE TABLE IF NOT EXISTS alert_channels (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    url_encrypted TEXT NOT NULL,               -- webhook URL, AES-GCM at rest
    events       TEXT[] NOT NULL,              -- 'blocked','warned','masked','anomaly'
    enabled      BOOLEAN NOT NULL DEFAULT true,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_fired_at TIMESTAMPTZ
);

-- ── v3 M5: behavioral specifications (Enforce pillar) ────────────────
CREATE TABLE IF NOT EXISTS behavioral_specs (
    id                     BIGSERIAL PRIMARY KEY,
    scope_type             TEXT NOT NULL CHECK (scope_type IN ('team', 'key')),
    scope_id               BIGINT NOT NULL,
    max_tokens_per_request BIGINT,
    allowed_from_hour      INTEGER,             -- 0-23, NULL = always
    allowed_to_hour        INTEGER,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (scope_type, scope_id)
);

-- ── v3 M8: compliance reports (metadata only; artifacts generated on demand)
CREATE TABLE IF NOT EXISTS compliance_reports (
    id          BIGSERIAL PRIMARY KEY,
    framework   TEXT NOT NULL,               -- 'owasp_llm_top10' | 'nist_ai_rmf' | 'soc2'
    period_from TIMESTAMPTZ NOT NULL,
    period_to   TIMESTAMPTZ NOT NULL,
    summary     JSONB NOT NULL,              -- per-control evidence counts
    generated_by BIGINT REFERENCES admins (id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ── v2.5 E1 (gated: qos_reservations): reserved minimum share per owner ─
-- A floor whales cannot crowd out; a reservation term in the fair-share
-- weight alongside the decay (docs/plan-v2.5-industry-parity.md, E1).
ALTER TABLE budgets ADD COLUMN IF NOT EXISTS reserved_share DOUBLE PRECISION NOT NULL DEFAULT 0;

-- ── v2.5 E2 (gated: upstream_budgets): platform spend per upstream ───
CREATE TABLE IF NOT EXISTS upstream_budgets (
    id                 BIGSERIAL PRIMARY KEY,
    upstream_server_id BIGINT NOT NULL REFERENCES upstream_servers (id) ON DELETE CASCADE,
    model              TEXT,                 -- NULL = all models on the upstream
    tokens_limit       BIGINT NOT NULL,
    period             TEXT NOT NULL CHECK (period IN ('monthly', 'daily')),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Partial unique indexes: one "all models" row per upstream, plus one row
-- per (upstream, model). A plain UNIQUE treats NULLs as distinct.
CREATE UNIQUE INDEX IF NOT EXISTS upstream_budgets_global_uq
    ON upstream_budgets (upstream_server_id) WHERE model IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS upstream_budgets_model_uq
    ON upstream_budgets (upstream_server_id, model) WHERE model IS NOT NULL;
CREATE INDEX IF NOT EXISTS upstream_budgets_upstream_idx ON upstream_budgets (upstream_server_id);

-- ── v2.5 E3 gated half (gated: tier_management): custom tier definitions
-- and tier-change audit. Tier assignment itself is OSS (000007 + teams.go);
-- these tables carry the enterprise management surface.
CREATE TABLE IF NOT EXISTS priority_tiers (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE,
    multiplier     DOUBLE PRECISION NOT NULL,
    reserved_slots INTEGER NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tier_change_audit (
    id             BIGSERIAL PRIMARY KEY,
    team_id        BIGINT NOT NULL REFERENCES teams (id),
    old_multiplier DOUBLE PRECISION,
    new_multiplier DOUBLE PRECISION NOT NULL,
    changed_by     BIGINT REFERENCES admins (id),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS tier_change_audit_team_idx ON tier_change_audit (team_id, created_at);
