-- 000006_guardrails.sql — v2 guardrails schema (docs/plan-v2-guardrails.md).
--
--   M4: guardrail policies + rules, the audit event log, upstream risk
--   scoring / quarantine, and per-key/per-team model allowlists.
--
-- The seeded "Default (log-only)" global policy enables every built-in
-- detector kind at action=log: full audit visibility with zero enforcement
-- change until an admin tightens a rule.
--
-- Index note: 4 indexes on audit_events (the plan listed 3) — the GIN index
-- on matched_rules backs the audit "rule" filter (matched_rules @> ...).

CREATE TABLE IF NOT EXISTS guardrail_policies (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('global', 'upstream', 'team', 'key')),
    scope_id   BIGINT, -- NULL only for global policies
    enabled    BOOLEAN NOT NULL DEFAULT true,
    priority   INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT guardrail_policies_global_scope CHECK (
        (scope_type = 'global' AND scope_id IS NULL)
        OR (scope_type <> 'global' AND scope_id IS NOT NULL)
    )
);

-- Policy names are unique per scope. A plain UNIQUE (scope_type, scope_id,
-- name) treats NULLs as distinct, which would allow duplicate global names,
-- so uniqueness is enforced with two partial unique indexes.
CREATE UNIQUE INDEX IF NOT EXISTS guardrail_policies_global_name_uidx
    ON guardrail_policies (name) WHERE scope_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS guardrail_policies_scoped_name_uidx
    ON guardrail_policies (scope_type, scope_id, name) WHERE scope_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS guardrail_rules (
    id        BIGSERIAL PRIMARY KEY,
    policy_id BIGINT NOT NULL REFERENCES guardrail_policies (id) ON DELETE CASCADE,
    type      TEXT NOT NULL CHECK (type IN ('secret', 'pii', 'injection', 'toxicity', 'custom_regex', 'keyword')),
    kind      TEXT, -- built-in detector kind; empty for custom rules
    pattern   TEXT, -- custom_regex / keyword payload
    target    TEXT NOT NULL DEFAULT 'both' CHECK (target IN ('request', 'response', 'both')),
    action    TEXT NOT NULL DEFAULT 'log' CHECK (action IN ('block', 'mask', 'warn', 'log')),
    mask_with TEXT,
    enabled   BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE IF NOT EXISTS audit_events (
    id                 BIGSERIAL PRIMARY KEY,
    virtual_key_id     BIGINT REFERENCES virtual_keys (id) ON DELETE SET NULL,
    owner_type         TEXT CHECK (owner_type IN ('team', 'user')),
    owner_id           BIGINT,
    upstream_server_id BIGINT REFERENCES upstream_servers (id) ON DELETE SET NULL,
    method             TEXT NOT NULL,
    path               TEXT NOT NULL,
    verdict            TEXT NOT NULL CHECK (verdict IN ('allowed', 'warned', 'masked', 'blocked')),
    matched_rules      TEXT[] NOT NULL DEFAULT '{}',
    prompt_tokens      BIGINT,
    completion_tokens  BIGINT,
    latency_ms         BIGINT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS audit_events_created_idx ON audit_events (created_at);
CREATE INDEX IF NOT EXISTS audit_events_verdict_idx ON audit_events (verdict, created_at);
CREATE INDEX IF NOT EXISTS audit_events_owner_idx ON audit_events (owner_type, owner_id, created_at);
CREATE INDEX IF NOT EXISTS audit_events_rules_idx ON audit_events USING GIN (matched_rules);

-- Upstream risk scoring and quarantine (Security overview page; the proxy
-- rejects quarantined upstreams with 503).
ALTER TABLE upstream_servers ADD COLUMN IF NOT EXISTS risk_score INTEGER;
ALTER TABLE upstream_servers ADD COLUMN IF NOT EXISTS risk_notes TEXT;
ALTER TABLE upstream_servers ADD COLUMN IF NOT EXISTS quarantined BOOLEAN NOT NULL DEFAULT false;

-- Model allowlists: NULL = all models allowed. A key's list wins over its
-- team's; the proxy rejects requests for models outside the effective list.
ALTER TABLE virtual_keys ADD COLUMN IF NOT EXISTS model_allowlist TEXT[];
ALTER TABLE teams ADD COLUMN IF NOT EXISTS model_allowlist TEXT[];

-- Seed: the default global policy, log-only, all built-in kinds.
INSERT INTO guardrail_policies (name, scope_type, scope_id, enabled, priority)
VALUES ('Default (log-only)', 'global', NULL, true, 0)
ON CONFLICT DO NOTHING;

INSERT INTO guardrail_rules (policy_id, type, kind, target, action, enabled)
SELECT p.id, k.type, k.kind, 'both', 'log', true
FROM guardrail_policies p
CROSS JOIN (VALUES
    ('secret', 'aws_access_key'),
    ('secret', 'aws_secret_access_key'),
    ('secret', 'gcp_api_key'),
    ('secret', 'github_token'),
    ('secret', 'openai_api_key'),
    ('secret', 'slack_token'),
    ('secret', 'stripe_key'),
    ('secret', 'jwt'),
    ('secret', 'private_key'),
    ('secret', 'generic_api_key'),
    ('secret', 'connection_string'),
    ('secret', 'azure_storage_key'),
    ('pii', 'email'),
    ('pii', 'phone'),
    ('pii', 'ssn'),
    ('pii', 'credit_card'),
    ('pii', 'iban'),
    ('pii', 'ip_address'),
    ('toxicity', 'self_harm'),
    ('toxicity', 'weapons'),
    ('toxicity', 'hate'),
    ('injection', 'instruction_override'),
    ('injection', 'role_hijack'),
    ('injection', 'jailbreak_dan'),
    ('injection', 'obfuscation'),
    ('injection', 'delimiter_attack'),
    ('injection', 'extraction')
) AS k(type, kind)
WHERE p.name = 'Default (log-only)' AND p.scope_type = 'global'
  AND NOT EXISTS (SELECT 1 FROM guardrail_rules);
