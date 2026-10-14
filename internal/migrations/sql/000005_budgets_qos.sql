-- 000005_budgets_qos.sql — budgets, QoS upstream settings.

CREATE TABLE IF NOT EXISTS budgets (
    id                  BIGSERIAL PRIMARY KEY,
    owner_type          TEXT NOT NULL CHECK (owner_type IN ('team', 'user')),
    owner_id            BIGINT NOT NULL,
    tokens_limit        BIGINT NOT NULL,
    period              TEXT NOT NULL CHECK (period IN ('monthly', 'daily')),
    hard_cap_tokens     BIGINT,
    priority_multiplier DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (owner_type, owner_id)
);

-- QoS settings on upstream servers.
ALTER TABLE upstream_servers ADD COLUMN IF NOT EXISTS max_concurrent_requests INTEGER NOT NULL DEFAULT 0;
ALTER TABLE upstream_servers ADD COLUMN IF NOT EXISTS queue_bypass BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE upstream_servers ADD COLUMN IF NOT EXISTS max_queue_wait_seconds INTEGER;
