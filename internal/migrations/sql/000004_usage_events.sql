-- 000004_usage_events.sql — token metering for QoS and budgets.

CREATE TABLE IF NOT EXISTS usage_events (
    id                 BIGSERIAL PRIMARY KEY,
    virtual_key_id     BIGINT NOT NULL REFERENCES virtual_keys (id) ON DELETE CASCADE,
    owner_type         TEXT NOT NULL CHECK (owner_type IN ('team', 'user')),
    owner_id           BIGINT NOT NULL,
    upstream_server_id BIGINT NOT NULL REFERENCES upstream_servers (id) ON DELETE CASCADE,
    prompt_tokens      BIGINT NOT NULL DEFAULT 0,
    completion_tokens  BIGINT NOT NULL DEFAULT 0,
    estimated          BOOLEAN NOT NULL DEFAULT false,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS usage_events_owner_idx ON usage_events (owner_type, owner_id, created_at);
CREATE INDEX IF NOT EXISTS usage_events_key_idx ON usage_events (virtual_key_id, created_at);
CREATE INDEX IF NOT EXISTS usage_events_upstream_idx ON usage_events (upstream_server_id, created_at);
