-- 000007_qos_parity.sql — v2.5 industry-parity QoS settings.
--
-- One migration carries the whole v2.5 B/D bundle (per
-- docs/plan-v2.5-industry-parity.md, Sequencing):
--   B1: per-key/per-team rate-limit settings (RPM/TPM)
--   B2: per-key/per-team concurrency caps (max_parallel_requests)
--   B3: budgets.owner_type gains 'key' (per-key budgets — the CHECK is
--       relaxed here so the B3 code needs no further migration)
--   D1: shadow flags on budgets and on rate limits (consumed when D1 lands)
--
-- Numbering note: 000006_guardrails.sql (v2) is not written yet; the
-- v2.5 line does not depend on v2, so this migration lands first.

-- B1: rate-limit settings. NULL = no limit; per dimension the key's value
-- wins and the team's value is the fallback (a team limit is shared by all
-- the team's keys).
ALTER TABLE virtual_keys ADD COLUMN IF NOT EXISTS rpm_limit BIGINT;
ALTER TABLE virtual_keys ADD COLUMN IF NOT EXISTS tpm_limit BIGINT;
ALTER TABLE teams ADD COLUMN IF NOT EXISTS rpm_limit BIGINT;
ALTER TABLE teams ADD COLUMN IF NOT EXISTS tpm_limit BIGINT;

-- B2: concurrency caps (the LiteLLM max_parallel_requests analog). NULL = no
-- cap; the key's value wins and the team's value is the shared fallback. The
-- dispatcher counts in-flight (dispatched) requests per scope; the cap is
-- checked at admission on the queued path (queue_bypass forwards directly
-- and is not counted).
ALTER TABLE virtual_keys ADD COLUMN IF NOT EXISTS max_parallel_requests BIGINT;
ALTER TABLE teams ADD COLUMN IF NOT EXISTS max_parallel_requests BIGINT;

-- D1: shadow mode (evaluate + log the would-be verdict, allow the request).
ALTER TABLE budgets ADD COLUMN IF NOT EXISTS shadow BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE virtual_keys ADD COLUMN IF NOT EXISTS rate_limit_shadow BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE teams ADD COLUMN IF NOT EXISTS rate_limit_shadow BOOLEAN NOT NULL DEFAULT false;

-- B3: per-key budgets — the budget owner may now be a virtual key. Key
-- consumption is read from usage_events via virtual_key_id (indexed), so
-- usage_events.owner_type is unchanged.
ALTER TABLE budgets DROP CONSTRAINT IF EXISTS budgets_owner_type_check;
ALTER TABLE budgets ADD CONSTRAINT budgets_owner_type_check
    CHECK (owner_type IN ('team', 'user', 'key'));
