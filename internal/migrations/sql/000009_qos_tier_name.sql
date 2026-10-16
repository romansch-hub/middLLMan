-- 000009_qos_tier_name.sql — v2.5 E3 (gated: tier_management): the team's
-- budget row carries the assigned tier's name, so the Teams API can report
-- the exact tier (custom tiers are not recoverable from the multiplier
-- alone) and reserved-slot reservations (E1) can be re-resolved when the
-- team's keys change. NULL = no tier assigned via the Teams API (a custom
-- multiplier set through the Budgets API reports its built-in name or "").

ALTER TABLE budgets ADD COLUMN IF NOT EXISTS priority_tier TEXT;
