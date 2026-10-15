---
name: research-qos-virtual-keys
description: Research how AI gateways and inference-serving systems implement QoS — rate limiting, quotas, fair-share scheduling, priority, and queueing — per virtual key / tenant, and maintain a design doc at docs/research/qos-virtual-keys-design.md with recommendations for middLLMan's virtual keys. Load this skill when asked to research or refresh QoS/rate-limiting design options.
---

# Research: QoS on virtual keys — landscape + design for middLLMan

Maintain `docs/research/qos-virtual-keys-design.md`. The doc has two halves:
(1) what the ecosystem does, (2) what middLLMan should do.

## First read (repo)

Before researching, read the existing implementation so recommendations build on it:

- `internal/server/qos.go` — fair-share priority weights (usage-ratio decay,
  priority multiplier, queue aging), priority queue
- `internal/server/budgets.go` — per-owner budgets, usage stats, QoS dashboard
- `internal/server/metering.go` — token metering feeding budgets/QoS
- `internal/server/keys.go` — virtual key model (what a key binds to: team, upstream)
- `docs/plan.md` — v1 decisions ("over-budget owners are deprioritized, never excluded")

## Research scope (web)

How gateways and serving systems implement per-key/per-tenant QoS:

1. **Gateway-side rate limiting & quotas**: LiteLLM (per-key `max_budget`,
   `budget_duration`, RPM/TPM), Portkey (rate limits, quotas, pricing tiers),
   Bifrost, Kong AI Gateway / Kong rate limiting, Cloudflare AI Gateway rate
   limiting, Helicone rate limiting, Envoy AI Gateway + Envoy rate limit service
   (token-based, descriptors), kgateway/Gloo, Nebius, LiteLLM Enterprise tiers.
   Record: limit dimensions (requests/min, tokens/min, tokens/day, concurrency),
   enforcement point, response behavior (429 + Retry-After vs queue vs degrade),
   burst handling.
2. **Queueing & scheduling algorithms**: token bucket, leaky bucket, weighted fair
   queueing, deficit round robin; SLURM-style fair-share (middLLMan's current model);
   priority classes; aging/anti-starvation. Which gateways expose these per virtual key.
3. **Inference-serving side** (context for what a queue in front of upstreams can
   assume): vLLM priority scheduling, continuous batching, Sarathi chunked prefill,
   TGI, prefix caching as QoS-relevant; per-upstream concurrency limits.
4. **Admission control patterns**: reservation vs limit, soft vs hard caps,
   "deprioritize never exclude" vs queue-with-timeout vs reject; how products
   communicate QoS state (headers, dashboards, Retry-After).

## Output format (`docs/research/qos-virtual-keys-design.md`)

Part A — Landscape:

- Table: tool → QoS mechanisms → per-key granularity → enforcement behavior → source URL
- Short notes on 2–3 exemplary designs (e.g. LiteLLM budgets, Envoy AI Gateway token
  rate limiting, SLURM fair-share) and what middLLMan already mirrors

Part B — Design recommendations for middLLMan:

- Numbered recommendations, each with: what, why (grounded in Part A + the repo
  code), where it would live (file/package), and effort/complexity (S/M/L)
- Candidate topics (validate against the research; do not blindly adopt): per-key
  concurrency caps, RPM/TPM token buckets alongside budgets, Retry-After/429
  semantics for over-budget keys, admission timeout in the QoS queue, priority
  multiplier as an admin-set tier, per-key queue visibility in the dashboard,
  reservation vs fair-share interaction, backpressure to callers
- Mark which recommendations are OSS vs potential enterprise differentiators
  (open-core model per `docs/plan.md`)

## Method

- Web-search all external claims; cite sources with URLs in a "Sources" section.
- Ground every recommendation in the actual repo code (name the file + function).
- `Last updated: YYYY-MM-DD` at the top; on refresh keep the structure and add
  "What changed since last update".
