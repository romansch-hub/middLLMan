---
name: research-ai-gateways
description: Research the AI gateway landscape — open-source and enterprise/commercial gateway tools and their features (routing, load balancing, rate limiting, caching, guardrails, observability, cost controls, virtual keys) — and maintain a comparison doc at docs/research/ai-gateways-landscape.md with implications for middLLMan. Load this skill when asked to survey, update, or refresh AI gateway competitors and feature parity.
---

# Research: AI gateway landscape (OSS vs enterprise)

Maintain `docs/research/ai-gateways-landscape.md` in the middLLMan repo. This is a
recurring research artifact: the first run creates it, later runs update it in place.

## Scope

Survey AI/LLM gateway products in two groups:

1. **Open-source / self-hostable**: LiteLLM (proxy), Bifrost (maximhq), Portkey AI
   Gateway (OSS edition), Lasso MCP Gateway, Envoy AI Gateway (OSS), kgateway / Gloo
   AI Gateway (Solo), Higress, Kong AI Gateway (OSS plugin layer), Apache APISIX AI
   plugins, Helicone (OSS), one-api / new-api / Veloera (OSS proxy projects), and
   others you find. Verify each tool's license and hosting model with a web search
   before classifying it.
2. **Enterprise / commercial / managed**: Portkey (managed), Kong (enterprise),
   Cloudflare AI Gateway, Helicone Cloud, TrueFoundry, Nebius AI Gateway, LiteLLM
   Enterprise, and hyperscaler reference points (AWS Bedrock inference profiles,
   Azure, Vertex). Only include observability vendors (Braintrust, Langfuse, ...) if
   they offer actual gateway/proxy features.

## Feature matrix

For each tool, research and record (write `—` when not found; never invent features):

- License / edition model (OSS vs commercial vs open-core)
- Deployment model (single binary, sidecar, k8s operator, SaaS)
- Multi-upstream routing & load balancing (round-robin, latency-based, cost-based)
- Rate limiting & quotas (per-key, per-tenant; RPM/TPM; token buckets)
- Caching (exact, semantic)
- Guardrails integration (cross-reference the research-guardrails skill)
- Fallbacks & retries across providers
- Observability (logs, traces, token/cost metering, dashboards)
- Virtual keys / API key management & tenancy model
- Notable differentiators

## Output format (`docs/research/ai-gateways-landscape.md`)

- Title + `Last updated: YYYY-MM-DD`
- One comparison table per group (OSS, enterprise); rows = tools, columns = the
  feature matrix. Split into two or three narrower tables if one gets too wide.
- "Implications for middLLMan" section: 5–10 bullets mapping features onto the
  roadmap (v1: metering/budgets/QoS per `docs/plan.md`; v2: guardrails per
  `docs/plan-v2-guardrails.md`; v3: enterprise per `docs/plan-v3-enterprise.md`).
- "Sources" section: one line per tool with name + URL (official docs, GitHub, or
  pricing page).

## Method

- Web-search every tool; prefer official docs/GitHub/pricing pages over blogs.
- Cross-check license claims against the repo README or LICENSE file when in doubt.
- On refresh runs: keep the existing structure, update stale cells, add newly
  relevant tools, bump the date, and add a short "What changed since last update"
  list at the top.
- Flag uncertainty explicitly (e.g. "pricing as of 2026-10 — verify before publishing").
