# middLLMan — Competitive Research Digest

Last updated: 2026-10-15

Recurring competitive-research output for middLLMan, produced by the
`research-landscape` orchestrator (three serial tracks + this digest).
All external claims are sourced in each doc's Sources section; unknowns are
marked `—`.

## Research docs

| Doc | Summary | Last updated |
|---|---|---|
| [ai-gateways-landscape.md](ai-gateways-landscape.md) | AI/LLM gateway landscape, OSS vs enterprise: 14 open-source and 10 commercial/managed tools with feature matrices (routing, rate limits, caching, guardrails, observability, virtual keys), verified licenses, pricing as of 2026-10 | 2026-10-15 |
| [guardrails-landscape.md](guardrails-landscape.md) | Guardrail / LLM-security tooling landscape: 13 OSS and 12 commercial tools (PII, secrets, injection/jailbreak, toxicity, hallucination), mapped against the v2 plan (`docs/plan-v2-guardrails.md`) | 2026-10-15 |
| [qos-virtual-keys-design.md](qos-virtual-keys-design.md) | QoS-on-virtual-keys landscape (LiteLLM, Portkey, Bifrost, Kong, Cloudflare, Higress, Agent Router, SLURM, vLLM/TGI) + 10 numbered design recommendations grounded in `internal/server/qos.go` / `budgets.go` / `proxy.go` | 2026-10-15 |

## Digest

First run — no previous baseline, so this is the top takeaways.

### Top takeaways

1. **The fair-share QoS model is still unclaimed in OSS.** Every OSS gateway
   does budgets/rate limits as hard caps (LiteLLM `max_budget`, Bifrost
   budgets-and-limits, Portkey rate limits, Kong token quotas). middLLMan's
   "over-budget owners are deprioritized, never excluded" (SLURM-style
   fair-share in `internal/server/qos.go`) has no direct OSS equivalent.
2. **Token-based rate limiting (RPM/TPM per key) is table stakes.** LiteLLM
   (ITPM/OTPM per model), Portkey (per-minute token limits), Higress
   (`ai-token-rate-limit`), and Kong (AI Rate Limiting Advanced) all do it;
   middLLMan v1 deliberately deferred rate limiting and has no per-minute
   dimension today.
3. **Guardrails are becoming a gateway-layer commodity, and the market is
   consolidating.** LiteLLM (Lakera/Presidio integrations), Portkey, Kong,
   Higress and Cloudflare (free DLP) all ship them; Pangea→CrowdStrike,
   CalypsoAI→F5, promptfoo→OpenAI, Rebuff→ProtectAI, Portkey→Palo Alto
   Networks (now "Prisma AIRS AI Gateway"). The stable OSS niche is small
   and detection-focused.
4. **The OSS gateway field is consolidating too.** Gloo OSS is EOL
   2026-12-31 (donated to CNCF as kgateway); Envoy AI Gateway is now Agent
   Router (Agentic AI Foundation); new-api is AGPL-3.0 while one-api is
   MIT — verify licenses per repo, not per fork reputation.
5. **Enforcement conventions are converging on 429 + `Retry-After` (+
   `X-RateLimit-*` headers, Kong), queue-instead-of-reject "waiting rooms"
   (Kong throttling), and shadow mode for quota rollout (Agent Router
   QuotaPolicy).** middLLMan already emits `Retry-After` on hard-cap
   rejection and queue-position headers while queued.

### Top implications for the middLLMan roadmap

1. **Protect and productize the fair-share differentiator (v1).** It is the
   one QoS behavior no OSS competitor ships. Fix the inert aging term
   (`computeWeight` is called with `queueWait = 0` at enqueue, so the
   SLURM-style anti-starvation bonus never applies) and document the model
   publicly — see `qos-virtual-keys-design.md` rec 1.
2. **Add per-key RPM/TPM token buckets + standard 429 semantics (v1.x).**
   Close the "how fast" gap next to budgets ("how much"): sliding-window
   per-key limits rejecting with 429 + `Retry-After` + `X-RateLimit-*`
   headers, then per-key concurrency caps — recs 2–4 in
   `qos-virtual-keys-design.md`. All OSS-appropriate.
3. **Execute the v2 guardrails plan as scoped, plus one addition.** The
   landscape validates the plan's architecture (in-process, pure-Go engine;
   Presidio as PII parity reference; local heuristics for injection —
   Guardrails AI just proved the market right by dropping hosted inference).
   Add a **toxicity/harmful-content rule type** — every vendor in
   `guardrails-landscape.md` ships it and the v2 rule set omits it.
4. **Keep v3 enterprise gates where the market puts them.** Per-key
   budgets/visibility, reserved minimums (SLURM QOS analog), upstream-spend
   budgets (Agent Router QuotaPolicy analog), and tier management are the
   natural enterprise differentiators; OSS keeps the engine, dashboards, and
   shadow mode — recs 5–10 in `qos-virtual-keys-design.md`.
5. **Track consolidation events at every refresh.** Portkey→PANW (Prisma
   AIRS), Gloo→kgateway EOL, Envoy AI Gateway→Agent Router rename,
   Pangea→CrowdStrike, CalypsoAI→F5. Competitor names, licenses, and EOL
   dates in our docs must be re-verified each run.

### Open questions for the team

1. Should v1.x rate limiting be per-key only, or also per-team aggregates
   (LiteLLM does both)? Recommendation: per-key with team fallback (rec 5).
2. Is the 503 "queue wait timeout" status right, or should queue timeouts be
   429 + `Retry-After` to signal "retry later" consistently (rec 3)?
3. Do we want shadow mode for budgets in v1.x, or is that enterprise-only?
   (Agent Router ships it in OSS.)
4. MCP pass-through (the literal Lasso gateway) remains the open v2/v3
   scoping question from `docs/plan-v2-guardrails.md` — the guardrails
   landscape adds nothing new here, but the gateway landscape shows MCP
   support spreading (Kong MCP, TrueFoundry MCP Gateway, Higress MCP,
   Invariant MCP, Bifrost agent access).
5. Nebius "AI Gateway" and Veloera could not be verified this run (see
   notes below) — re-check next refresh.

### Research notes / limitations (2026-10-15 run)

- Search engines were unreachable from the research environment; all
  external facts were gathered from official docs, GitHub LICENSE/README
  files, PyPI metadata, and vendor pricing pages directly (the preferred
  sources per the track skills anyway).
- Unverified / marked `—`: **Nebius AI Gateway** (no current offering found
  on nebius.com / docs.nebius.com), **Veloera** (GitHub repo unreachable),
  **Lakera Vigil** (no such OSS project found — Lakera's OSS is the
  Apache-2.0 Gandalf research code; the shipping product is commercial),
  **Rebuff** (GitHub org gone; verified via PyPI — now maintained by
  ProtectAI, Apache-2.0), **vLLM priority scheduling** (not present in
  current docs/code), **Wiz AI-SPM** (product page not found; cited Wiz
  platform AI-security capabilities instead), **Patronus Lynx** (no LICENSE
  file in repo).
- Pricing figures are as of 2026-10-15 and change often — re-verify before
  publishing externally.
