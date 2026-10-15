# middLLMan — v2.5 Plan: Industry-Parity Improvements (QoS core)

Goal: close the gaps between middLLMan and the AI-gateway / guardrail industry
standard, as established by the 2026-10-15 competitive research
(`docs/research/ai-gateways-landscape.md`, `docs/research/guardrails-landscape.md`,
`docs/research/qos-virtual-keys-design.md`, digest in `docs/research/README.md`),
while keeping **QoS — "over-budget owners are deprioritized, never excluded" —
as the core differentiator**. This plan amends `docs/plan.md` (v1),
`docs/plan-v2-guardrails.md` (v2), and `docs/plan-v3-enterprise.md` (v3) where
noted; everywhere else it builds on them unchanged.

The research's central finding drives the priorities: every serious gateway
does budgets and rate limits as *hard caps* (LiteLLM `max_budget`, Bifrost
budgets-and-limits, Portkey rate limits, Kong token quotas, Higress
`ai-token-rate-limit`). middLLMan's SLURM-style fair-share queue has **no OSS
equivalent** — the improvement plan therefore (a) fixes and productizes the
fair-share core, (b) adopts the converged industry conventions around it
(rejection semantics, per-key granularity, shadow mode), and (c) reserves the
features the market sells as enterprise tiers for the v3 gates.

## Amendments to existing plans

| Existing plan statement | Amendment | Where |
|---|---|---|
| v1 non-goal: "No rate limiting or model routing in v1" (`docs/plan.md`) | **Reversed for rate limiting.** Per-key RPM/TPM and concurrency limits land in v1.x (Milestone B). Model routing stays out of scope. | Milestone B |
| v2 non-goal: "Rate limiting (still a non-goal, as in v1)" (`docs/plan-v2-guardrails.md`) | **Removed.** Rate limiting is now a v1.x feature; guardrail-then-admission ordering is preserved (see Decisions). | Milestone B |
| v2 rule types: `('secret','pii','injection','custom_regex','keyword')` | **Add `'toxicity'`.** Every vendor in `guardrails-landscape.md` ships toxicity detection; the v2 rule set omits it. Free to add now — migration `000006` is not yet written. | Milestone C |
| v3 enterprise gates (per `docs/plan-v3-enterprise.md`) | **Add three QoS gates:** reserved minimum shares, upstream-spend budgets, priority-tier management. Per-key budget *mechanism* ships OSS; per-key *management at scale* is the enterprise surface. | Milestone E |

## Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Fix aging before adding limiters | The `queueWait = 0` call at `proxy.go:104` is a bug, not a design choice; fixing it (A1) precedes all new admission logic | SLURM's age factor exists to prevent exactly the starvation a frozen weight causes; shipping RPM/TPM on top of a broken queue would mask the bug |
| Rejection convention | All limit rejections: `429` + `Retry-After` + `X-RateLimit-Limit` / `X-RateLimit-Remaining` / `X-RateLimit-Reset` (Kong's header set). Queue-wait timeout stays `503` **but gains `Retry-After`** | Kong and LiteLLM publish `Retry-After`; `X-RateLimit-*` is the Kong standard clients back off against. `Retry-After` is valid on 503 and signals "server busy, retry later" — semantically right for a full queue, and distinct from "you are over a limit" (429) |
| Rate-limit placement | Admission checks (RPM/TPM, concurrency) run **after** v2 request guardrails and **before** the QoS queue — same ordering as the v2 hard cap | Consistent with the v2 decision "blocking before the queue means malicious traffic never burns a fair-share slot"; abusive traffic gets the same treatment |
| Token counting for TPM | Estimate prompt tokens at admission (same ~4 chars/token fallback as `metering.go`), charge exact tokens post-response | Agent Router's model: usage is charged after the response completes; admission only needs a cheap estimate |
| Per-key granularity with team fallback | Rate limits and budgets resolve per **key** first, falling back to the key's **team** (LiteLLM does key/team/user/org; middLLMan's tenancy is key→team, so two levels suffice) | Resolves digest open question 1; matches the key→team→upstream data model (`keys.go`) |
| Shadow mode edition | **OSS.** `shadow` flag on budgets and rate limits: evaluate, log the would-be verdict, allow | Agent Router ships QuotaPolicy shadow mode in its OSS line; it is the safe-rollout mechanism, not a premium control. Resolves digest open question 3 |
| Per-key budgets edition | Mechanism (budget row with `owner_type='key'`, key wins over team) ships **OSS**; enterprise gates per-key management surface (key-level budget editing for personal keys, per-key dashboards for all keys) | LiteLLM OSS does per-key limits; the open-core line is *management at scale*, not the mechanism. Resolves the rec-5/digest tension in the research docs |
| Reserved minimums + upstream-spend budget | **Enterprise** (v3 gates `qos_reservations`, `upstream_budgets`) | Fair-share gives no floor and nothing caps platform spend on a provider; both are "pay for a guarantee" features — where the market puts them (Portkey/Kong pricing tiers, Agent Router QuotaPolicy as platform policy) |
| Priority tiers | `priority_multiplier` already exists per budget (`budgets.go`); expose named tiers (free/standard/priority) on teams **OSS**; tier *assignment management + audit* is the enterprise gate (`tier_management`) | SLURM QOS factor already implemented; selling it as tiers is the commercial packaging |
| Not adopting (for now) | Semantic caching, cross-provider failover/routing, MCP pass-through, hallucination detection, red teaming in OSS | Caching needs an embeddings dependency and failover contradicts the one-upstream-per-key model (gateway doc implications 3 and 6 — v3 candidates); MCP pass-through is v2's open question; hallucination detection needs a model sidecar; red teaming is v3-enterprise per `docs/plan-v3-enterprise.md` |

## Milestone A — Fix and productize the QoS core (v1.x, OSS)

The differentiator must work and be visible before it is extended.

| # | Improvement | Industry reference | Where | Effort |
|---|---|---|---|---|
| A1 | **Make queue aging anti-starvation (bug fix).** Recompute effective weight while queued (re-weight at pop, or a periodic ticker over the heap) instead of freezing it at enqueue. `proxy.go:104` passes `queueWait = 0`; `queuedRequest.enqueued` already exists | SLURM multifactor priority — age factor (https://slurm.schedmd.com/priority_multifactor.html); QoS rec 1 | `internal/server/qos.go` (`upstreamDispatcher`), `proxy.go:104` | S |
| A2 | **Standardize rejection semantics.** `X-RateLimit-Limit`/`Remaining`/`Reset` on every 429; `Retry-After` on the queue-wait timeout 503 (`proxy.go:127` currently bare) | Kong `rate-limiting-advanced` header set; LiteLLM 429 + `Retry-After`; QoS rec 3 | `internal/server/proxy.go` (3 rejection sites), `qos.go` `checkHardCap` | S |
| A3 | **Per-owner queue visibility in the QoS dashboard.** Extend `qosDashboard` beyond per-upstream aggregates to per-owner queue depth, position, wait time. `updatePositions` already computes per-request positions | Agent Router / LiteLLM per-consumer usage state; QoS rec 7 | `internal/server/budgets.go` (`qosDashboard`), `qos.go` per-owner counters | M |

## Milestone B — Per-key rate limiting: "how fast" next to "how much" (v1.x, OSS)

Closes the deliberate v1 gap. Budgets answer "how much"; these answer "how
fast" and "how many at once".

| # | Improvement | Industry reference | Where | Effort |
|---|---|---|---|---|
| B1 | **Per-key RPM/TPM sliding-window token buckets.** Reject with 429 + `Retry-After` + `X-RateLimit-*`. Admission uses token estimates; exact tokens charged post-response. Key first, team fallback | LiteLLM `rpm_limit`/`tpm_limit` + ITPM/OTPM; Portkey per-minute token limits; Higress `ai-token-rate-limit`; Kong AI Rate Limiting Advanced; QoS rec 2 | New `internal/server/ratelimit.go` + pre-queue check in `proxy.go` next to `checkHardCap` | M |
| B2 | **Per-key concurrency caps** (`max_parallel_requests` analog): count in-flight requests per owner in the dispatcher; over cap → 429 + `Retry-After` | LiteLLM `max_parallel_requests`; QoS rec 4 | `internal/server/qos.go` (in-flight map by owner), `proxy.go` admission | M |
| B3 | **Per-key budgets with team fallback.** `budgets.owner_type` gains `'key'`; key row wins over the team row (mirror of the v2 policy scope precedence) | LiteLLM per-key `max_budget`; Bifrost per-virtual-key budgets; QoS rec 5 | `internal/server/budgets.go`, `qos.go` `getBudget`, migration (new `00000N`), UI field on Keys | M |

## Milestone C — v2 guardrails deltas (OSS; folds into the v2 milestone list)

The guardrails landscape validated the v2 architecture (in-process pure-Go
engine, Presidio as PII parity reference, local injection heuristics —
Guardrails AI's move away from hosted inference confirms the local-first
call). Three deltas:

| # | Improvement | Industry reference | Where | Effort |
|---|---|---|---|---|
| C1 | **Add a `'toxicity'` rule type** to the `guardrail_rules` CHECK and the rule library (keyword/heuristic toxicity, request and response targets). Add **before** migration `000006` is written — free now, ALTER later | llm-guard `Toxicity` (in+out), LangKit, NeMo custom actions, every commercial vendor; guardrails doc implication 2 | `docs/plan-v2-guardrails.md` schema + `internal/guardrails` (when built), v2 milestone 2 | S |
| C2 | **Seed the injection test corpus from garak / promptfoo probe sets** instead of hand-writing one | garak (Apache-2.0), promptfoo (MIT) red-team corpora; guardrails doc implication 5 | v2 milestone 3 tests | S |
| C3 | **Keep the remaining v2 scope as planned** — secret masking, PII (Go-native, Presidio parity), injection heuristics, audit log, upstream risk + quarantine, model catalog/allowlists. No scope growth | guardrails doc implications 1, 3, 4 | — | — |

Deferred, noted for later: a `transform` enforcement action (defang URLs/IPs —
Pangea recipes direction; guardrails doc implication 9) and NER-based PII
(stays the v3 enterprise gate per the v2 plan).

## Milestone D — Shadow mode for budgets and rate limits (v1.x/v2, OSS)

| # | Improvement | Industry reference | Where | Effort |
|---|---|---|---|---|
| D1 | **`shadow` flag on budgets and rate limits**: evaluate, log the would-be verdict (audit/usage view), allow the request | Agent Router QuotaPolicy shadow mode; QoS rec 8 | `internal/server/budgets.go`, new `ratelimit.go`, `proxy.go` log-and-allow path | M |

## Milestone E — Enterprise QoS differentiators (v3 gates)

Pre-staged so Milestones A–D build toward them, but license-gated.

| # | Improvement | Industry reference | License flag | Effort |
|---|---|---|---|---|
| E1 | **Reserved minimum share per owner** — a floor whales cannot crowd out; a reservation term in `computeWeight` alongside fair-share decay | SLURM QOS/partition shares; QoS rec 9 | `qos_reservations` | L |
| E2 | **Upstream-spend budget** — per-upstream (optionally per-model) token budget for what the *platform* may spend; distinct from per-tenant budgets | Agent Router QuotaPolicy; QoS rec 10 | `upstream_budgets` | M |
| E3 | **Priority-tier management** — named tiers over `priority_multiplier` with assignment UI, change audit; tier field on teams ships OSS (QoS rec 6) | Portkey/Kong pricing tiers; SLURM QOS | `tier_management` | M |

License flags follow the `docs/plan-v3-enterprise.md` convention
(`cmd/licensor` already issues arbitrary feature lists; the v3 migration file
numbering continues after `000007`).

## Industry-standard conformance map

| Industry convention | Who establishes it | middLLMan today | Action |
|---|---|---|---|
| Budgets/quotas per key | LiteLLM, Bifrost, Portkey | Per team/user (`budgets.go`) | B3 adds per-key with team fallback |
| RPM/TPM token limits | LiteLLM, Portkey, Higress, Kong | None (v1 non-goal) | B1 |
| Concurrency caps per key | LiteLLM `max_parallel_requests` | None (only per-upstream `max_concurrent_requests`) | B2 |
| 429 + `Retry-After` rejection | LiteLLM, Kong, Cloudflare | Hard cap only (`proxy.go:83`) | A2 extends to all rejections |
| `X-RateLimit-*` headers | Kong | None | A2, B1 |
| Queue-instead-of-reject | Kong throttling "waiting room" | Fair-share queue (stronger: weighted, not just delayed) | Keep; A1 makes it actually fair; A3 makes it visible |
| SLURM-style fair-share (deprioritize, never exclude) | SLURM multifactor priority | `computeWeight` — but aging inert | A1 (the differentiator, fixed) |
| Shadow mode for policy rollout | Agent Router QuotaPolicy | None | D1 |
| Reserved minimums / tiers | SLURM QOS; Portkey/Kong pricing tiers | `priority_multiplier` field exists, unused as tiers | E3, E1 |
| Platform-side upstream-spend budget | Agent Router QuotaPolicy | None | E2 |
| Toxicity guardrail | Every guardrail vendor | Rule set omits it | C1 |
| In-process, no-sidecar guardrails | middLLMan v2 plan (validated by market) | Planned | C3 (as scoped) |

## Sequencing

```
A1 (aging fix) → A2 (rejection semantics) → A3 (per-owner visibility)
  → B1 (RPM/TPM) → B2 (concurrency) → B3 (per-key budgets)
  → D1 (shadow mode)          [v1.x line, all OSS]
C1–C3                        [folds into the v2 guardrails milestones]
E1–E3                        [v3 enterprise gates, built after v2]
```

A1 and A2 are small and make the queue correct and observable before new
limiters land on top of it. B1–B3 are the "per-key QoS" bundle — one
migration, one admission-check site, one UI pass. D1 rides the same policy
machinery. E-items are deliberately last: they depend on the per-key model
(B3) and the fixed weight function (A1).

## Success criteria

- A queued low-weight request's effective weight rises with wait time (A1 —
  observable via `X-middLLMan-Weight` and dashboard wait times).
- Every rejection carries the full header set (A2, B1, B2 — assertable in
  integration tests with `cmd/mockupstream`).
- A key over its TPM gets 429 + `Retry-After` while a same-team key under its
  limit is unaffected (B1).
- Shadow mode logs would-be rejections without rejecting (D1).
- The fair-share story is visible end-to-end: dashboard shows per-owner
  position/weight/wait (A3), README/llms.txt document the model as the
  differentiator.

## Non-goals for v2.5

- Semantic/exact response caching (needs an embeddings dependency for
  semantic; v3 candidate per the gateway landscape doc)
- Cross-provider failover and multi-provider routing (contradicts the
  one-upstream-per-key model; v3 candidate)
- MCP pass-through (v2 open question, unchanged)
- Hallucination/factuality guardrails (needs a model sidecar; v3 enterprise)
- Red teaming in OSS (v3 enterprise per `docs/plan-v3-enterprise.md`)
- Dollar-cost attribution dashboards (token metering exists; price tables are
  a later add-on)

## Open questions

1. **TPM admission accuracy**: the ~4 chars/token estimate can misjudge by
   2× on code-heavy prompts. Accept estimate-at-admission + exact-charge, or
   parse the body at admission? Recommendation: estimate (cheap, no body read
   before the v2 body-read move lands); revisit when v2 lands.
2. **Per-team aggregate limits**: should a team's *sum* across keys also be
   capped (LiteLLM does team-level too)? Recommendation: yes, as a fallback
   row (B1/B3 mechanism already supports it); decide UI surface later.
3. **Queue-timeout status**: resolved to 503 + `Retry-After` (Decisions);
   flag if any client SDK in the wild expects 429 there.
4. **Reserved-minimum semantics** (E1): reservation as a share of
   `max_concurrent_requests`, or as a token-rate floor? Recommendation:
   share of concurrency slots; token floors interact badly with fair-share
   decay. Decide during E1 design.

## Sources

All external claims are sourced in the research docs this plan derives from:

- `docs/research/qos-virtual-keys-design.md` — QoS landscape + recs 1–10
  (LiteLLM, Portkey, Bifrost, Kong, Cloudflare, Higress, Agent Router, Envoy
  ratelimit, SLURM, vLLM/TGI/Sarathi-Serve)
- `docs/research/ai-gateways-landscape.md` — gateway feature matrices + implications 1–9
- `docs/research/guardrails-landscape.md` — guardrail tooling + implications 1–10
- `docs/research/README.md` — digest, top implications, open questions
- Repo code verified 2026-10-15: `internal/server/qos.go` (`computeWeight`:
  24, `computeOwnerWeight`: 375, heap: 60/82/256), `internal/server/proxy.go`
  (hard cap: 81–87, weight-at-enqueue with `queueWait=0`: 104, queue headers:
  112–113, queue timeout 503: 127), `internal/server/budgets.go`
  (`owner_type` team/user, `priority_multiplier`, `qosDashboard`),
  `internal/server/metering.go`, `internal/server/keys.go`
- Plans: `docs/plan.md`, `docs/plan-v2-guardrails.md`, `docs/plan-v3-enterprise.md`
