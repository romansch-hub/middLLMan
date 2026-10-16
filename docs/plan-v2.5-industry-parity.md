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
| Priority tiers | Admin assigns a named tier to a team at creation; the tier writes `priority_multiplier` on the team's budget row (field exists — no schema change). Tier *assignment* ships **OSS**; custom tier definitions, reserved slots, and tier-change audit are the enterprise gate (`tier_management`). Definitions and semantics in Milestone E | The SLURM QOS factor is already implemented: the admin's lever is the tier, the engine's lever is the multiplier. Assigning a tier is a basic admin action, so it is OSS; managing tiers at scale is the commercial packaging |
| Request-level priority | **Not adopted.** Priority is a property of the owner (team, later per-key), admin-assigned — never a caller-declared per-request header. Possible later as an admin-set per-key override bounded by the key's tier ceiling | LiteLLM's caller-supplied `priority` field exists but is a foot-gun: every client claims "high" and the field becomes noise |
| Two-unit limiting | **TPM primary, RPM secondary.** Tokens measure GPU work (a 100k-token completion holds a slot far longer than a 100-token one); requests measure overhead (proxy CPU, connection setup). TPM is the main limiter; RPM is a cheap anti-flood guard | A flood of tiny requests can still saturate slots even under a TPM cap. LiteLLM ships both `rpm_limit` and `tpm_limit` — same split |
| Not adopting (for now) | Semantic caching, cross-provider failover/routing, MCP pass-through, hallucination detection, red teaming in OSS | Caching needs an embeddings dependency and failover contradicts the one-upstream-per-key model (gateway doc implications 3 and 6 — v3 candidates); MCP pass-through is v2's open question; hallucination detection needs a model sidecar; red teaming is v3-enterprise per `docs/plan-v3-enterprise.md` |

## Milestone A — Fix and productize the QoS core (v1.x, OSS)

The differentiator must work and be visible before it is extended. A1–A3
shipped 2026-10-15; A4–A5 are production bug fixes found in review of the
queue path (both were latent in v1's dispatcher).

| # | Improvement | Industry reference | Where | Effort |
|---|---|---|---|---|
| A1 | **Make queue aging anti-starvation (bug fix).** Recompute effective weight while queued (re-weight at pop, or a periodic ticker over the heap) instead of freezing it at enqueue. `proxy.go:104` passes `queueWait = 0`; `queuedRequest.enqueued` already exists | SLURM multifactor priority — age factor (https://slurm.schedmd.com/priority_multifactor.html); QoS rec 1 | `internal/server/qos.go` (`upstreamDispatcher`), `proxy.go:104` | S |
| A2 | **Standardize rejection semantics.** `X-RateLimit-Limit`/`Remaining`/`Reset` on every 429; `Retry-After` on the queue-wait timeout 503 (`proxy.go:127` currently bare) | Kong `rate-limiting-advanced` header set; LiteLLM 429 + `Retry-After`; QoS rec 3 | `internal/server/proxy.go` (3 rejection sites), `qos.go` `checkHardCap` | S |
| A3 | **Per-owner queue visibility in the QoS dashboard.** Extend `qosDashboard` beyond per-upstream aggregates to per-owner queue depth, position, wait time. `updatePositions` already computes per-request positions | Agent Router / LiteLLM per-consumer usage state; QoS rec 7 | `internal/server/budgets.go` (`qosDashboard`), `qos.go` per-owner counters | M |
| A4 | **Evict cancelled queued requests (ghost-request fix).** A request whose client disconnected or whose queue wait expired stayed in the heap: it was dispatched later to a dead ResponseWriter, burned a concurrency slot, and recorded usage for tokens nobody received. `enqueue` now watches the request context; `cancel` evicts immediately; a cancelled request is never delivered | Correctness baseline for any queueing gateway; prerequisite for QoS rec 1 | `internal/server/qos.go` (`cancel`, ctx watcher in `enqueue`, pop-time cancelled check), `proxy.go` (cancel on timeout + disconnect) | S |
| A5 | **Scope `max_queue_wait_seconds` to the queue wait only.** The wait timer raced the in-flight upstream exchange (`done` closed only after `deliver()` completed), so a slow exchange could draw a 503 written over the live response. The dispatcher now signals `dispatched` at pop time; the timeout bounds only time-in-queue, and dispatch racing the deadline is resolved in favor of the in-flight request | Kong throttling "waiting room" semantics (delay, never kill); QoS rec 3 | `internal/server/qos.go` (`dispatched` channel), `proxy.go` (two-phase wait) | S |

## Milestone B — Per-key rate limiting: "how fast" next to "how much" (v1.x, OSS)

Closes the deliberate v1 gap. Budgets answer "how much"; these answer "how
fast" and "how many at once". B1–B3 shipped 2026-10-16.

| # | Improvement | Industry reference | Where | Effort |
|---|---|---|---|---|
| B1 | **Per-key TPM/RPM buckets — TPM primary, RPM secondary (see Decisions).** Sliding-window tokens-per-minute as the main limiter (tokens = GPU work) and requests-per-minute as an anti-flood guard (requests = overhead). Reject with 429 + `Retry-After` + `X-RateLimit-*`. Admission uses token estimates; exact tokens charged post-response. Key first, team fallback | LiteLLM `rpm_limit`/`tpm_limit` + ITPM/OTPM; Portkey per-minute token limits; Higress `ai-token-rate-limit`; Kong AI Rate Limiting Advanced; QoS rec 2 | `internal/server/ratelimit.go` (in-memory sliding-window limiter; admission reserves the prompt estimate, the exact charge lands post-response via `adjustTokens`), admission check in `proxy.go` before the hard cap (request-body read moved ahead of admission — the same move v2 milestone 6 planned), `rpm_limit`/`tpm_limit` columns on keys/teams via migration `000007_qos_parity.sql`, API fields on Keys/Teams, form fields on the Keys/Teams pages | M |
| B2 | **Per-key concurrency caps** (`max_parallel_requests` analog): count in-flight requests per owner in the dispatcher; over cap → 429 + `Retry-After` + `X-RateLimit-*`. **Shipped 2026-10-16.** `max_parallel_requests` on keys/teams (NULL = no cap; key wins, team fallback via the shared `resolveScopedLimit`). The dispatcher counts dispatched requests per scope (`inFlightByScope`, incremented at pop, released after delivery or pop-time eviction); the proxy checks the cap at admission, before the hard cap and the queue. Known approximation: the cap counts executing requests only — a burst admitted while the cap is momentarily free may queue and later run concurrently, so the effective ceiling is cap + queue depth at admission time. The queued path only: `queue_bypass` forwards directly and is not counted | LiteLLM `max_parallel_requests`; QoS rec 4 | `internal/server/qos.go` (`scope` on `queuedRequest`, `inFlightByScope`, `countSlot`/`releaseSlot`, `inFlightForScope`), `ratelimit.go` `resolveScopedLimit`, `proxy.go` admission (3d/3e), `max_parallel_requests` columns in migration `000007_qos_parity.sql`, API fields + form fields on Keys/Teams | M |
| B3 | **Per-key budgets with team fallback.** `budgets.owner_type` gains `'key'`; key row wins over the team row (mirror of the v2 policy scope precedence). **Shipped 2026-10-16.** `resolveBudget` resolves key-first/team-fallback; `checkHardCap` and `computeOwnerWeight` take the key ID; key consumption reads `usage_events` via `virtual_key_id` (indexed — `usage_events.owner_type` unchanged). `tokens_limit = 0` is now valid and means **unlimited**: the row exists to carry the priority tier (E3). Budgets page accepts a "Virtual key" owner type and shows key-scope rows with the key's label | LiteLLM per-key `max_budget`; Bifrost per-virtual-key budgets; QoS rec 5 | `internal/server/budgets.go` (owner_type `'key'`, `shadow` in create/upsert, key name join in `listBudgets`), `qos.go` `resolveBudget`/`getConsumption`/`checkHardCap`/`computeOwnerWeight`, migration `000007_qos_parity.sql` (alters the `budgets.owner_type` CHECK to add `'key'`; the same migration carries the B1/B2 limit settings and D1 `shadow` columns), UI on the Budgets page | M |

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
| D1 | **`shadow` flag on budgets and rate limits**: evaluate, log the would-be verdict (audit/usage view), allow the request. **Shipped 2026-10-16 (log-based).** `shadow` on the budget row and `rate_limit_shadow` on keys/teams (OR across levels: key or team enabling it shadows the key). The proxy evaluates the verdict as usual, then logs `qos: shadow … verdict` and allows the request — for rate limits, the concurrency cap (rides `rate_limit_shadow`), and the hard cap. Admitted requests still meter normally; would-be-rejected requests consume no limiter budget. Shadow verdicts go to the server log only — surfacing them in Usage & QoS is deferred to the v2 `audit_events` table | Agent Router QuotaPolicy shadow mode; QoS rec 8 | `internal/server/budgets.go` (`shadow` field + create/upsert), `proxy.go` log-and-allow paths (3c/3e/3f), `rate_limit_shadow` columns in migration `000007_qos_parity.sql`, shadow toggles on the Keys/Teams/Budgets forms | M |

## Milestone E — Enterprise QoS differentiators (v3 gates)

Pre-staged so Milestones A–D build toward them, license-gated.
**Shipped 2026-10-15 (all three gates).**

| # | Improvement | Industry reference | License flag | Effort |
|---|---|---|---|---|
| E1 | **Reserved minimum share per owner** — a floor whales cannot crowd out; a reservation term in `computeWeight` alongside fair-share decay. **Shipped 2026-10-15**: `budgets.reserved_share` (migration `000008`), an additive floor term in `computeWeight` (`w = base×multiplier + reservedShare`), set via the Budgets API (`reserved_share` field, 402 without the license) and enforced on the proxy weight path only with `qos_reservations` licensed (`computeOwnerWeight` takes `reservationsEnabled`) | SLURM QOS/partition shares; QoS rec 9 | `qos_reservations` | L |
| E2 | **Upstream-spend budget** — per-upstream (optionally per-model) token budget for what the *platform* may spend; distinct from per-tenant budgets. **Shipped 2026-10-15**: `upstream_budgets` table + CRUD (`GET/POST /api/admin/upstream-budgets`, `DELETE /api/admin/upstream-budgets/{id}`, operator writes) in `internal/server/upstream_budgets.go`; a per-model row wins over the all-models row; enforced in the proxy after the per-tenant hard cap and **before** the queue-bypass branch (the spend cap applies even on bypass), failing open on DB error, with the standard 429 + `Retry-After` + `X-RateLimit-*` header set | Agent Router QuotaPolicy; QoS rec 10 | `upstream_budgets` | M |
| E3 | **Priority-tier management** — admin assigns a named tier at team creation (**OSS**; writes `priority_multiplier` on the team's budget row). Enterprise adds custom tier definitions, reserved slots, and tier-change audit. Definitions and semantics below. **OSS assignment shipped 2026-10-16**; **gated half shipped 2026-10-15**: `priority_tiers` CRUD + `GET /api/admin/priority-tiers/audit` (operator writes) in `internal/server/tiers.go`; the Teams API accepts custom tier names when licensed (`resolveTeamTier`); the assigned tier name is stored on the budget row (`budgets.priority_tier`, migration `000009`) so the API reports it exactly; a tier's `reserved_slots` materialize into the E1 `reserved_share` (`reserved_slots / max_concurrent_requests` over the upstreams serving the team's keys), re-resolved when a key is created (`refreshTeamReservedShare`); tier changes write `tier_change_audit` rows. Tier definition edits apply at the next assignment — multipliers are materialized, not referenced | Portkey/Kong pricing tiers; SLURM QOS | `tier_management` (custom tiers, reserved slots, audit — assignment itself is OSS) | M |

### Priority tier definitions (E3)

| Tier | Multiplier | Semantics |
|---|---|---|
| Critical ("always first") | 10 | Always at the head of the queue |
| High | 2 | |
| Normal | 1 | default |
| Low | 0.5 | Deprioritized — but never starved |

Semantics (decided 2026-10-15 with the product owner):

1. **No preemption.** "Always first" means first in line, not instant. An
   in-flight request always completes — a request cannot be un-sent to an
   upstream, and killing one mid-stream wastes the GPU work and breaks the
   client. Critical teams jump the queue but still respect
   `max_concurrent_requests`.
2. **Fair-share modulates within a tier.** Weight = fairShare × tier, so a
   critical team at 3× budget is deprioritized relative to critical teams
   under budget. Tiers keep owners *relative*; absolute isolation is reserved
   slots (E1, enterprise).
3. **Low is not "never".** The 0.01 weight floor plus the aging bonus (A1)
   guarantee a low-tier request eventually gets served. Anti-starvation is a
   feature, not a bug.

Storage: the tier is the `priority_multiplier` on the team's budget row — plus
the tier *name* (`budgets.priority_tier`, migration `000009`) so custom tiers
report exactly and reserved slots can be re-resolved when the team's keys
change. Keys inherit their team's tier; a per-key override rides B3.
The UI surface is the tier select on the Teams form (see
`docs/plan-ui.md`). **Shipped 2026-10-16 (OSS half)**: `createTeam`/`updateTeam`
accept `priority_tier` and upsert the multiplier via `applyTeamTier`
(`teams.go`); the Teams API reports `priority_tier`/`priority_multiplier`
(read back through the budget row, so a custom multiplier shows as `""`/custom).
**Shipped 2026-10-15 (gated half)**: custom tier definitions (`priority_tiers`
CRUD), reserved slots (materialized into `reserved_share` at assignment and
re-resolved on key creation), and tier-change audit (`tier_change_audit`).

License flags follow the `docs/plan-v3-enterprise.md` convention
(`cmd/licensor` already issues arbitrary feature lists). Migration numbering:
v2 guardrails = `000006_guardrails.sql`, this plan's B/D migration =
`000007_qos_parity.sql`, v3 enterprise = `000008_enterprise.sql`
(pre-stages the E1/E2/E3 tables), `000009_qos_tier_name.sql` (E3: the tier
name on the budget row), per `docs/plan-v3-enterprise.md`.

## Industry-standard conformance map

| Industry convention | Who establishes it | middLLMan today | Action |
|---|---|---|---|
| Budgets/quotas per key | LiteLLM, Bifrost, Portkey | Per team/user/key — key budget wins, team fallback (B3, shipped) | — |
| RPM/TPM token limits | LiteLLM, Portkey, Higress, Kong | Per key/team, key first + team fallback, sliding window (B1, shipped) | — |
| Concurrency caps per key | LiteLLM `max_parallel_requests` | Per key/team `max_parallel_requests`, in-flight counting at admission (B2, shipped) | — |
| 429 + `Retry-After` rejection | LiteLLM, Kong, Cloudflare | All rejection sites (A2, shipped) | — |
| `X-RateLimit-*` headers | Kong | On every 429 (A2/B1/B2, shipped) | — |
| Queue-instead-of-reject | Kong throttling "waiting room" | Fair-share queue (stronger: weighted, not just delayed) | Keep; A1 makes it actually fair; A3 makes it visible |
| SLURM-style fair-share (deprioritize, never exclude) | SLURM multifactor priority | `computeWeight` with live aging (A1, shipped) | — |
| Shadow mode for policy rollout | Agent Router QuotaPolicy | `shadow` on budgets + `rate_limit_shadow` on keys/teams, log-based (D1, shipped) | Usage & QoS surfacing deferred to v2 `audit_events` |
| Reserved minimums / tiers | SLURM QOS; Portkey/Kong pricing tiers | Built-in tier assignment shipped (Teams form → `priority_multiplier` on the team's budget row); reserved minimum shares (`reserved_share` floor term), custom tier definitions, reserved slots, and tier-change audit shipped, license-gated (E1, E3) | — |
| Platform-side upstream-spend budget | Agent Router QuotaPolicy | Per-upstream (optionally per-model) spend budget, enforced before the queue and on bypass, license-gated (E2) | — |
| Toxicity guardrail | Every guardrail vendor | Rule set omits it | C1 |
| In-process, no-sidecar guardrails | middLLMan v2 plan (validated by market) | Planned | C3 (as scoped) |

## Sequencing

```
A1 (aging fix) → A2 (rejection semantics) → A3 (per-owner visibility)
  → A4 (ghost eviction) → A5 (timeout scope)     [shipped 2026-10-15/16]
  → B1 (RPM/TPM) → B2 (concurrency) → B3 (per-key budgets)
  → D1 (shadow mode)                              [shipped 2026-10-16, all OSS]
  → E3 OSS half (tier select on Teams)            [shipped 2026-10-16]
C1–C3                        [folds into the v2 guardrails milestones]
E1–E3 (gated halves)          [shipped 2026-10-15, v3 enterprise gates]
```

A1–A5 make the queue correct and observable before new
limiters land on top of it. B1–B3 are the "per-key QoS" bundle — one
migration (`000007_qos_parity.sql`), one admission-check site, one UI pass.
D1 rides the same machinery; E3's OSS half (tier assignment) reuses the
budget row's existing `priority_multiplier` column.
D1 rides the same policy machinery. E-items are deliberately last: they depend on the per-key model
(B3) and the fixed weight function (A1).

## Success criteria

- A queued low-weight request's effective weight rises with wait time (A1 —
  observable via `X-middLLMan-Weight` and dashboard wait times).
- A queued request whose client disconnects (or whose queue wait expires) is
  evicted: never dispatched to the upstream, no usage recorded (A4 —
  asserted via the mock upstream's received-channel and `/api/admin/usage`).
- A dispatched request is never rejected by the queue-wait timeout, however
  slow the upstream exchange (A5 — the in-flight blocker completes 200).
- Every rejection carries the full header set (A2, B1, B2 — assertable in
  integration tests with `cmd/mockupstream`).
- A key over its TPM gets 429 + `Retry-After` while a same-team key under its
  limit is unaffected (B1).
- Shadow mode logs would-be rejections without rejecting (D1).
- The fair-share story is visible end-to-end: dashboard shows per-owner
  position/weight/wait (A3), README/llms.txt document the model as the
  differentiator.
- A critical-tier team's queued request is dispatched before a normal-tier
  team's queued request when a slot frees, and a low-tier request is
  eventually served (E3).
- An owner with `reserved_share` r over 2× its budget keeps weight
  ≈ 0.1 + r — above an unreserved owner at the same decay (E1, asserted via
  `X-middLLMan-Weight` and the budgets API).
- Once an upstream's period consumption reaches its spend budget, requests
  to that upstream get 429 + `Retry-After` + `X-RateLimit-*`, a per-model
  budget row wins over the all-models row, and the cap holds on queue bypass
  (E2).
- A custom tier definition is assignable to a team, reported back by name,
  audited on change, cannot be deleted while in use, and its reserved slots
  raise the team's `reserved_share` when a key is created (E3).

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
- Caller-declared request-level priority (LiteLLM's `priority` field) —
  deliberately not adopted; see Decisions
- Cost-aware tie-breaking within equal weight (prefer smaller estimated
  prompts to reduce head-of-line blocking) — cheap later refinement, not v2.5

## Open questions

1. **TPM admission accuracy** (resolved for B1): the ~4 chars/token estimate
   can misjudge by 2× on code-heavy prompts. B1 accepts estimate-at-admission
   + exact-charge — which required moving the request-body read ahead of the
   admission check (the same move v2 milestone 6 planned), so the estimate
   costs nothing. Revisit if estimates prove too coarse in practice.
2. **Per-team aggregate limits** (resolved 2026-10-16): yes — team-level
   RPM/TPM (B1), `max_parallel_requests` (B2), and budgets (B3) are the
   fallback when a key has no own setting, shared across the team's keys.
   UI surface: the RPM/TPM/max-parallel fields and tier select on the Teams
   form; team budget rows on the Budgets page.
3. **Queue-timeout status**: resolved to 503 + `Retry-After` (Decisions);
   flag if any client SDK in the wild expects 429 there.
4. **Reserved-minimum semantics** (E1, resolved 2026-10-15): a share of
   concurrency slots. A tier's `reserved_slots` materialize into
   `budgets.reserved_share = reserved_slots / max_concurrent_requests` over
   the upstreams serving the team's keys (re-resolved when keys are created),
   and `computeWeight` applies the share as an additive floor term. Token-rate
   floors were rejected: they interact badly with fair-share decay.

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
