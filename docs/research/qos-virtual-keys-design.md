# QoS on Virtual Keys — Landscape & Design Recommendations

Last updated: 2026-10-15

Two halves: **(A)** how the ecosystem implements QoS — rate limiting, quotas,
fair-share scheduling, priority, queueing — per virtual key / tenant; **(B)**
what middLLMan should do, grounded in the actual repo code
(`internal/server/qos.go`, `budgets.go`, `metering.go`, `keys.go`, `proxy.go`)
and the v1 decisions in `docs/plan.md` ("over-budget owners are deprioritized,
never excluded"). `—` means "not found in official docs at research time".

## Part A — Landscape

### A.1 Gateway-side rate limiting & quotas

| Tool | QoS mechanisms | Per-key granularity | Enforcement behavior | Source |
|---|---|---|---|---|
| LiteLLM proxy | `max_budget` (USD) + `budget_duration` per key/team/user/org/project; `rpm_limit`, `tpm_limit`; per-model ITPM/OTPM (input/output tokens per minute); `max_parallel_requests`; budget-based routing; Request Prioritization (beta: priority queue, `priority` field, lower = first, Redis-backed across workers) | key, team, user, org, project, per-model | Reject: 429 + `Retry-After` (seconds until window resets); budgets are hard caps; prioritization queues instead | https://docs.litellm.ai/docs/proxy/virtual_keys · https://docs.litellm.ai/docs/proxy/io_token_rate_limits · https://docs.litellm.ai/docs/scheduler |
| Portkey (now Prisma AIRS AI Gateway) | Rate limits on providers/integrations: request-based and token-based, per minute/hour/day; budget limits: cost (USD) or token-based with alert thresholds and periodic reset; workspace-level budget & rate-limit enforcement | provider/integration, workspace (across keys) | Reject with a specific error code when a limit is reached; limit auto-resets after the period | https://docs.portkey.ai/docs/product/ai-gateway/virtual-keys/rate-limits · https://docs.portkey.ai/docs/product/ai-gateway/virtual-keys/budget-limits |
| Bifrost | Governance "Budgets and Limits" per virtual key: calendar-aligned budgets (monthly/quarterly/fiscal), reset durations, budget overrides, budget-increase requests (Enterprise); rate-limiting hierarchy incl. provider-level limits; customer-scoped rules | virtual key, customer, provider | Budget checking flow per request; over-limit requests blocked (specific status —) | https://docs.getbifrost.ai/features/governance/budget-and-limits · https://docs.getbifrost.ai/features/governance/virtual-keys |
| Kong Gateway | `rate-limiting-advanced` plugin: window + sync_rate, local/cluster/Redis strategies; **throttling "waiting room"**: over-limit requests are delayed and retried instead of rejected (429 only when the waiting room is full). `ai-rate-limiting-advanced` (AI Gateway Enterprise): token-based limits (total/prompt/completion tokens), per Consumer, Consumer Group, IP, header, path, **model**, provider | consumer, consumer group, IP, header, path, model, provider | Reject: 429 + JSON body + `X-RateLimit-Limit` / `X-RateLimit-Remaining` headers + `Retry-After`; or throttle (delay-and-retry) | https://docs.konghq.com/hub/kong-inc/rate-limiting-advanced/ · https://docs.konghq.com/hub/kong-inc/ai-rate-limiting-advanced/ |
| Cloudflare AI Gateway | Rate limiting: N requests per time frame, **fixed or sliding** window; free on all plans | per gateway | Reject: 429 Too Many Requests, request not processed | https://developers.cloudflare.com/ai-gateway/configuration/rate-limiting/ |
| Higress | `ai-token-rate-limit` plugin: `token_per_second` / `token_per_minute` / `token_per_hour` / `token_per_day` (request and response tokens), key-level dynamic rate limiting (per `apikey`), global limits per rule group, Redis-backed; `ai-quota` plugin | per API key (consumer), per rule group (global) | Reject: configurable `rejected_code` (default 429) + `rejected_msg` | https://higress.cn/en/docs/latest/user/plugins/ai/api-consumer/ai-token-ratelimit/ |
| Agent Router (formerly Envoy AI Gateway) | Two policies: **Usage-based Rate Limiting** = per-client allowance on a route (tracks input/output/total tokens from OpenAI-schema responses; model-specific limits via `x-ai-eg-model` header; custom token cost via CEL). **QuotaPolicy** = platform's upstream consumption budget (how many tokens the gateway may spend per backend/model across all routes and consumers; CEL cost weighting of input/output/cached/reasoning tokens; per-tenant/per-header bucket rules; **shadow mode** — evaluate without enforcing) | per client (descriptor), per route, per backend+model, per tenant/header | Reject: 429 Too Many Requests; usage charged after the response completes; shadow mode logs only | https://theagentrouter.ai/docs/capabilities/traffic/usage-based-ratelimiting · https://theagentrouter.ai/docs/capabilities/traffic/quota-policy |
| Helicone | Rate limits per plan tier | per Helicone key/org | Reject (specific code —) | https://www.helicone.ai/pricing · https://docs.helicone.ai/gateway/overview |
| one-api / new-api | Per-token quota (usage count), group-based rates, channel priority/weight | per token, per user group | Reject/deny when quota exhausted (—) | https://github.com/songquanpeng/one-api/blob/main/README.en.md |

### A.2 Queueing & scheduling algorithms (who exposes what)

- **Token bucket / fixed & sliding windows** are the gateway norm: Envoy's
  rate-limit service makes descriptor-based decisions
  (https://github.com/envoyproxy/ratelimit), Cloudflare offers fixed or
  sliding windows, Kong runs window + `sync_rate` with local/cluster/Redis
  counter strategies.
- **Priority queues**: LiteLLM's Request Prioritization (beta) puts requests
  in a priority queue keyed by a caller-supplied `priority` field (lower =
  first), Redis-backed across workers — a *caller-declared* priority, not
  usage-based.
- **SLURM-style fair-share** is the HPC model middLLMan already mirrors:
  Slurm's multifactor priority plugin computes job priority as a weighted sum
  of nine factors, including **fair-share** (difference between the resource
  portion promised and the portion consumed), **age** (time spent waiting),
  and **QOS** (https://slurm.schedmd.com/priority_multifactor.html).
- **Kong's throttling "waiting room"** is the clearest commercial
  queue-instead-of-reject admission pattern: over-limit requests are delayed
  and retried; only a full waiting room produces a 429
  (https://docs.konghq.com/hub/kong-inc/rate-limiting-advanced/).
- **Shadow mode** (evaluate a policy without enforcing it) exists in Agent
  Router's QuotaPolicy for safe rollout of quotas
  (https://theagentrouter.ai/docs/capabilities/traffic/quota-policy).

### A.3 Inference-serving side (what a queue in front of upstreams can assume)

- **vLLM**: continuous batching (v1 engine), PagedAttention, automatic prefix
  caching (https://docs.vllm.ai/en/latest/features/automatic_prefix_caching/).
  Per-request **priority scheduling: —** (no such feature found in current
  docs or `vllm/v1/engine` code as of 2026-10-15; there are design RFCs, but
  nothing landed that a gateway could rely on).
- **TGI** (HuggingFace): continuous batching, PagedAttention + Flash
  Attention, tensor parallelism, quantization
  (https://github.com/huggingface/text-generation-inference). Priority
  scheduling: —.
- **Sarathi-Serve** (OSDI 2024): chunked prefill + continuous batching to
  tame the throughput–latency tradeoff
  (https://arxiv.org/abs/2403.13212).
- Implication: upstreams themselves are FIFO/continuous-batching engines
  without tenant priorities — so **all tenant-level QoS must be enforced at
  the gateway (middLLMan), which is exactly where the QoS queue sits**.
  `max_concurrent_requests` per upstream is the right lever; there is no
  upstream-side priority to defer to.

### A.4 Exemplary designs and what middLLMan already mirrors

1. **LiteLLM budgets + RPM/TPM** — the reference OSS design: hard budgets
   (`max_budget`/`budget_duration`) plus per-minute token limits, both
   per virtual key, both rejecting with 429 + `Retry-After`.
   middLLMan mirrors the budget half (per-owner `tokens_limit` + period +
   optional `hard_cap_tokens` → 429 + `Retry-After` in `proxy.go:81-87`) but
   has **no per-minute RPM/TPM** — that is the main gap (see B.2).
2. **Agent Router's dual policy** — separates *client allowance*
   (usage-based rate limiting) from *platform upstream budget* (QuotaPolicy),
   counts tokens after the response, supports CEL cost weighting and shadow
   mode. middLLMan has the client side (budgets/fair-share) but no
   upstream-spend budget and no shadow mode (see B.8, B.10).
3. **SLURM fair-share** — weighted multifactor priority with fair-share
   decay, age, and QOS factors. middLLMan's `computeWeight`
   (`internal/server/qos.go:22-52`) mirrors this directly: usage-ratio decay
   (1.0 → 0.1), `priority_multiplier` (QOS analog), queue aging (age analog).
   One divergence: aging is currently inert (see B.1).

## Part B — Design recommendations for middLLMan

Current implementation baseline (verified in code):

- `internal/server/qos.go` — `computeWeight(usageRatio, priorityMultiplier,
  queueWait)`: ratio ≤ 0.5 → 1.0; 0.5–1.0 → decay to 0.5; > 1.0 → decay to
  0.1 (floor at ratio 2.0); × `priority_multiplier`; + aging up to +0.5 over
  10 min; floor 0.01. `upstreamDispatcher`: per-upstream max-heap priority
  queue (weight desc, FIFO within equal weight), `max_concurrent_requests`,
  `queue_bypass`, `max_queue_wait_seconds`.
- `internal/server/proxy.go:81-129` — `checkHardCap` → 429 + `Retry-After`;
  `computeOwnerWeight` → `enqueue`; `X-middLLMan-Queue-Position` /
  `X-middLLMan-Weight` headers while queued; queue-wait timeout → 503
  "queue wait timeout" (no `Retry-After`).
- `internal/server/budgets.go` — per-owner budgets (team/user):
  `tokens_limit`, `period` (daily/monthly), `hard_cap_tokens`,
  `priority_multiplier`; `getConsumption` sums `usage_events` for the period.
- `internal/server/metering.go` — per-request token metering (exact from the
  `usage` field, ~4 chars/token estimate fallback) feeding budgets/QoS.
- `internal/server/keys.go` — a virtual key binds to exactly one upstream +
  one team (OSS) or one user (enterprise).

Recommendations:

1. **Make queue aging actually anti-starvation (fix, S, OSS).**
   *What:* recompute a queued request's effective weight while it waits (or
   apply the aging bonus at pop time), instead of freezing the weight at
   enqueue. *Why:* `computeWeight` implements SLURM-style aging
   (+0.5 over 10 min), but `proxy.go:104` calls it with `queueWait = 0` and
   the heap never re-weights — so a permanently-queued low-weight request
   never catches up, and the aging term is dead code today. SLURM's age
   factor exists precisely to prevent this. *Where:*
   `internal/server/qos.go` (`upstreamDispatcher.run` / `queuedRequest` — add
   a re-weight pass on each pop or a periodic ticker; store `enqueued` —
   already present — and pass `time.Since(enqueued)`).
2. **Per-key RPM/TPM token buckets alongside budgets (M, OSS).**
   *What:* sliding-window requests-per-minute and tokens-per-minute limits
   per virtual key, enforced before the QoS queue, rejecting with 429 +
   `Retry-After`. *Why:* every serious gateway does per-key TPM/RPM (LiteLLM
   ITPM/OTPM, Portkey token limits, Higress `ai-token-rate-limit`, Kong AI
   Rate Limiting Advanced); middLLMan's v1 deliberately deferred rate
   limiting (`docs/plan.md`), and budgets alone cannot answer "how fast".
   Token counting can reuse `metering.go` estimates for admission (charge
   exact tokens post-response, like Agent Router). *Where:* new
   `internal/server/ratelimit.go` + pre-queue check in `proxy.go` next to
   `checkHardCap` (`qos.go:checkHardCap` is the pattern to copy).
3. **Standardize rejection semantics and rate-limit headers (S, OSS).**
   *What:* every 429/queue-timeout carries `Retry-After` plus
   `X-RateLimit-Limit` / `X-RateLimit-Remaining` / `X-RateLimit-Reset`
   (Kong's header set), and the queue-wait timeout in `proxy.go:127` gets a
   `Retry-After` too (it currently returns a bare 503). *Why:* Kong and
   LiteLLM both publish `Retry-After`; Kong publishes `X-RateLimit-*` —
   clients and SDKs rely on these to back off correctly. middLLMan already
   emits `Retry-After` for hard caps and `X-middLLMan-Queue-Position` /
   `X-middLLMan-Weight` while queued; make the set consistent. *Where:*
   `internal/server/proxy.go` (three rejection sites) + `qos.go
   checkHardCap`.
4. **Per-key concurrency caps (M, OSS).**
   *What:* `max_parallel_requests` per virtual key (LiteLLM has this exact
   field), enforced by counting in-flight requests per owner in the
   dispatcher. *Why:* `upstreamDispatcher` already tracks owner on each
   `queuedRequest` — counting in-flight per owner is a small extension, and
   it stops one key from filling all `max_concurrent_requests` slots.
   *Where:* `internal/server/qos.go` (`upstreamDispatcher` in-flight map by
   owner) + `proxy.go` admission check.
5. **Per-key budgets with owner fallback (M, OSS; per-key granularity is
   the enterprise upsell).** *What:* allow a budget row keyed by
   `owner_type = 'key'` that overrides the team/user budget for that key.
   *Why:* budgets today are per team/user only (`budgets.go`); teams share
   one key per upstream in OSS, but enterprise personal keys make per-key
   budgets the natural fine-grained control — and LiteLLM/Portkey/Bifrost
   all set limits at key level. *Where:* `internal/server/budgets.go`
   (`getBudget` in `qos.go` — add key lookup before owner lookup) + migration.
6. **Named priority tiers on top of `priority_multiplier` (S, OSS core /
   enterprise tier management).** *What:* the multiplier already exists
   per budget (`budgets.priority_multiplier`); expose it as named tiers
   (e.g. free/standard/priority) settable on teams and keys in the admin UI.
   *Why:* it is the SLURM QOS factor and every commercial gateway sells
   priority tiers (Portkey Production vs Enterprise, Kong consumer-group
   pricing tiers). Tier *management* (who can assign tiers, audit of tier
   changes) is the enterprise gate. *Where:* `internal/server/budgets.go`
   + web UI.
7. **Per-owner queue visibility in the QoS dashboard (M, OSS team-level /
   enterprise per-key).** *What:* extend `qosDashboard` (`budgets.go`) to
   report per-owner queue depth, position, and wait time, not just
   per-upstream aggregates. *Why:* `queuedRequest.queuePos` is already
   computed (`qos.go:updatePositions`) and even sent to the caller as
   `X-middLLMan-Queue-Position`, but the dashboard shows only upstream-level
   depth/in-flight. Agent Router and LiteLLM both expose per-consumer usage
   state. *Where:* `internal/server/budgets.go` (`qosDashboard`) +
   `internal/server/qos.go` (per-owner counters).
8. **Shadow mode for budgets and rate limits (M, OSS).**
   *What:* a `shadow` flag on budgets/rate limits that evaluates and logs
   the would-be verdict without enforcing it. *Why:* Agent Router's
   QuotaPolicy has exactly this for safe quota rollout; it is the difference
   between "we think this budget is right" and "we know". *Where:*
   `internal/server/budgets.go` + `proxy.go` (log-and-allow path).
9. **Guaranteed minimum (reservation) per owner (L, enterprise
   differentiator).** *What:* alongside fair-share decay, let an owner hold
   a reserved token share that whales cannot crowd out (SLURM QOS/partition
   shares are the model). *Why:* fair-share deliberately deprioritizes
   over-budget owners but gives no floor; enterprises running mixed
   workloads need "team A always gets at least X". *Where:*
   `internal/server/qos.go` (`computeWeight` — reservation term) +
   `budgets.go`. Enterprise gate per `docs/plan.md` open-core model.
10. **Upstream-spend budget (platform-side quota) (M, OSS candidate /
    enterprise differentiator).** *What:* a per-upstream (and optionally
    per-model) token budget for what middLLMan itself may spend — the Agent
    Router QuotaPolicy analog, distinct from per-tenant budgets. *Why:*
    per-owner budgets cap *tenants*; nothing caps the *platform's* spend on
    a provider (e.g. a runaway upstream bill). Agent Router explicitly
    separates the two questions. *Where:* `internal/server/budgets.go` (new
    budget scope `upstream`) + `proxy.go` pre-queue check.

Suggested sequencing: 1 → 3 → 2 (aging fix and header semantics are small
and make the queue observable before adding limiters), then 4/5/7 as the
"per-key QoS" bundle, then 6/8, then 9/10 as enterprise differentiators.

## Sources

- LiteLLM virtual keys / budgets: https://docs.litellm.ai/docs/proxy/virtual_keys
- LiteLLM rate limits (ITPM/OTPM, 429 + Retry-After): https://docs.litellm.ai/docs/proxy/io_token_rate_limits
- LiteLLM Request Prioritization (beta): https://docs.litellm.ai/docs/scheduler
- Portkey rate limits: https://docs.portkey.ai/docs/product/ai-gateway/virtual-keys/rate-limits
- Portkey budget limits: https://docs.portkey.ai/docs/product/ai-gateway/virtual-keys/budget-limits
- Bifrost budgets & limits: https://docs.getbifrost.ai/features/governance/budget-and-limits
- Bifrost virtual keys: https://docs.getbifrost.ai/features/governance/virtual-keys
- Kong rate-limiting-advanced (429, X-RateLimit-*, Retry-After, waiting-room throttling): https://docs.konghq.com/hub/kong-inc/rate-limiting-advanced/
- Kong AI Rate Limiting Advanced (token-based, per consumer/model/provider): https://docs.konghq.com/hub/kong-inc/ai-rate-limiting-advanced/
- Cloudflare AI Gateway rate limiting (fixed/sliding window, 429): https://developers.cloudflare.com/ai-gateway/configuration/rate-limiting/
- Higress AI Token Rate Limiting (per-key TPM, configurable 429): https://higress.cn/en/docs/latest/user/plugins/ai/api-consumer/ai-token-ratelimit/
- Agent Router usage-based rate limiting: https://theagentrouter.ai/docs/capabilities/traffic/usage-based-ratelimiting
- Agent Router Quota Policy (upstream budget, shadow mode): https://theagentrouter.ai/docs/capabilities/traffic/quota-policy
- Envoy rate limit service (descriptor-based decisions): https://github.com/envoyproxy/ratelimit
- SLURM multifactor priority (fair-share, age, QOS factors): https://slurm.schedmd.com/priority_multifactor.html
- vLLM automatic prefix caching: https://docs.vllm.ai/en/latest/features/automatic_prefix_caching/
- vLLM v1 engine (priority scheduling checked, not present): https://github.com/vllm-project/vllm/tree/main/vllm/v1/engine
- TGI (continuous batching, PagedAttention): https://github.com/huggingface/text-generation-inference
- Sarathi-Serve (chunked prefill, OSDI 2024): https://arxiv.org/abs/2403.13212
- Helicone gateway/pricing: https://docs.helicone.ai/gateway/overview · https://www.helicone.ai/pricing
- one-api: https://github.com/songquanpeng/one-api/blob/main/README.en.md
- Repo code: `internal/server/qos.go`, `internal/server/budgets.go`, `internal/server/metering.go`, `internal/server/keys.go`, `internal/server/proxy.go`, `docs/plan.md`
