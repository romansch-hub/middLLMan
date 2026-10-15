# AI Gateway Landscape — OSS vs Enterprise

Last updated: 2026-10-15

Competitive survey of AI/LLM gateway products, split into open-source /
self-hostable and enterprise / commercial / managed groups. `—` means "not
found in official docs at research time" — nothing here is invented. License
claims were verified against each repository's LICENSE file on 2026-10-15.

## Open-source / self-hostable

### Table A — identity, deployment, routing

| Tool | License / edition | Deployment | Multi-upstream routing & load balancing | Fallbacks & retries |
|---|---|---|---|---|
| LiteLLM proxy | MIT (core); `enterprise/` dir under separate license | Python service; Docker, Kubernetes/Helm | simple-shuffle (default), least-busy, usage-based, latency-based, cost-based; tag/budget/health-check routing | Automatic provider failover (in-order), content-policy & context-window fallbacks, retries with cooldowns |
| Bifrost (maximhq) | Apache-2.0 | Go single binary; Docker, Kubernetes/Helm, `npx` | Provider routing, adaptive load balancing, session affinity, complexity router (beta) | Automatic retries & fallbacks across providers |
| Portkey AI Gateway (OSS) | MIT | Node.js; Docker, Kubernetes/Helm, EC2 quick-launch | Conditional routing, load balancing, canary testing | Fallbacks between providers/models, automatic retries, circuit breaker |
| Lasso MCP Gateway | MIT | Python (PyPI `mcp-gateway`) | Unified discovery of many MCP servers behind one endpoint | — |
| Agent Router (formerly Envoy AI Gateway) | Apache-2.0 | Kubernetes control plane + Envoy data plane; Helm, `aigw` CLI | `AIGatewayRoute` across multiple `AIServiceBackend`s; policy-based routing | Automatic failover across backends |
| kgateway | Apache-2.0 | Kubernetes (Gateway API) control plane for Envoy; Helm | Gateway-API routing, centralized auth/rate limiting; AI via related `agentgateway` project | — |
| Gloo Gateway (OSS) | Apache-2.0 | Kubernetes (Envoy-based) | Gateway-API conformant routing | — |
| Higress | Apache-2.0 (CNCF Sandbox) | Kubernetes (Istio + Envoy based); Helm | AI model routing, canary release, load balancing via Envoy/Istio | Fallback routing via Wasm/plugin layer (— per-plugin) |
| Kong Gateway (OSS core) | Apache-2.0 | Docker, Kubernetes (KIC) | Routing, load balancing, health checking across services | Retries; AI provider fallbacks via AI Proxy plugins |
| Apache APISIX | Apache-2.0 | Docker, Kubernetes (ingress controller), standalone | Plugin-based routing/load balancing; `ai-proxy` for multi-provider | `ai-*` plugins; upstream retries configurable |
| Helicone (OSS) | Apache-2.0 | Self-host (Docker) or Helicone Cloud | Intelligent routing to 100+ models via one API key | Automatic fallbacks |
| one-api | MIT | Go single binary | Load balancing across "channels" (upstreams) | — |
| new-api | AGPL-3.0 | Go single binary (web console) | Routing, access, usage and cost management for models/apps/agents | — |
| Veloera | — (could not verify; repo not reachable at research time) | — (one-api fork) | — | — |

Note: Gloo OSS reaches **end of life on 2026-12-31**; Solo donated it to the
CNCF as **kgateway** and urges migration. Treat kgateway, not Gloo, as the
live Solo/CNCF line.

### Table B — controls, observability, tenancy

| Tool | Rate limiting & quotas | Caching | Guardrails integration | Observability | Virtual keys / tenancy | Notable differentiators |
|---|---|---|---|---|---|---|
| LiteLLM proxy | RPM/TPM (incl. input/output TPM per model), `max_budget` + `budget_duration` per key/team/user/org/project, `max_parallel_requests`; 429 + `Retry-After` | Exact + semantic (Redis, Valkey, ElastiCache, Memorystore, Qdrant, S3/GCS, local, disk) | Config-declared guardrails (Lakera, Aporia, Presidio PII masking, Cato, built-in prompt-injection), pre/during/post-call, bring-your-own | Spend tracking, logging, Prometheus metrics, admin UI | Virtual keys with per-key/team/user/org budgets | Broadest OSS feature set; 100+ providers; de-facto reference OSS gateway |
| Bifrost | Governance "budgets and limits" per virtual key (calendar-aligned budgets) | Exact-match + semantic similarity (no embeddings required for direct mode; vector stores optional) | — | OpenTelemetry, content logging, latency/overhead breakdown | Virtual keys (`x-bf-vk` / `sk-bf-*`), access profiles, budgets, rate limits | Go performance; drop-in LiteLLM replacement with migration guide |
| Portkey AI Gateway (OSS) | Rate limits hourly/daily/per-minute on requests or tokens; usage limits by cost or tokens | Simple + semantic cache | Integrated guardrails (managed Portkey product) | — (Observability is a separate Portkey product) | Virtual keys (platform concept) | 250+ LLMs; config-file driven; Gateway 2.0 pre-release merging enterprise features into OSS; **acquired by Palo Alto Networks — gateway now branded "Prisma AIRS AI Gateway" (2026-10)** |
| Lasso MCP Gateway | — | — | Secret/token masking (12 built-in patterns), Presidio PII guardrail, injection/jailbreak detection, server security scanner, audit log | Dashboard: server status, metrics, real-time view | — | MCP-focused; the middLLMan v2 reference target |
| Agent Router (Envoy AI Gateway) | Backend rate limiting via Envoy rate-limit service (token-based descriptors) | — | `BackendSecurityPolicy` (credentials), fine-grained access control/authorization | Usage attribution, Envoy metrics | — (Kubernetes-native; auth via security policies) | Kubernetes-native; Envoy ecosystem; renamed Agent Router under the Agentic AI Foundation |
| kgateway | Rate limiting (Envoy-based, centralized) | — | — | — | Kubernetes-native tenancy | CNCF home of the former Gloo; "most widely deployed" k8s gateway claim |
| Gloo Gateway (OSS) | Rate limiting (Envoy-based) | — | — | — | Kubernetes-native | **EOL 2026-12-31** — migrate to kgateway |
| Higress | AI Token Rate Limiting plugin, AI Quota Management plugin, cluster rate limiting | AI Cache plugin | AI Content Security, AI Data Masking plugins | AI Statistics plugin | Kubernetes-native; consumer-level quotas | AI-native gateway (Alibaba/CNCF Sandbox); Wasm plugin hub; MCP support |
| Kong Gateway (OSS core) | `rate-limiting` plugin; AI Rate Limiting Advanced (token-based) | Response caching; AI Semantic Cache plugin | AI Prompt Guard, AI content-security plugins | Requests/tokens/errors/latency analytics via AI plugins | Consumers + key auth; consumer groups with token quotas & cost budgets (Konnect) | Mature API gateway; AI is a plugin layer; enterprise = Konnect |
| Apache APISIX | `limit-req`/`limit-count`; `ai-rate-limiting` plugin | — (response caching plugin available) | AI content-moderation plugins | Built-in Prometheus metrics | Consumers + key auth | Apache project; large plugin ecosystem |
| Helicone (OSS) | Rate limits (per Helicone Cloud plan table) | Caching | — | Core product: LLM observability (traces, sessions, cost, latency) | Helicone API keys | Observability-first; OSS gateway + managed cloud |
| one-api | Per-token quota (usage count), group-based rates | — | — | Quota details, logs | Tokens with expiry/usage-count; user & channel grouping | Lightweight key/quota proxy for sharing one upstream key |
| new-api | Usage & cost accounting, quota management | — | — | Usage analytics, cost accounting, usage logs | Accounts/teams, channels | Actively maintained one-api fork; **AGPL-3.0** (not MIT) |
| Veloera | — | — | — | — | — | Unverified at research time |

## Enterprise / commercial / managed

### Table A — identity, deployment, routing

| Tool | Edition model | Deployment | Multi-upstream routing & load balancing | Fallbacks & retries |
|---|---|---|---|---|
| Portkey (managed) — now **Prisma AIRS AI Gateway** (Palo Alto Networks) | Developer free forever; Production $49/mo; Enterprise custom (as of 2026-10) | SaaS (hybrid/self-host options on Enterprise) | Conditional routing, load balancing, canary | Fallbacks, automatic retries, circuit breaker |
| LiteLLM Enterprise | Annual, sized to gateway request capacity — "never per token"; 30-day trial (as of 2026-10) | Self-hosted (incl. air-gapped), same codebase as OSS | Everything in OSS proxy | Everything in OSS proxy |
| Kong Konnect / Enterprise | Custom / contact sales (as of 2026-10 — verify on pricing page) | SaaS (Konnect) or self-managed | Routing & load balancing across AI providers | AI provider fallbacks |
| Cloudflare AI Gateway | **Free on all plans** (core features; as of 2026-10; log retention per Workers Logs pricing since 2026-09-24) | SaaS (Cloudflare edge) | Dynamic routing to providers (OpenAI, Anthropic, Google, Workers AI, ...) | Request retry and model fallbacks |
| Helicone Cloud | Hobby free (10k req/mo); Pro $79/mo; Team $99/mo; Enterprise custom (as of 2026-10) | SaaS (OSS gateway self-hostable) | Intelligent routing, 100+ models, 1 API key | Automatic fallbacks |
| TrueFoundry | Developer $0 (≤3 users); Pro $25/user/mo (20k requests/user/mo + $20 per extra 100K); Enterprise custom annual (as of 2026-10) | SaaS or self-hosted/on-prem | LLM Gateway + MCP Gateway + Agent Gateway | — |
| Nebius AI Gateway | — (could not verify a current AI Gateway offering as of 2026-10-15) | — | — | — |
| AWS Bedrock inference profiles | Pay-per-token passthrough (no markup) | Managed (AWS) | Cross-Region inference profiles distribute requests across AWS Regions for a model | — (managed routing) |
| Azure AI Foundry | Consumption + committed tiers (verify) | Managed (Azure) | Model catalog/inference across providers | — |
| Google Vertex AI | Pay-per-token / provisioned throughput | Managed (GCP) | Model Garden; provisioned throughput | — |

### Table B — controls, observability, tenancy

| Tool | Rate limiting & quotas | Caching | Guardrails | Observability | Virtual keys / tenancy | Notable differentiators |
|---|---|---|---|---|---|---|
| Portkey (managed) | Granular budget & rate limits (Enterprise Essentials) | Simple & semantic caching | LLM & partner guardrails | Logs, traces, feedback, custom metadata | Key management, RBAC, SSO | Control-panel product: gateway + guardrails + prompts + observability |
| LiteLLM Enterprise | Everything in OSS + org/team admins | Everything in OSS | Everything in OSS (incl. guardrails) | Audit logs (enterprise), SSO + SCIM, RBAC | Org/team/key hierarchy | Governance, security, support on the OSS gateway; air-gapped deploy |
| Kong Konnect / Enterprise | AI Rate Limiting Advanced (token-based); pricing tiers (Free/Pro/Enterprise) with token quotas & cost budgets | AI Semantic Cache; AI Prompt Compressor | AI Prompt Guard / security plugins | Usage analytics (requests, tokens, errors, latency); Konnect observability; billing & metering | Consumer groups; model provider scope by team/department | Full API-management platform + AI layer |
| Cloudflare AI Gateway | Rate limiting (request-based) | Caching | DLP scanning free on all plans (2 predefined profiles without Zero Trust) | Dashboard analytics (requests, tokens, cost), logging | Cloudflare account/keys | Free core on all plans; inference passthrough with no markup |
| Helicone Cloud | Rate limits per plan | Caching | — | Core product: observability (traces, sessions, alerts, HQL) | Helicone API keys, organizations/seats | Observability-first; usage-based pricing on paid tiers |
| TrueFoundry | Budget limiting (Pro+), SSO & custom roles | — | Third-party guardrails & advanced observability (Enterprise) | Usage analytics, audit exports (Enterprise) | Teams, service accounts, virtual keys | MLOps platform (deploy/train/serve) + AI gateway |
| Nebius AI Gateway | — | — | — | — | — | Unverified at research time |
| AWS Bedrock inference profiles | Managed service quotas | — (prompt caching per model) | Bedrock Guardrails (separate service) | CloudWatch metrics & logs, cost-allocation tags | IAM; application inference profiles for cost tracking | Hyperscaler reference: cross-region routing + cost attribution |
| Azure AI Foundry | — | — | Azure AI Content Safety (separate service) | — | Entra ID / RBAC | Hyperscaler reference: model catalog & inference |
| Google Vertex AI | — | Context caching per model | Model Armor (separate service) | Cloud Monitoring | IAM | Hyperscaler reference: Model Garden |

## Implications for middLLMan

1. **v1 (metering/budgets/QoS) — the fair-share differentiator is still
   unclaimed in OSS.** Every OSS gateway does budgets/rate limits as *hard
   caps* (LiteLLM `max_budget`, Bifrost budgets-and-limits, Portkey rate
   limits, Kong token quotas). middLLMan's "over-budget owners are
   deprioritized, never excluded" (SLURM-style fair-share in
   `internal/server/qos.go`) has no direct OSS equivalent — keep it as the
   headline v1 differentiator and document it as such.
2. **Token-based rate limiting is table stakes, not a differentiator.**
   LiteLLM (ITPM/OTPM per model), Kong AI Rate Limiting Advanced, Higress AI
   Token Rate Limiting and Portkey (per-minute token limits) all do
   tokens-per-minute. middLLMan deliberately deferred rate limiting in v1
   (`docs/plan.md` non-goal); the QoS research doc
   (`qos-virtual-keys-design.md`) should recommend RPM/TPM token buckets
   *alongside* budgets as a v1.x addition so the proxy can answer "how fast"
   as well as "how much".
3. **Caching (exact + semantic) is the most common "missing" OSS feature
   relative to middLLMan.** LiteLLM, Portkey, Bifrost, Cloudflare, Kong and
   Helicone all ship it. It is out of scope for v1/v2 but is the natural
   next efficiency lever after guardrails; note it in the v3 enterprise
   plan as a candidate differentiator (semantic cache needs embeddings —
   an upstream dependency middLLMan currently doesn't have).
4. **Guardrails are becoming a gateway-layer commodity.** LiteLLM does
   config-declared guardrails (Lakera/Presidio/etc.), Portkey sells integrated
   guardrails, Kong has AI Prompt Guard, Higress has AI Content Security +
   AI Data Masking, Cloudflare has free DLP scanning. This validates the v2
   plan (`docs/plan-v2-guardrails.md`): middLLMan's pure-Go, in-process
   guardrail engine is the right architecture for a single-binary product —
   see `guardrails-landscape.md` for the tool-by-tool comparison.
5. **Virtual keys with per-key budgets/limits is the common tenancy model.**
   LiteLLM (key/team/user/org), Bifrost (`x-bf-vk` + access profiles +
   budgets + rate limits), TrueFoundry, Kong consumer groups. middLLMan's
   key→team→upstream binding is simpler (one upstream per key); per-key
   budgets (not just per-team) are a gap worth closing — see the QoS design
   doc recommendation on per-key token buckets.
6. **Routing/load-balancing breadth varies hugely.** LiteLLM, Portkey and
   Bifrost do multi-provider routing; the k8s gateways (kgateway, Agent
   Router, Higress, Kong, APISIX) do it via Envoy/Istio data planes.
   middLLMan's model (admin registers upstreams, key binds to one upstream)
   intentionally avoids multi-provider routing in v1 — the trade-off is
   failover: LiteLLM/Portkey/Bifrost/Helicone/Cloudflare all do automatic
   cross-provider failover, which middLLMan does not. A v3 candidate.
7. **Open-core is the proven business model here.** LiteLLM (OSS free /
   Enterprise annual capacity-based), Portkey (OSS + managed tiers),
   Bifrost (OSS + Enterprise), TrueFoundry (Developer/Pro/Enterprise),
   Helicone (OSS + Cloud tiers) all run the same playbook as middLLMan's
   OSS/Enterprise split — validates `docs/plan.md`'s open-core decision
   and the v3 enterprise plan (`docs/plan-v3-enterprise.md`).
8. **Watch the consolidation events.** Gloo OSS → kgateway (CNCF) with a
   2026-12-31 EOL, and Envoy AI Gateway → Agent Router (Agentic AI
   Foundation) are reminders that OSS gateway projects get donated/renamed;
   when citing competitors in marketing, pin to current names and check
   license + EOL status each refresh.
9. **License hygiene matters for classification.** one-api is MIT but its
   successor forks are not uniform: new-api is **AGPL-3.0**. Always verify
   the LICENSE file, not the fork's reputation, before calling a tool
   "permissively licensed" (done for every row above on 2026-10-15).

## Sources

- LiteLLM — license: https://github.com/BerriAI/litellm/blob/main/LICENSE · virtual keys/budgets: https://docs.litellm.ai/docs/proxy/virtual_keys · rate limits (ITPM/OTPM, 429 + Retry-After): https://docs.litellm.ai/docs/proxy/io_token_rate_limits · caching: https://docs.litellm.ai/docs/proxy/caching · load balancing: https://docs.litellm.ai/docs/proxy/load_balancing · fallbacks: https://docs.litellm.ai/docs/proxy/reliability · guardrails: https://docs.litellm.ai/docs/proxy/guardrails/quick_start · pricing: https://litellm.ai/pricing
- Bifrost — license: https://github.com/maximhq/bifrost/blob/main/LICENSE · README: https://github.com/maximhq/bifrost · virtual keys/governance: https://docs.getbifrost.ai/features/governance/virtual-keys · budgets & limits: https://docs.getbifrost.ai/features/governance/budget-and-limits · semantic caching: https://docs.getbifrost.ai/features/semantic-caching
- Portkey AI Gateway (OSS) — license: https://github.com/Portkey-AI/gateway/blob/main/LICENSE · README: https://github.com/Portkey-AI/gateway · features: https://docs.portkey.ai/docs/product/ai-gateway · pricing: https://portkey.ai/pricing · acquisition ("Portkey is now PRISMA AIRS AI Gateway"): https://portkey.ai/
- Lasso MCP Gateway — license: https://github.com/lasso-security/mcp-gateway/blob/main/LICENSE · README: https://github.com/lasso-security/mcp-gateway
- Agent Router (formerly Envoy AI Gateway) — license: https://github.com/envoyproxy/ai-gateway/blob/main/LICENSE · README (rename notice): https://github.com/envoyproxy/ai-gateway · docs: https://theagentrouter.ai/docs
- kgateway — license: https://github.com/kgateway-dev/kgateway/blob/main/LICENSE · README: https://github.com/kgateway-dev/kgateway · site: https://kgateway.dev/
- Gloo Gateway (OSS EOL notice) — license: https://github.com/solo-io/gloo/blob/main/LICENSE · README (EOL 2026-12-31, donated to CNCF as kgateway): https://github.com/solo-io/gloo
- Higress — license: https://github.com/alibaba/higress/blob/main/LICENSE · README: https://github.com/alibaba/higress · docs (AI plugin list): https://higress.cn/en/docs/latest/overview/what-is-higress/
- Kong Gateway — license: https://github.com/Kong/kong/blob/master/LICENSE · README: https://github.com/Kong/kong · AI Gateway docs: https://docs.konghq.com/gateway/latest/ai-gateway/ · pricing: https://konghq.com/pricing
- Apache APISIX — license: https://github.com/apache/apisix/blob/master/LICENSE · README: https://github.com/apache/apisix
- Helicone — license: https://github.com/helicone/helicone/blob/main/LICENSE · README: https://github.com/helicone/helicone · gateway docs: https://docs.helicone.ai/gateway/overview · pricing: https://www.helicone.ai/pricing
- one-api — license: https://github.com/songquanpeng/one-api/blob/main/LICENSE · README: https://github.com/songquanpeng/one-api/blob/main/README.en.md
- new-api — license: https://github.com/Calcium-Ion/new-api/blob/main/LICENSE · README: https://github.com/Calcium-Ion/new-api
- Veloera — repo: https://github.com/VeloeraDev/Veloera (not reachable at research time; unverified)
- Cloudflare AI Gateway — docs: https://developers.cloudflare.com/ai-gateway/ · pricing: https://developers.cloudflare.com/ai-gateway/reference/pricing/
- TrueFoundry — pricing: https://www.truefoundry.com/pricing · docs: https://docs.truefoundry.com/
- AWS Bedrock inference profiles — https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles.html
- Azure AI Foundry — https://azure.microsoft.com/en-us/products/ai-foundry
- Google Vertex AI — https://cloud.google.com/vertex-ai
- Nebius — https://nebius.com/ and https://docs.nebius.com/ (no AI Gateway offering found)
- agentgateway (kgateway's AI project) — https://agentgateway.dev/

*Pricing figures are as of 2026-10-15 and change often — re-verify before
publishing externally.*
