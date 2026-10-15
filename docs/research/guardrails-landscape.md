# Guardrails & LLM Security Landscape

Last updated: 2026-10-15

Survey of guardrail / LLM-security tooling — open-source and enterprise — for
PII detection, prompt-injection/jailbreak defense, toxicity, secret detection,
and policy enforcement. Mapped against middLLMan's v2 plan
(`docs/plan-v2-guardrails.md`), whose reference target is Lasso Security's
MIT-licensed OSS MCP Gateway. `—` means "not found in official docs at research
time". Licenses were verified against repository LICENSE files (or PyPI
metadata where the repo moved) on 2026-10-15.

## Open-source / self-hostable

| Tool | License | Detection coverage | Enforcement actions | Deployment | Notable differentiators |
|---|---|---|---|---|---|
| Lasso MCP Gateway | MIT | Secret/token masking (12 built-in patterns), PII (Presidio guardrail), prompt-injection/jailbreak/harmful-content, server security scanner | mask / block / warn; audit log of every request | Python gateway proxying MCP servers | The middLLMan v2 reference target; MCP-focused |
| Microsoft Presidio | MIT | PII detection across text, images, structured data — NLP (spaCy), pattern/regex, deny-list recognizers; custom pipelines | anonymize: mask, redact, replace, hash, encrypt | In-process Python library + REST services (analyzer/anonymizer) | The industry-standard OSS PII engine; detection only, no LLM-content checks |
| Protect AI llm-guard | MIT | Input scanners: Anonymize (PII), BanCode/BanSubstrings/BanTopics/BanCompetitors, Code, Gibberish, InvisibleText, Language, PromptInjection, Regex, Secrets, Sentiment, TokenLimit, Toxicity. Output scanners: Ban*, Bias, Code, Deanonymize, JSON, Language(Same), MaliciousURLs, NoRefusal, ReadingTime, FactualConsistency, Gibberish, Regex, Relevance, Sensitive, Sentiment, Toxicity, URLReachability | sanitize / block via scanner verdicts (request-side and response-side) | In-process Python library | Broadest modular scanner catalog in OSS; composable pipeline |
| Rebuff | Apache-2.0 (PyPI; now maintained by ProtectAI) | Prompt-injection attacks via multi-layered defense (canary tokens, structure & content detection) | flag / block | In-process Python library | PI-attack specialist; original `rebuff-ai` GitHub org no longer public — package lives on under ProtectAI |
| NVIDIA NeMo Guardrails | Apache-2.0 | Programmable rails: input rails (incl. self-check input / jailbreak), output rails (self-check output for factuality/hallucination), dialog & retrieval rails, off-topic, toxicity via custom actions | block / alter / validate via Colang flows | In-process Python library + NVIDIA NIM microservice container | Colang policy language; rails can make LLM calls per check (latency/cost trade-off) |
| garak (NVIDIA) | Apache-2.0 | Red-team probes: hallucination, data leakage, prompt injection, misinformation, toxicity generation, jailbreaks | report only (scanner, not enforcement) | CLI / Python library | "nmap for LLMs" — vulnerability scanner for testing, not a runtime guardrail |
| promptfoo | MIT (part of OpenAI since 2025; remains OSS) | Red-team plugin corpus (injection, jailbreak, PII leakage, toxicity, …) + assertion-based guardrails for evals | eval-time assertions / CI gates | CLI / library / hosted | Eval & red-teaming first; guardrails via assertions; very large plugin set |
| Guardrails AI | Apache-2.0 | Validator framework: regex, PII, toxicity, secrets, bias, hallucination, JSON-schema, custom validators (Guardrails Hub) | validate / correct / retry (`on_fail` handlers) | In-process Python library | Validator + retry semantics; **hosted remote inferencing discontinued (cutoff 2026-08-25), validators moving to plain PyPI packages** |
| Invariant Gateway | Apache-2.0 | Agent/LLM observability + policy guardrails (Explorer policies) across agents, tool calls, MCP | observe / enforce via gateway policies | Lightweight LLM proxy (sidecar) + Invariant Explorer SaaS | Zero-config tracing gateway; MCP protocol support |
| Patronus Lynx | — (no LICENSE file in repo) | Hallucination detection (open model + inference/finetuning code, vLLM) | detect / score | Library + model weights | Open hallucination detector; research-grade |
| Patronus Glider | CC BY-NC-SA 4.0 (non-commercial) | Eval/guardrail scoring model | score | Library + model | Non-commercial license — not embeddable in a commercial product |
| WhyLabs LangKit | Apache-2.0 | Text metrics for monitoring LLM interactions (regex, toxicity, sentiment, PII, relevance, …) | measure / flag | In-process Python library | Monitoring metrics toolkit (WhyLabs), not a blocking guardrail |
| Lakera Gandalf | Apache-2.0 | Red-team attack code ("Gandalf the Red: Adaptive Security for LLMs" paper reproduction) | research / testing | Research code + Gandalf.lakera.ai game | Lakera's OSS is research code; **"Lakera Vigil" not found as an OSS project** (checked lakerai/LakeraAI orgs 2026-10-15) — Lakera's shipping guardrail product is commercial (Lakera Guard) |

## Enterprise / commercial

| Vendor / product | Detection coverage | Enforcement | Deployment | Pricing (as of 2026-10) | Notes |
|---|---|---|---|---|---|
| Lakera — Lakera Guard (Gateway Security, AI Agent Security) | Prompt injection (incl. indirect), AI data leaks, jailbreaks, toxic content; compliance risks | block / policy ("central policy control", "minimal latency even for very large prompts") | SaaS + gateway | custom (talk to sales) | Built on Gandalf red-team data ("1M+ hackers"); docs at docs.lakera.ai |
| Prompt Security | Prompt injection, sensitive data, secrets, topic control | guardrails with analytics dashboard | SaaS / gateway | — (custom) | Dashboard shows flagged-prompt analytics per guardrail |
| Pangea AI Guard (Pangea is now part of CrowdStrike) | Prompt injection, content moderation, PII redaction (email/phone/address), malicious content (malicious-entity detector, IP defanging) | block / redact via configurable "recipes" combining detectors | SaaS API | usage-based (—) | "Industry's broadest set of AI security guardrails"; docs header shows CrowdStrike branding |
| Palo Alto Networks — Prisma AIRS | AI runtime security across agents, models, data ("Secure AI by Design") | runtime protection | Cloud-delivered (SaaS) | enterprise (—) | Product page: paloaltonetworks.com/ai-security/prisma-airs |
| Cisco — AI Defense | Discovery of third-party AI apps, algorithmic model vulnerability assessment, guardrail deployment for AI apps | protect AI apps end-to-end | SaaS | enterprise (—) | "Comprehensive security for the AI era" |
| Arthur — Shield (et al.) | Colang-based runtime guardrails; hallucination, toxicity, injection detection; monitoring | block | SaaS / API | custom (—) | Colang policy language (same lineage as NeMo Guardrails' Colang) |
| Patronus — platform (+ OSS Lynx/Glider) | Hallucination (Lynx), evals (Glider), guardrail judges | score / block | SaaS API | custom (—) | Commercial API on top of open models |
| HiddenLayer | AI discovery/inventory, AI supply-chain (model scanning), AI attack simulation, AI runtime security | detect / respond | SaaS | custom (—) | "End-to-end AI security across discovery, supply chain, attack simulation, and runtime protection" |
| CalypsoAI (acquired by F5; site now F5-branded) | AI Guardrails, AI Red Team, AI Gateway | runtime enforcement | SaaS (F5 Distributed Cloud) | custom (—) | calypsoai.com serves F5 content as of 2026-10-15 |
| Pillar Security | AI Discovery & Posture, Red Teaming & Attack Surface, Runtime Guardrails, Agentic Endpoint Governance, Compliance & Monitoring | runtime guardrails | SaaS | custom (—) | "Discover, govern, and secure every AI agent or workflow" |
| Wiz — Cloud & AI Security (AI-SPM) | Continuous discovery of AI models, agents, MCP servers across cloud & SaaS (posture, not runtime enforcement) | posture / discovery | SaaS | custom (—) | CNAPP vendor; AI-SPM is inventory/posture — no inline guardrail enforcement found |
| NVIDIA — NeMo Guardrails on NIM | Same guardrail config model as OSS library | block / alter / validate | Self-hosted NIM container / NVIDIA AI Enterprise | NVIDIA AI Enterprise licensing (—) | Enterprise-packaged NeMo Guardrails microservice |

## Coverage vs middLLMan v2 plan

v2 features from `docs/plan-v2-guardrails.md` → who else covers them → gap/delta.

| v2 feature | OSS tools covering it | Commercial coverage | Gap / delta for middLLMan |
|---|---|---|---|
| Secret masking guardrail (regex library, rewrite bodies) | Lasso (12 built-in patterns), llm-guard `Secrets`, Presidio (custom recognizers), LangKit | Lakera, Prompt Security, Pangea | Covered broadly; middLLMan's Go regex library is consistent with OSS practice |
| PII guardrail (Go-native, emails/phones/SSN/Luhn/IBAN/IP) | Presidio (the reference implementation), llm-guard `Anonymize`, Lasso (Presidio integration), LangKit PII metrics | Pangea (PII redaction recipes), Patronus, Pillar | Parity target is Presidio; NER-based PII (names/addresses) is the enterprise delta — matches v2 plan's "possible later enterprise add-on" |
| Injection guardrail (local heuristics: override, DAN, obfuscation, delimiter, extraction) | Lasso (local heuristics = OSS parity), llm-guard `PromptInjection`, Rebuff (multi-layer PI defense), NeMo `self check input` | Lakera, Prompt Security, Pangea, Cisco, Prisma AIRS, Arthur, Pillar | Local heuristics = OSS parity; model-based classifiers are the commercial delta. Note NeMo's self-check rails make an LLM call per check — middLLMan's local-only approach avoids that latency/cost |
| Toxicity / harmful content | llm-guard `Toxicity` (in+out), LangKit, NeMo (custom actions) | all major vendors | **Gap: v2 plan has no toxicity rule type** — add to the rule library (see Implications) |
| Hallucination / factuality | NeMo `self check output` (custom actions), llm-guard `FactualConsistency`, Patronus Lynx (OSS), Guardrails AI validators | Patronus, Arthur | Not in v2 (needs model sidecar) — v3/enterprise candidate, consistent with v2 plan non-goals |
| Upstream risk assessment (per-upstream score + quarantine) | Lasso Security Scanner (the parity target) | Wiz AI-SPM / Pillar / HiddenLayer (shadow-AI & asset discovery, different shape) | middLLMan's per-upstream risk score + quarantine is closest to Lasso; commercial posture tools do inventory, not quarantine — middLLMan's quarantine toggle is a differentiator |
| Audit log (every request, verdict, matched rules, CSV export) | Lasso (audit logging) | all platforms (compliance/monitoring) | OSS tools mostly lack complete audit trails — middLLMan's `audit_events` on *every* request is an OSS differentiator |
| Guardrail engine (Rule/Engine, scopes global→upstream→team→key, precedence) | NeMo Guardrails (Colang programmability), Guardrails AI (validator framework), llm-guard (pipeline) | all | middLLMan's scope chain (key > team > upstream > global) is comparable; NeMo's Colang is more expressive but needs LLM calls |
| Model allowlists (per key/team) | — (gateway-level feature, e.g. LiteLLM key/team model restrictions) | gateway vendors | Not a guardrail-vendor feature; parity lives in the gateway landscape doc |
| Centralized credential management | Lasso (parity — already exists in middLLMan) | all | Nothing to do (v2 plan already marks parity) |

## Implications for middLLMan

1. **v2 scope is well calibrated.** Every v2 feature has multiple OSS and
   commercial precedents — nothing in v2 is novel, which de-risks the plan.
   The differentiator is *packaging*: one static Go binary with in-process
   guardrails and no Python/sidecar dependency (v2 plan's Decisions).
2. **Add a toxicity/harmful-content rule type to v2.** llm-guard, LangKit,
   NeMo and every commercial vendor ship toxicity detection; the v2 plan's
   rule types (`secret`, `pii`, `injection`, `custom_regex`, `keyword`) omit
   it. A keyword/heuristic toxicity rule is cheap and closes an obvious gap.
3. **Keep Presidio as the PII parity reference, but stay Go-native.**
   Presidio (Python/NLP) is what Lasso integrates; middLLMan's stdlib
   regex/Luhn approach matches the OSS parity bar. NER-based PII (names,
   addresses) is the documented enterprise delta — keep it as the v3
   enterprise gate, exactly as the v2 plan already frames it.
4. **Local-first injection detection is the right call for v1 of the
   engine, and now has market validation.** Guardrails AI is discontinuing
   hosted remote inferencing (cutoff 2026-08-25) and moving validators to
   local PyPI packages; NeMo's LLM-based self-check rails cost an extra LLM
   call per check. middLLMan's local heuristics avoid both problems. Document
   the latency/cost trade-off in the v2 design doc when model-based
   classification is considered later.
5. **Use garak/promptfoo as the test-corpus source for the injection
   detector.** Both are Apache-2.0/MIT red-teamers with ready-made probe sets
   (injection, jailbreak, leakage). The v2 plan's milestone 3 wants a labeled
   sample corpus — garak probes can seed it instead of hand-writing one.
6. **Red-teaming is a separate product layer, not a guardrail feature.**
   garak, promptfoo, Lakera's Gandalf, HiddenLayer attack simulation and
   Pillar red teaming all sit *beside* runtime guardrails. middLLMan v2
   correctly excludes red teaming (non-goal); if the team wants it later, it
   is a separate tool, not an engine extension.
7. **The enterprise guardrails market is consolidating into big security
   platforms** (Pangea→CrowdStrike, CalypsoAI→F5, promptfoo→OpenAI,
   Rebuff→ProtectAI; Wiz/Pillar/HiddenLayer posture plays). The stable OSS
   niche is small and detection-focused. middLLMan should differentiate on
   self-hosting, the single-binary deployment, complete audit logging, and
   upstream quarantine — not on detection breadth.
8. **Streaming response masking is rare.** Most OSS tools are request-side or
   fully buffered; the v2 plan's SSE-aware, chunk-boundary-safe response
   masking is ahead of the OSS field and worth calling out in marketing.
9. **Consider a `transform` enforcement action later.** Pangea's recipes
   "defang" URLs/IPs rather than block or mask. A `transform` action
   (defang, canonicalize) would extend the v2 `block/mask/warn/log` vocabulary
   cheaply and matches where the commercial market is heading.
10. **License hygiene when adopting code.** Patronus Glider is
    CC BY-NC-SA (non-commercial — do not embed); NeMo Guardrails, llm-guard,
    Presidio, garak, promptfoo, LangKit, Rebuff are permissive. Any
    copy-adapted detector code must be checked against these.

## Sources

- Lasso MCP Gateway — https://github.com/lasso-security/mcp-gateway (LICENSE: MIT, verified)
- Microsoft Presidio — https://github.com/microsoft/presidio (LICENSE: MIT, verified; repo now under data-privacy-stack org) · docs: https://microsoft.github.io/presidio/
- Protect AI llm-guard — https://github.com/protectai/llm-guard (LICENSE: MIT, verified) · scanner docs: https://protectai.github.io/llm-guard/
- Rebuff — https://pypi.org/project/rebuff/ (Apache-2.0, maintained by ProtectAI; summary: multi-layered prompt-injection defense)
- NVIDIA NeMo Guardrails — https://github.com/NVIDIA-NeMo/Guardrails (LICENSE.md: Apache-2.0, verified) · docs: https://docs.nvidia.com/nemo/guardrails/
- garak — https://github.com/NVIDIA/garak (LICENSE: Apache-2.0, verified)
- promptfoo — https://github.com/promptfoo/promptfoo (MIT, verified; "now part of OpenAI… remains open source and MIT licensed")
- Guardrails AI — https://github.com/guardrails-ai/guardrails (LICENSE: Apache-2.0, verified) · migration notice: https://github.com/guardrails-ai/guardrails/issues/1560
- Invariant Gateway — https://github.com/invariantlabs-ai/invariant-gateway (LICENSE: Apache-2.0, verified) · docs: https://explorer.invariantlabs.ai/docs/gateway
- Patronus Lynx — https://github.com/patronus-ai/Lynx-hallucination-detection (no LICENSE file in repo)
- Patronus Glider — https://github.com/patronus-ai/glider (LICENSE: CC BY-NC-SA 4.0, verified)
- WhyLabs LangKit — https://github.com/whylabs/langkit (LICENSE: Apache-2.0, verified) · https://pypi.org/project/langkit/
- Lakera Gandalf — https://github.com/LakeraAI/dsec-gandalf (LICENSE: Apache-2.0, verified) · https://gandalf.lakera.ai/
- Lakera (commercial) — https://www.lakera.ai/ · https://docs.lakera.ai/
- Prompt Security — https://prompt.security/
- Pangea AI Guard — https://pangea.cloud/products/ai-guard · https://pangea.cloud/docs/ai-guard
- Palo Alto Networks Prisma AIRS — https://www.paloaltonetworks.com/ai-security/prisma-airs
- Cisco AI Defense — https://www.cisco.com/site/us/en/products/security/ai-defense/index.html
- Arthur — https://www.arthurai.com/
- Patronus — https://www.patronus.ai/
- HiddenLayer — https://hiddenlayer.com/
- CalypsoAI (F5) — https://calypsoai.com/ (serves F5-branded content)
- Pillar Security — https://pillar.security/
- Wiz — https://www.wiz.io/ · https://www.wiz.io/platform
- NVIDIA NIM / NeMo — https://www.nvidia.com/en-us/ai/ · https://docs.nvidia.com/nemo/guardrails/

*Pricing cells marked `—` were not published on the vendor's public pages at
research time (enterprise/custom pricing) — re-verify before publishing
externally.*
