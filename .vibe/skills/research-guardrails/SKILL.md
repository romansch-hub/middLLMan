---
name: research-guardrails
description: Research the guardrail / LLM security tooling landscape — open-source and enterprise tools for PII detection, prompt-injection/jailbreak defense, toxicity, secret detection, and policy enforcement — and maintain docs/research/guardrails-landscape.md, mapped against middLLMan's v2 guardrails plan (docs/plan-v2-guardrails.md). Load this skill when asked to survey or refresh guardrail tools.
---

# Research: guardrails & LLM security landscape

Maintain `docs/research/guardrails-landscape.md`. middLLMan's v2 plan
(`docs/plan-v2-guardrails.md`) targets feature parity with Lasso Security's OSS MCP
gateway; this research broadens the reference set beyond Lasso.

## First read

Read `docs/plan-v2-guardrails.md` before writing, so the comparison maps onto the
planned feature set (secret masking, PII guardrail, injection guardrail, upstream
risk assessment, audit log, guardrail engine).

## Scope

Two groups:

1. **Open-source / self-hostable**: Lasso MCP Gateway (already the v2 reference),
   Microsoft Presidio, Lakera Vigil, Protect AI llm-guard, Rebuff, NVIDIA NeMo
   Guardrails, garak (NVIDIA, red-teaming), promptfoo (red-teaming + guardrails),
   Arthur Shield (Colang), Patronus AI, Pangea, Invariant Guardrails, Guardrails AI,
   LangKit, and others you find. Verify licenses via web search before classifying.
2. **Enterprise / commercial**: Lakera, Prompt Security, Palo Alto Networks Prisma
   AIRS, Cisco AI Defense, NVIDIA NeMo (enterprise), Arthur, Patronus, HiddenLayer,
   CalypsoAI, Pillar, Wiz AI-SPM, and others you find — verify each is real and
   currently offered before including it.

## Feature matrix

- Detection categories: PII, secrets/API keys, prompt injection/jailbreak,
  toxicity/harmful content, off-topic, hallucination/factuality, custom policies
- Enforcement: block / mask / warn / log; request-side vs response-side
- Deployment: in-process library, sidecar, API/SaaS, gateway plugin
- Published latency characteristics (if any)
- Pricing model for commercial tools (with as-of date)
- Notable differentiators (local vs API-based classification, streaming support)

## Output format (`docs/research/guardrails-landscape.md`)

- Title + `Last updated: YYYY-MM-DD`
- One comparison table per group
- "Coverage vs middLLMan v2 plan" table: v2 feature → which tools cover it → gap or
  delta worth adopting
- "Implications for middLLMan" bullets
- "Sources" with URLs

## Method

- Web-search every tool; prefer official docs/GitHub.
- Never invent capabilities; mark unknowns `—`.
- On refresh: preserve structure, bump the date, add "What changed since last update".
