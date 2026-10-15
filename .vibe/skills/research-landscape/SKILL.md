---
name: research-landscape
description: Orchestrator for middLLMan's recurring competitive research. Runs three research tracks serially — (1) AI gateway landscape (OSS + enterprise), (2) guardrails tooling landscape, (3) QoS-on-virtual-keys design research — then writes a combined digest at docs/research/README.md. Use this skill for scheduled/weekly research refreshes; use the individual skills (research-ai-gateways, research-guardrails, research-qos-virtual-keys) for single-track runs.
---

# Research landscape — serial orchestrator

Run the three research tracks **in this order**, each via its own skill, then
synthesize. Serial order matters: the QoS design track can cite gateway QoS
features found in track 1, and the digest needs all three outputs.

## Steps

1. Load and execute `research-ai-gateways` → updates `docs/research/ai-gateways-landscape.md`
2. Load and execute `research-guardrails` → updates `docs/research/guardrails-landscape.md`
3. Load and execute `research-qos-virtual-keys` → updates `docs/research/qos-virtual-keys-design.md`
4. Write/update `docs/research/README.md`:
   - Index of the three docs with one-line summaries and last-updated dates
   - "Digest" section: what changed since the previous run (on the first run, write
     the top takeaways instead), the top 3–5 implications for the middLLMan
     roadmap, and open questions for the team
   - `Last updated: YYYY-MM-DD`

## Rules

- Do not commit anything; leave changes in the working tree for a human to review.
- If one track fails (e.g. search unavailable), continue with the others and note
  the failure in the digest.
- Keep the digest a summary, not a copy of the three docs.
- Parallel option: when speed matters, the three tracks can be delegated to three
  parallel subagents (each writes only its own file — no conflicts), followed by
  the digest step here. The default is serial.

## Scheduling

This skill is designed to be invoked by:

- a Vibe `/loop` schedule while a session is open, or
- `vibe -p "Load the research-landscape skill and execute it fully." --auto-approve --trust --workdir <repo>`
  from system cron / systemd / launchd when Vibe is closed. Redirect output to a
  log file.
