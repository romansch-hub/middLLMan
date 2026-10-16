# middLLMan — UI Plan: One Interface for v2 + v2.5 + v3

Goal: evolve the admin UI so the v2 (guardrails), v2.5 (industry-parity), and
v3 (enterprise) feature sets land coherently — organized by concern, never
labeled by version. The page lists themselves are already defined in
`docs/plan-v2-guardrails.md` (Security section) and `docs/plan-v3-enterprise.md`
(Enterprise pages); this plan adds the structure, shared components, and
sequencing that hold all three together.

## Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Navigation | Grouped by concern (traffic, Security, Enterprise, Settings), never by version | Users think in features, not releases; avoids reshuffling the sidebar per milestone |
| Enterprise gating | One `EnterpriseGate` wrapper: nav item visible, content is an upsell when unlicensed | Generalizes the existing SSO / personal-keys upsell pattern the v3 plan documents; the backend already 402s via `requireFeature` |
| Limit editing | One `LimitsEditor` component (budgets, RPM/TPM, concurrency, key-scope fallback) reused on Keys, Teams, Budgets | v2.5 B1–B3 are the same shape as v1 budgets — one editor, three surfaces |
| Guardrail rule forms | Driven by `GET /api/admin/guardrails/kinds` | Adding the toxicity rule type (v2.5 C1) requires zero UI work |
| Enterprise fields | Rendered inline, disabled, with an "Enterprise" tag — not hidden | The OSS UI hints at available upgrades (spend budget on Providers, reservation in LimitsEditor, custom tier definitions on Teams) |
| Nav restructure | Once, with v2's first UI milestone | v2.5 / v3 items slot into existing groups instead of repeated sidebar churn |
| Queue visibility | Aggregate per-owner first (A3, shipped); request-level drill-down only on demand | The dashboard stays readable; drill-down depth is an open question below |

## Navigation

```
Overview
Providers        + risk score & quarantine (v2) · upstream-spend budget (v2.5 E2, inline-gated)
Teams            + model allowlist (v2) · priority tier select (v2.5 E3 — OSS; admin assigns at creation)
Keys             + model allowlist (v2) · per-key LimitsEditor (v2.5 B1–B3)
Budgets          + key-scope rows (B3) · shadow toggle (D1)
Usage & QoS      + per-owner section (A3, shipped) · shadow indicators (D1) · owner drill-down (optional)
Security (v2)    Overview · Policies · Audit · Catalog
Enterprise (v3)  Inventory · Posture · Red team · Intent · Alerts · Compliance   [EnterpriseGate per page]
Settings         Invitations · SSO · License · Admins (RBAC, v3)
```

## Version → UI surface map

| Version | Feature | UI surface | Gate |
|---|---|---|---|
| v2.5 A3 | Per-owner queue visibility | Usage & QoS card section | OSS — shipped |
| v2.5 B1 (shipped) | Per-key TPM/RPM | Optional RPM/TPM fields on the Keys and Teams forms | OSS |
| v2.5 B2–B3 | Concurrency caps, per-key budgets | `LimitsEditor` rework on Keys / Teams / Budgets | OSS |
| v2.5 C1 | Toxicity rule type | Policy rule form, via kinds catalog | OSS |
| v2.5 D1 | Shadow mode on budgets/limits | Toggle + `ShadowBadge` on editors; would-be rejections in Usage & QoS | OSS |
| v2.5 E3 | Priority tier assignment | Tier select on the Teams form + tier column (built-in tiers) | OSS |
| v2.5 E1–E3 | Reserved minimums, upstream-spend budget, tier management (custom tiers, reserved slots, audit) | Inline-gated fields: LimitsEditor (reservation), Providers (spend budget), tier management on Teams | `qos_reservations`, `upstream_budgets`, `tier_management` |
| v2 | Guardrails, audit log, model catalog, upstream risk/quarantine, model allowlists | New Security section (4 pages) + fields on Providers / Keys / Teams | OSS |
| v3 | Inventory, posture, red team, NL policies, intent, alerts, compliance, RBAC | Enterprise nav group (8 pages) + Admins under Settings | Per-feature flags; upsell in OSS |

Tier semantics (multiplier values, interaction with fair-share, no-preemption
rule) are defined in `docs/plan-v2.5-industry-parity.md` (E3) — the Teams
page tier select is the UI surface for it (assignment is OSS; only custom
tier definitions are gated).

## Shared components

- **`EnterpriseGate`** — props: `feature` (license flag), `children`. Reads
  `getLicenseStatus().features`; unlicensed → upsell card (edition, expiry,
  feature name, license entry). During the grace period shows a banner instead
  of blocking.
- **`LimitsEditor`** — fields: tokens_limit + period + hard cap (v1 budgets),
  TPM/RPM (B1), max parallel requests (B2), scope selector key/team with
  fallback display (B3), shadow toggle (D1), priority tier select (E3 — OSS
  for built-in tiers, inline-gated for custom definitions), reservation (E1,
  inline-gated). One component, three pages.
- **`ShadowBadge`** — "Shadow" pill on any budget/limit in shadow mode;
  would-be rejections surface in Usage & QoS.
- **`RuleKindPicker`** — populated from the kinds catalog endpoint, so new
  rule types (toxicity, C1) appear without UI changes.
- **`OwnerCell`** — owner names link to filtered Audit / Usage views
  (optional, see open questions).

## Page notes

- **Usage & QoS** (existing, extended): A3's per-owner section shipped in
  milestone A. Next: shadow indicators; optional per-owner request drill-down.
- **Security section** (v2, new): four pages exactly as specified in
  `docs/plan-v2-guardrails.md` (overview, policies, audit, catalog). The
  policies rule form is kinds-driven, so C1's toxicity type lands free.
  Providers gains risk score + quarantine toggle here.
- **Teams / Keys** (existing, extended): model allowlist (v2); Keys gains the
  per-key `LimitsEditor`; Teams gains the priority tier select — the admin
  assigns the team's tier at creation.
- **Budgets** (existing, extended): key-scope rows (B3), shadow toggle (D1).
- **Enterprise group** (v3, new): eight pages as specified in
  `docs/plan-v3-enterprise.md`, each wrapped in `EnterpriseGate` with its
  flag (`inventory`, `posture`, `redteam`, `nl_policies`, `intent`, `alerts`,
  `compliance`, `admin_roles`).
- **Settings** (existing, extended): new License page (status, features,
  expiry, grace period); Admins (RBAC) under v3.

## Sequencing

UI lands with each milestone — no big-bang pass:

1. **v2.5 A** — done (A3 per-owner section shipped with milestone A).
2. **v2.5 B1** — done (RPM/TPM fields shipped on the Keys and Teams forms).
3. **v2.5 B2/B3** — `LimitsEditor` rework of Keys / Teams / Budgets.
4. **v2 first UI milestone** — Security nav section + four pages; the nav
   restructure happens here, once.
5. **v2.5 C** — free (kinds catalog drives the rule form).
6. **v2.5 D** — shadow toggles on the same editors.
7. **v3 milestone 1** — `EnterpriseGate` + Admins/RBAC page; every later v3
   page inherits the gating for free.

## Open questions

1. **Owner drill-down depth**: aggregate per-owner (shipped) vs a
   request-level filtered view per owner. Recommendation: aggregate first,
   add drill-down only on demand.
2. **Tier select placement**: a select on the team create/edit form (the
   proposal under discussion) vs a priority column on the Teams table.
   Recommendation: both — select in the form, column in the table.
3. **License page**: a Settings page (proposed) vs banner-only. Recommendation:
   Settings page plus a global grace-period banner.
