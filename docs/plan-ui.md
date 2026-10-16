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
Budgets          + key-scope rows (B3, shipped) · shadow toggle + Shadow badge (D1, shipped)
Usage & QoS      + per-owner section (A3, shipped) · shadow indicators (D1 — deferred to v2 audit_events) · owner drill-down (optional)
Security (v2)    Overview · Policies · Audit · Catalog
Enterprise (v3)  Inventory · Posture · Red team · Intent · Alerts · Compliance   [EnterpriseGate per page]
Settings         Invitations · SSO · License · Admins (RBAC, v3)
```

## Version → UI surface map

| Version | Feature | UI surface | Gate |
|---|---|---|---|
| v2.5 A3 | Per-owner queue visibility | Usage & QoS card section | OSS — shipped |
| v2.5 B1 (shipped) | Per-key TPM/RPM | Optional RPM/TPM fields on the Keys and Teams forms | OSS |
| v2.5 B2 (shipped) | Concurrency caps | Optional "Max parallel requests" field on the Keys and Teams forms | OSS |
| v2.5 B3 (shipped) | Per-key budgets | "Virtual key" owner type on the Budgets form + key-scope rows in the table | OSS |
| v2.5 C1 | Toxicity rule type | Policy rule form, via kinds catalog | OSS |
| v2.5 D1 (shipped) | Shadow mode on budgets/limits | Shadow toggles on the Keys / Teams / Budgets forms + `ShadowBadge` on Budgets rows; verdicts logged server-side (Usage & QoS surfacing deferred to v2 `audit_events`) | OSS |
| v2.5 E3 (shipped) | Priority tier assignment | Tier select on the Teams form (create + edit) + Tier column in the table (built-in tiers) | OSS |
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
  inline-gated). One component, three pages. **Shipped state (2026-10-16)**:
  the fields live on the existing Keys / Teams / Budgets forms (max parallel +
  shadow on Keys/Teams; tier select + Tier column on Teams; key owner type +
  shadow on Budgets). Consolidating them into one shared `LimitsEditor` is
  future polish, not a correctness gap.
- **`ShadowBadge`** — "Shadow" pill on any budget/limit in shadow mode
  (shipped on the Budgets table). Would-be rejections are logged server-side
  for now; surfacing them in Usage & QoS waits for the v2 `audit_events`
  table.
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
- **Enterprise group** (v3, shipped 2026-10-16): eight pages as specified in
  `docs/plan-v3-enterprise.md`, each wrapped in `EnterpriseGate` with its
  flag (`inventory`, `posture`, `redteam`, `nl_policies`, `intent`, `alerts`,
  `compliance`, `admin_roles`).
- **Settings** (existing, extended, shipped 2026-10-16): License page (status,
  features, expiry, grace period, re-check); Admins (RBAC) under v3; SSO moved
  here from `/app/sso` (old path redirects).

## Sequencing

UI lands with each milestone — no big-bang pass:

1. **v2.5 A** — done (A3 per-owner section shipped with milestone A).
2. **v2.5 B1** — done (RPM/TPM fields shipped on the Keys and Teams forms).
3. **v2.5 B2/B3** — done (max parallel on Keys/Teams; key-scope rows + shadow
   on Budgets). The unified `LimitsEditor` consolidation remains future polish.
4. **v2.5 E3 (OSS)** — done (tier select on the Teams form + Tier column).
5. **v2.5 D** — done (shadow toggles on Keys / Teams / Budgets, log-based).
6. **v2 first UI milestone** — Security nav section + four pages; the nav
   restructure happens here, once.
7. **v2.5 C** — free (kinds catalog drives the rule form).
8. **v3 milestone 1** — `EnterpriseGate` + Admins/RBAC page; every later v3
   page inherits the gating for free.
9. **v3 milestones 2–9 (shipped 2026-10-16)** — nav regrouped by concern
   (traffic / Security / Enterprise / Settings), the seven Enterprise pages +
   License page + Admins page, `EnterpriseField` inline gating for the v2.5 E
   surfaces (reserved share on Budgets, spend budgets on Providers, custom
   tiers + audit on Teams), and SSO moved under Settings. The grace-period
   banner renders inside `EnterpriseGate` on every gated page.

## Open questions

1. **Owner drill-down depth**: aggregate per-owner (shipped) vs a
   request-level filtered view per owner. Recommendation: aggregate first,
   add drill-down only on demand.
2. **Tier select placement** (resolved 2026-10-16): both — select in the
   team create/edit form, Tier column in the table.
3. **License page**: a Settings page (proposed) vs banner-only. Recommendation:
   Settings page plus a global grace-period banner.
