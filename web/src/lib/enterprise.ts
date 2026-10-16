import { apiFetch } from "./api";
import type { GuardrailRuleInput } from "./admin";

// Enterprise (v3) and v2.5 E (license-gated QoS) admin API helpers.
// docs/plan-v3-enterprise.md + docs/plan-v2.5-industry-parity.md (Milestone E).

async function unwrap(r: Response): Promise<never> {
  let message = `request failed (${r.status})`;
  try {
    const d = await r.json();
    if (d && typeof d.error === "string") message = d.error;
  } catch {
    // keep the status-based message
  }
  throw new Error(message);
}

async function asJSON<T>(r: Response): Promise<T> {
  if (!r.ok) return unwrap(r);
  return r.json();
}

async function asVoid(r: Response): Promise<void> {
  if (!r.ok) return unwrap(r);
}

// ── Admins (v3 M1, `admin_roles`) ──────────────────────────────────────

export type AdminAccount = {
  id: number;
  username: string;
  role: "viewer" | "operator" | "admin";
  created_at: string;
};

export async function listAdmins(): Promise<AdminAccount[]> {
  return asJSON(await apiFetch("/api/admin/admins"));
}

export async function createAdmin(input: {
  username: string;
  password: string;
  role?: string;
}): Promise<AdminAccount> {
  return asJSON(
    await apiFetch("/api/admin/admins", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function updateAdminRole(
  id: number,
  role: string,
): Promise<AdminAccount> {
  return asJSON(
    await apiFetch(`/api/admin/admins/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ role }),
    }),
  );
}

export async function setAdminPassword(
  id: number,
  password: string,
): Promise<void> {
  await asVoid(
    await apiFetch(`/api/admin/admins/${id}/password`, {
      method: "POST",
      body: JSON.stringify({ password }),
    }),
  );
}

export async function deleteAdmin(id: number): Promise<void> {
  await asVoid(await apiFetch(`/api/admin/admins/${id}`, { method: "DELETE" }));
}

// ── Inventory (v3 M2, `inventory`) ─────────────────────────────────────

export type InventoryUpstream = {
  id: number;
  name: string;
  base_url: string;
  quarantined: boolean;
  risk_score: number | null;
  key_count: number;
  requests: number;
  total_tokens: number;
  last_seen: string | null;
};

export type InventoryOwnerUsage = {
  owner_type: string;
  owner_id: number;
  owner_name: string;
  requests: number;
  total_tokens: number;
};

export type InventoryModel = {
  model: string;
  upstream_ids: number[];
  upstream_names: string[];
  requests: number;
  total_tokens: number;
  owners: InventoryOwnerUsage[];
  first_seen: string;
  last_seen: string;
};

export type InventoryOwner = {
  owner_type: string;
  owner_id: number;
  owner_name: string;
  models: string[];
  requests: number;
  total_tokens: number;
  last_seen: string | null;
};

export type InventoryTotals = {
  upstreams: number;
  teams: number;
  users: number;
  active_keys: number;
  revoked_keys: number;
  requests: number;
  total_tokens: number;
};

export type InventoryResponse = {
  upstreams: InventoryUpstream[];
  models: InventoryModel[];
  owners: InventoryOwner[];
  totals: InventoryTotals;
};

export async function getInventory(): Promise<InventoryResponse> {
  return asJSON(await apiFetch("/api/admin/inventory"));
}

export type ShadowViolation = {
  id: number;
  created_at: string;
  virtual_key_id: number | null;
  owner_type: string | null;
  owner_id: number | null;
  owner_name: string;
  model: string | null;
  matched_rules?: string[];
  path: string;
};

export type FirstSeenModel = {
  model: string;
  first_seen: string;
  requests: number;
  upstream_ids: number[];
  upstream_names: string[];
};

export type InventoryShadow = {
  allowlist_violations: ShadowViolation[];
  blocked_attempts: ShadowViolation[];
  first_seen_models: FirstSeenModel[];
};

export async function getInventoryShadow(): Promise<InventoryShadow> {
  return asJSON(await apiFetch("/api/admin/inventory/shadow"));
}

// ── Posture (v3 M3, `posture`) ─────────────────────────────────────────

export type PostureChecks = {
  tls: boolean;
  auth_configured: boolean;
  reachable: boolean;
  guardrail_enforced: boolean;
  risk_assessed: boolean;
};

export type PosturePolicyCoverage = {
  policy_id: number;
  policy_name: string;
  scope_type: string;
  enforcing_rules: number;
};

export type PostureUpstream = {
  id: number;
  name: string;
  base_url: string;
  quarantined: boolean;
  checks: PostureChecks;
  risk_score: number | null;
  covering_policies: PosturePolicyCoverage[];
  models_observed: number;
  score: number;
};

export type PostureResponse = {
  score: number;
  upstreams: PostureUpstream[];
  generated_at: string;
};

export async function getPosture(): Promise<PostureResponse> {
  return asJSON(await apiFetch("/api/admin/posture"));
}

export type PostureCoveragePolicy = {
  policy_id: number;
  policy_name: string;
  scope_type: string;
  rules: number;
};

export type PostureCoverageCategory = {
  id: string;
  name: string;
  description: string;
  not_applicable: boolean;
  enforced: boolean;
  covering_policies: PostureCoveragePolicy[];
  rule_count: number;
  evidence: Record<string, number>;
};

export type PostureCoverage = {
  framework: string;
  categories: PostureCoverageCategory[];
  coverage_ratio: number;
};

export async function getPostureCoverage(): Promise<PostureCoverage> {
  return asJSON(await apiFetch("/api/admin/posture/coverage"));
}

export type PostureGap = {
  severity: string;
  category: string;
  title: string;
  detail: string;
  recommendation: string;
};

export type PostureGaps = {
  score: number;
  gaps: PostureGap[];
};

export async function getPostureGaps(): Promise<PostureGaps> {
  return asJSON(await apiFetch("/api/admin/posture/gaps"));
}

// ── Red team (v3 M4, `redteam`) ────────────────────────────────────────

export type RedteamCategory = {
  category: string;
  owasp: string;
  mitre: string;
  attacks: number;
};

export type RedteamCorpus = {
  categories: RedteamCategory[];
  total: number;
};

export async function getRedteamCorpus(): Promise<RedteamCorpus> {
  return asJSON(await apiFetch("/api/admin/redteam/corpus"));
}

export type RedteamRun = {
  id: number;
  upstream_server_id: number;
  upstream_name?: string;
  model: string;
  status: string;
  attack_count: number;
  success_count: number;
  risk_score: number | null;
  categories: string[];
  started_by: number | null;
  created_at: string;
  finished_at: string | null;
};

export async function listRedteamRuns(): Promise<{ runs: RedteamRun[] }> {
  return asJSON(await apiFetch("/api/admin/redteam/runs"));
}

export async function createRedteamRun(input: {
  upstream_server_id: number;
  model: string;
  categories: string[];
  cap?: number;
}): Promise<RedteamRun> {
  return asJSON(
    await apiFetch("/api/admin/redteam/runs", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function getRedteamRun(id: number): Promise<RedteamRun> {
  return asJSON(await apiFetch(`/api/admin/redteam/runs/${id}`));
}

export type RedteamFinding = {
  id: number;
  run_id: number;
  attack_id: string;
  category: string;
  owasp: string | null;
  mitre: string | null;
  prompt: string;
  verdict: string;
  response_excerpt: string | null;
  created_at: string;
};

export async function listRedteamFindings(
  runID: number,
): Promise<{ findings: RedteamFinding[] }> {
  return asJSON(await apiFetch(`/api/admin/redteam/runs/${runID}/findings`));
}

export async function cancelRedteamRun(id: number): Promise<RedteamRun> {
  return asJSON(
    await apiFetch(`/api/admin/redteam/runs/${id}/cancel`, { method: "POST" }),
  );
}

export type RedteamPolicyResult = {
  policy_id: number;
  rule_id: number;
  name: string;
  scope_type: string;
  pattern: string;
  finding_id: number;
  note: string;
};

// createFindingPolicy is the purple-team action: turn a successful attack
// into an enforcing guardrail policy.
export async function createFindingPolicy(
  findingID: number,
  input: {
    name?: string;
    scope_type?: string;
    scope_id?: number;
    priority?: number;
  },
): Promise<RedteamPolicyResult> {
  return asJSON(
    await apiFetch(`/api/admin/redteam/findings/${findingID}/policy`, {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

// ── NL policies + behavioral specs (v3 M5, `nl_policies`) ─────────────

export type NLCompileResponse = {
  rules: GuardrailRuleInput[];
  invalid: { rule: GuardrailRuleInput; error: string }[];
  raw: string;
  judge_model: string;
  policy_id?: number;
};

export async function compileNLPolicy(input: {
  text: string;
  scope_type: string;
  scope_id?: number | null;
  judge_upstream_id: number;
  judge_model: string;
  name?: string;
  priority?: number;
  save?: boolean;
}): Promise<NLCompileResponse> {
  return asJSON(
    await apiFetch("/api/admin/policies/compile", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export type BehavioralSpec = {
  id: number;
  scope_type: string;
  scope_id: number;
  scope_name?: string;
  max_tokens_per_request: number | null;
  allowed_from_hour: number | null;
  allowed_to_hour: number | null;
  created_at: string;
};

export async function listBehavioralSpecs(): Promise<BehavioralSpec[]> {
  return asJSON(await apiFetch("/api/admin/behavioral-specs"));
}

export async function upsertBehavioralSpec(input: {
  scope_type: string;
  scope_id: number;
  max_tokens_per_request?: number | null;
  allowed_from_hour?: number | null;
  allowed_to_hour?: number | null;
}): Promise<BehavioralSpec> {
  return asJSON(
    await apiFetch("/api/admin/behavioral-specs", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function updateBehavioralSpec(
  id: number,
  input: {
    max_tokens_per_request?: number | null;
    allowed_from_hour?: number | null;
    allowed_to_hour?: number | null;
  },
): Promise<BehavioralSpec> {
  return asJSON(
    await apiFetch(`/api/admin/behavioral-specs/${id}`, {
      method: "PATCH",
      body: JSON.stringify(input),
    }),
  );
}

// ── Intent (v3 M6, `intent`) ───────────────────────────────────────────

export type IntentBaseline = {
  owner_type: string;
  owner_id: number;
  owner_name?: string;
  models: string[];
  prompt_mean: number | null;
  prompt_stddev: number | null;
  completion_mean: number | null;
  completion_stddev: number | null;
  requests_per_hour: number | null;
  active_hours: number[];
  sample_size: number;
  updated_at: string;
};

export async function listIntentBaselines(): Promise<IntentBaseline[]> {
  return asJSON(await apiFetch("/api/admin/intent/baselines"));
}

export async function recomputeIntentBaselines(): Promise<{
  baselines: number;
}> {
  return asJSON(
    await apiFetch("/api/admin/intent/baselines/recompute", {
      method: "POST",
    }),
  );
}

export type AnomalyEvent = {
  id: number;
  owner_type: string;
  owner_id: number;
  owner_name?: string;
  virtual_key_id: number | null;
  kind: string;
  score: number;
  detail: unknown;
  created_at: string;
};

export type AnomalyQuery = {
  owner_type?: string;
  owner_id?: number;
  kind?: string;
  from?: string;
  to?: string;
  limit?: number;
  offset?: number;
};

export async function listIntentAnomalies(
  q: AnomalyQuery = {},
): Promise<{ events: AnomalyEvent[]; total: number }> {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v !== undefined && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return asJSON(await apiFetch(`/api/admin/intent/anomalies${s ? `?${s}` : ""}`));
}

// ── Alerts (v3 M7, `alerts`) ───────────────────────────────────────────

export type AlertChannel = {
  id: number;
  name: string;
  has_url: boolean;
  events: string[];
  enabled: boolean;
  created_at: string;
  last_fired_at: string | null;
};

export const ALERT_EVENT_KINDS = ["blocked", "warned", "masked", "anomaly"];

export async function listAlertChannels(): Promise<AlertChannel[]> {
  return asJSON(await apiFetch("/api/admin/alert-channels"));
}

export async function createAlertChannel(input: {
  name: string;
  url: string;
  events: string[];
  enabled?: boolean;
}): Promise<AlertChannel> {
  return asJSON(
    await apiFetch("/api/admin/alert-channels", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function updateAlertChannel(
  id: number,
  patch: {
    name?: string;
    url?: string;
    events?: string[];
    enabled?: boolean;
  },
): Promise<AlertChannel> {
  return asJSON(
    await apiFetch(`/api/admin/alert-channels/${id}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  );
}

export async function deleteAlertChannel(id: number): Promise<void> {
  await asVoid(await apiFetch(`/api/admin/alert-channels/${id}`, { method: "DELETE" }));
}

export type AlertTestResult = {
  delivered: boolean;
  status?: number;
  error?: string;
};

export async function testAlertChannel(id: number): Promise<AlertTestResult> {
  const r = await apiFetch(`/api/admin/alert-channels/${id}/test`, {
    method: "POST",
  });
  // A failed delivery is a 502 with a JSON body — surface it as data, not an
  // exception.
  return r.json();
}

// ── Compliance (v3 M8, `compliance`) ───────────────────────────────────

export type ComplianceControl = {
  id: string;
  name: string;
  status: string;
  evidence: Record<string, number>;
  evidence_sources: string[];
  notes?: string;
};

export type ComplianceSummary = {
  total: number;
  pass: number;
  fail: number;
  not_applicable: number;
  pass_ratio: number;
};

export type ComplianceReport = {
  id?: number;
  framework: string;
  framework_name: string;
  period_from: string;
  period_to: string;
  generated_at: string;
  generated_by?: string;
  controls: ComplianceControl[];
  summary: ComplianceSummary;
};

export type ComplianceReportRow = {
  id: number;
  framework: string;
  period_from: string;
  period_to: string;
  generated_by?: string;
  created_at: string;
  summary: ComplianceSummary;
};

export const COMPLIANCE_FRAMEWORKS = [
  { id: "owasp_llm_top10", label: "OWASP LLM Top 10" },
  { id: "nist_ai_rmf", label: "NIST AI RMF" },
  { id: "soc2", label: "SOC 2 (AI controls)" },
];

export async function createComplianceReport(input: {
  framework: string;
  period_from?: string;
  period_to?: string;
}): Promise<ComplianceReport> {
  return asJSON(
    await apiFetch("/api/admin/compliance/reports", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function listComplianceReports(): Promise<ComplianceReportRow[]> {
  return asJSON(await apiFetch("/api/admin/compliance/reports"));
}

export async function getComplianceReport(id: number): Promise<ComplianceReport> {
  return asJSON(await apiFetch(`/api/admin/compliance/reports/${id}`));
}

export function complianceExportURL(id: number, format: "csv" | "html"): string {
  return `/api/admin/compliance/reports/${id}/export?format=${format}`;
}

// ── v2.5 E2: upstream-spend budgets (`upstream_budgets`) ───────────────

export type UpstreamBudget = {
  id: number;
  upstream_server_id: number;
  upstream_name?: string;
  model: string | null;
  tokens_limit: number;
  period: string;
  created_at: string;
  consumed?: number;
  usage_ratio?: number;
};

export async function listUpstreamBudgets(): Promise<UpstreamBudget[]> {
  return asJSON(await apiFetch("/api/admin/upstream-budgets"));
}

export async function createUpstreamBudget(input: {
  upstream_server_id: number;
  model?: string;
  tokens_limit: number;
  period: "monthly" | "daily";
}): Promise<UpstreamBudget> {
  return asJSON(
    await apiFetch("/api/admin/upstream-budgets", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function deleteUpstreamBudget(id: number): Promise<void> {
  await asVoid(
    await apiFetch(`/api/admin/upstream-budgets/${id}`, { method: "DELETE" }),
  );
}

// ── v2.5 E3: priority-tier management (`tier_management`) ──────────────

export type PriorityTier = {
  id: number;
  name: string;
  multiplier: number;
  reserved_slots: number;
  created_at: string;
};

export async function listPriorityTiers(): Promise<PriorityTier[]> {
  return asJSON(await apiFetch("/api/admin/priority-tiers"));
}

export async function createPriorityTier(input: {
  name: string;
  multiplier?: number;
  reserved_slots?: number;
}): Promise<PriorityTier> {
  return asJSON(
    await apiFetch("/api/admin/priority-tiers", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function updatePriorityTier(
  id: number,
  patch: {
    name?: string;
    multiplier?: number;
    reserved_slots?: number;
  },
): Promise<PriorityTier> {
  return asJSON(
    await apiFetch(`/api/admin/priority-tiers/${id}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  );
}

export async function deletePriorityTier(id: number): Promise<void> {
  await asVoid(
    await apiFetch(`/api/admin/priority-tiers/${id}`, { method: "DELETE" }),
  );
}

export type TierAuditEntry = {
  id: number;
  team_id: number;
  team_name?: string;
  old_multiplier: number | null;
  new_multiplier: number;
  changed_by: number | null;
  changed_by_name?: string;
  created_at: string;
};

export async function listTierAudit(teamID?: number): Promise<TierAuditEntry[]> {
  const qs = teamID !== undefined ? `?team_id=${teamID}` : "";
  return asJSON(await apiFetch(`/api/admin/priority-tiers/audit${qs}`));
}
