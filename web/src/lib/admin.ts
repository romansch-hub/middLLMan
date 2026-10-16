import { apiFetch } from "./api";

export type Provider = {
  id: number;
  name: string;
  base_url: string;
  has_api_key: boolean;
  max_concurrent_requests: number;
  queue_bypass: boolean;
  max_queue_wait_seconds: number | null;
  created_at: string;
};

export type Team = {
  id: number;
  name: string;
  member_count: number;
  key_count: number;
  rpm_limit: number | null;
  tpm_limit: number | null;
  max_parallel_requests: number | null;
  rate_limit_shadow: boolean;
  priority_tier: string;
  priority_multiplier: number;
  created_at: string;
};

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

export async function listProviders(): Promise<Provider[]> {
  return asJSON(await apiFetch("/api/admin/upstreams"));
}

export async function createProvider(input: {
  name: string;
  base_url: string;
  api_key?: string;
  max_concurrent_requests?: number;
  queue_bypass?: boolean;
  max_queue_wait_seconds?: number;
}): Promise<Provider> {
  return asJSON(
    await apiFetch("/api/admin/upstreams", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function updateProvider(
  id: number,
  patch: {
    name?: string;
    base_url?: string;
    api_key?: string;
    max_concurrent_requests?: number;
    queue_bypass?: boolean;
    max_queue_wait_seconds?: number | null;
  },
): Promise<Provider> {
  return asJSON(
    await apiFetch(`/api/admin/upstreams/${id}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  );
}

export async function deleteProvider(id: number): Promise<void> {
  const r = await apiFetch(`/api/admin/upstreams/${id}`, { method: "DELETE" });
  if (!r.ok) return unwrap(r);
}

export async function listTeams(): Promise<Team[]> {
  return asJSON(await apiFetch("/api/admin/teams"));
}

export async function createTeam(input: {
  name: string;
  rpm_limit?: number;
  tpm_limit?: number;
  max_parallel_requests?: number;
  rate_limit_shadow?: boolean;
  priority_tier?: string;
}): Promise<Team> {
  return asJSON(
    await apiFetch("/api/admin/teams", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function updateTeam(
  id: number,
  input: {
    name: string;
    rpm_limit?: number | null;
    tpm_limit?: number | null;
    max_parallel_requests?: number | null;
    rate_limit_shadow?: boolean;
    priority_tier?: string;
  },
): Promise<Team> {
  return asJSON(
    await apiFetch(`/api/admin/teams/${id}`, {
      method: "PATCH",
      body: JSON.stringify(input),
    }),
  );
}

export async function deleteTeam(id: number): Promise<void> {
  const r = await apiFetch(`/api/admin/teams/${id}`, { method: "DELETE" });
  if (!r.ok) return unwrap(r);
}

export type VirtualKey = {
  id: number;
  label: string;
  team_id: number | null;
  team_name: string | null;
  user_id: number | null;
  user_email: string | null;
  upstream_server_id: number;
  upstream_name: string;
  rpm_limit: number | null;
  tpm_limit: number | null;
  max_parallel_requests: number | null;
  rate_limit_shadow: boolean;
  created_at: string;
  revoked_at: string | null;
  key?: string;
};

export type AdminUser = {
  id: number;
  email: string;
  team_id: number | null;
  team_name: string | null;
  key_count: number;
  created_at: string;
};

export type Invitation = {
  id: number;
  email: string | null;
  team_id: number | null;
  team_name: string | null;
  expires_at: string;
  used_at: string | null;
  created_at: string;
  invite_url?: string;
};

export async function listKeys(): Promise<VirtualKey[]> {
  return asJSON(await apiFetch("/api/admin/keys"));
}

export async function createKey(input: {
  label: string;
  team_id?: number;
  user_id?: number;
  upstream_server_id: number;
  rpm_limit?: number;
  tpm_limit?: number;
  max_parallel_requests?: number;
  rate_limit_shadow?: boolean;
}): Promise<VirtualKey> {
  return asJSON(
    await apiFetch("/api/admin/keys", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function revokeKey(id: number): Promise<VirtualKey> {
  return asJSON(
    await apiFetch(`/api/admin/keys/${id}/revoke`, { method: "POST" }),
  );
}

export async function listInvitations(): Promise<Invitation[]> {
  return asJSON(await apiFetch("/api/admin/invitations"));
}

export async function createInvitation(input: {
  email?: string;
  team_id?: number;
  expires_in_days?: number;
}): Promise<Invitation> {
  return asJSON(
    await apiFetch("/api/admin/invitations", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function deleteInvitation(id: number): Promise<void> {
  const r = await apiFetch(`/api/admin/invitations/${id}`, {
    method: "DELETE",
  });
  if (!r.ok) return unwrap(r);
}

export async function listUsers(): Promise<AdminUser[]> {
  return asJSON(await apiFetch("/api/admin/users"));
}

// ── License ────────────────────────────────────────────────────────────

export type LicenseStatus = {
  loaded: boolean;
  valid: boolean;
  edition: string;
  customer: string;
  expires_at: string;
  features: string[];
  in_grace_period: boolean;
  error?: string;
};

export async function getLicenseStatus(): Promise<LicenseStatus> {
  return asJSON(await apiFetch("/api/admin/license"));
}

// ── SSO (enterprise) ───────────────────────────────────────────────────

export type SSOSettings = {
  tenant_id: string;
  client_id: string;
  has_client_secret: boolean;
  redirect_url: string;
  updated_at: string;
};

export type GroupMapping = {
  id: number;
  group_id: string;
  team_id: number;
  team_name: string;
  created_at: string;
};

export async function getSSOSettings(): Promise<SSOSettings> {
  return asJSON(await apiFetch("/api/admin/sso"));
}

export async function putSSOSettings(input: {
  tenant_id: string;
  client_id: string;
  client_secret?: string;
  redirect_url: string;
}): Promise<SSOSettings> {
  return asJSON(
    await apiFetch("/api/admin/sso", {
      method: "PUT",
      body: JSON.stringify(input),
    }),
  );
}

export async function listGroupMappings(): Promise<GroupMapping[]> {
  return asJSON(await apiFetch("/api/admin/sso/group-mappings"));
}

export async function createGroupMapping(input: {
  group_id: string;
  team_id: number;
}): Promise<GroupMapping> {
  return asJSON(
    await apiFetch("/api/admin/sso/group-mappings", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function deleteGroupMapping(id: number): Promise<void> {
  const r = await apiFetch(`/api/admin/sso/group-mappings/${id}`, {
    method: "DELETE",
  });
  if (!r.ok) return unwrap(r);
}

// ── Budgets ────────────────────────────────────────────────────────────

export type Budget = {
  id: number;
  owner_type: "team" | "user" | "key";
  owner_id: number;
  owner_name?: string;
  tokens_limit: number;
  period: "monthly" | "daily";
  hard_cap_tokens: number | null;
  priority_multiplier: number;
  shadow: boolean;
  created_at: string;
  consumed?: number;
  usage_ratio?: number;
  current_weight?: number;
};

export async function listBudgets(): Promise<Budget[]> {
  return asJSON(await apiFetch("/api/admin/budgets"));
}

export async function createBudget(input: {
  owner_type: "team" | "user" | "key";
  owner_id: number;
  tokens_limit: number;
  period: "monthly" | "daily";
  hard_cap_tokens?: number;
  priority_multiplier?: number;
  shadow?: boolean;
}): Promise<Budget> {
  return asJSON(
    await apiFetch("/api/admin/budgets", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function deleteBudget(
  ownerType: string,
  ownerID: number,
): Promise<void> {
  const r = await apiFetch(
    `/api/admin/budgets?owner_type=${ownerType}&owner_id=${ownerID}`,
    { method: "DELETE" },
  );
  if (!r.ok) return unwrap(r);
}

// ── Usage + QoS dashboard ──────────────────────────────────────────────

export type UsageEvent = {
  id: number;
  virtual_key_id: number;
  owner_type: string;
  owner_id: number;
  upstream_server_id: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  estimated: boolean;
  created_at: string;
};

export async function listUsage(params?: {
  owner_type?: string;
  owner_id?: number;
  from?: string;
  to?: string;
}): Promise<UsageEvent[]> {
  const q = new URLSearchParams();
  if (params?.owner_type) q.set("owner_type", params.owner_type);
  if (params?.owner_id !== undefined) q.set("owner_id", String(params.owner_id));
  if (params?.from) q.set("from", params.from);
  if (params?.to) q.set("to", params.to);
  const qs = q.toString();
  return asJSON(await apiFetch(`/api/admin/usage${qs ? `?${qs}` : ""}`));
}

export type QoSOwnerStatus = {
  owner_type: string;
  owner_id: number;
  owner_name?: string;
  queued: number;
  min_position: number;
  max_wait_seconds: number;
};

export type QoSProviderStatus = {
  upstream_id: number;
  name: string;
  queue_depth: number;
  in_flight: number;
  max_concurrent: number;
  queue_bypass: boolean;
  max_queue_wait_seconds: number | null;
  owners: QoSOwnerStatus[];
};

export type QoSStatus = {
  upstreams: QoSProviderStatus[];
};

export async function getQoSStatus(): Promise<QoSStatus> {
  return asJSON(await apiFetch("/api/admin/qos"));
}
