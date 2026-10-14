import { apiFetch } from "./api";

export type Upstream = {
  id: number;
  name: string;
  base_url: string;
  has_api_key: boolean;
  created_at: string;
};

export type Team = {
  id: number;
  name: string;
  member_count: number;
  key_count: number;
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

export async function listUpstreams(): Promise<Upstream[]> {
  return asJSON(await apiFetch("/api/admin/upstreams"));
}

export async function createUpstream(input: {
  name: string;
  base_url: string;
  api_key?: string;
}): Promise<Upstream> {
  return asJSON(
    await apiFetch("/api/admin/upstreams", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  );
}

export async function updateUpstream(
  id: number,
  patch: { name?: string; base_url?: string; api_key?: string },
): Promise<Upstream> {
  return asJSON(
    await apiFetch(`/api/admin/upstreams/${id}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  );
}

export async function deleteUpstream(id: number): Promise<void> {
  const r = await apiFetch(`/api/admin/upstreams/${id}`, { method: "DELETE" });
  if (!r.ok) return unwrap(r);
}

export async function listTeams(): Promise<Team[]> {
  return asJSON(await apiFetch("/api/admin/teams"));
}

export async function createTeam(name: string): Promise<Team> {
  return asJSON(
    await apiFetch("/api/admin/teams", {
      method: "POST",
      body: JSON.stringify({ name }),
    }),
  );
}

export async function renameTeam(id: number, name: string): Promise<Team> {
  return asJSON(
    await apiFetch(`/api/admin/teams/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ name }),
    }),
  );
}

export async function deleteTeam(id: number): Promise<void> {
  const r = await apiFetch(`/api/admin/teams/${id}`, { method: "DELETE" });
  if (!r.ok) return unwrap(r);
}
