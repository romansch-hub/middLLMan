import { apiFetch } from "./api";

export type UserInfo = {
  id: number;
  email: string;
  team_id: number | null;
  team_name: string | null;
};

export type UserKey = {
  id: number;
  label: string;
  key: string;
  upstream_name: string;
  upstream_base_url: string;
  scope: "team" | "personal";
  created_at: string;
};

export type InvitationInfo = {
  email: string | null;
  team_name: string | null;
  expires_at: string;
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

export async function getInvitationInfo(token: string): Promise<InvitationInfo> {
  return asJSON(await apiFetch(`/api/invitations/${token}`));
}

export async function redeemInvitation(
  token: string,
  email: string,
  password: string,
): Promise<{ email: string }> {
  return asJSON(
    await apiFetch(`/api/invitations/${token}/redeem`, {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),
  );
}

export async function userLogin(
  email: string,
  password: string,
): Promise<{ email: string }> {
  return asJSON(
    await apiFetch("/api/users/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),
  );
}

export async function userLogout(): Promise<void> {
  await apiFetch("/api/users/logout", { method: "POST" });
}

export async function getUserMe(): Promise<UserInfo> {
  return asJSON(await apiFetch("/api/users/me"));
}

export async function getMyKeys(): Promise<UserKey[]> {
  return asJSON(await apiFetch("/api/me/keys"));
}
