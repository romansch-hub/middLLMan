import { useEffect, useState, type FormEvent } from "react";
import {
  createGroupMapping,
  deleteGroupMapping,
  getSSOSettings,
  listGroupMappings,
  listTeams,
  putSSOSettings,
  type GroupMapping,
  type SSOSettings,
  type Team,
} from "../lib/admin";

const inputClass =
  "mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none";
const buttonClass =
  "rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60";
const ghostButtonClass =
  "rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white disabled:opacity-60";
const dangerButtonClass =
  "rounded-md border border-red-500/30 px-3 py-1.5 text-sm text-red-300 hover:bg-red-500/10 disabled:opacity-60";

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

export default function SSO() {
  const [settings, setSettings] = useState<SSOSettings | null>(null);
  const [mappings, setMappings] = useState<GroupMapping[]>([]);
  const [teams, setTeams] = useState<Team[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Settings form state.
  const [tenantID, setTenantID] = useState("");
  const [clientID, setClientID] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [redirectURL, setRedirectURL] = useState("");
  const [savingSettings, setSavingSettings] = useState(false);
  const [settingsSaved, setSettingsSaved] = useState(false);

  // Mapping form state.
  const [groupID, setGroupID] = useState("");
  const [mappingTeamID, setMappingTeamID] = useState("");
  const [addingMapping, setAddingMapping] = useState(false);

  const load = async () => {
    setError(null);
    try {
      const [s, m, t] = await Promise.all([
        getSSOSettings(),
        listGroupMappings(),
        listTeams(),
      ]);
      setSettings(s);
      setTenantID(s.tenant_id);
      setClientID(s.client_id);
      setRedirectURL(s.redirect_url);
      setClientSecret("");
      setMappings(m);
      setTeams(t);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load SSO settings.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const onSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSettingsSaved(false);
    setSavingSettings(true);
    try {
      const patch: {
        tenant_id: string;
        client_id: string;
        redirect_url: string;
        client_secret?: string;
      } = { tenant_id: tenantID, client_id: clientID, redirect_url: redirectURL };
      if (clientSecret !== "") patch.client_secret = clientSecret;
      const updated = await putSSOSettings(patch);
      setSettings(updated);
      setClientSecret("");
      setSettingsSaved(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save settings.");
    } finally {
      setSavingSettings(false);
    }
  };

  const onAddMapping = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setAddingMapping(true);
    try {
      await createGroupMapping({
        group_id: groupID,
        team_id: Number(mappingTeamID),
      });
      setGroupID("");
      setMappingTeamID("");
      const m = await listGroupMappings();
      setMappings(m);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add mapping.");
    } finally {
      setAddingMapping(false);
    }
  };

  const onDeleteMapping = async (m: GroupMapping) => {
    if (!window.confirm(`Remove mapping for group "${m.group_id}"?`)) return;
    setError(null);
    try {
      await deleteGroupMapping(m.id);
      setMappings(await listGroupMappings());
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to delete mapping.",
      );
    }
  };

  if (loading) {
    return <div className="text-sm text-slate-500">Loading…</div>;
  }

  return (
    <div>
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          Single sign-on (SSO)
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Entra ID / OIDC configuration. Users signing in with SSO are
          provisioned automatically and placed into teams via group mappings.
        </p>
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {/* OIDC settings */}
      <form
        onSubmit={onSaveSettings}
        className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6"
      >
        <h2 className="text-sm font-medium text-white">OIDC settings</h2>
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <label className="block text-sm text-slate-400">
            Tenant ID
            <input
              type="text"
              required
              placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
              value={tenantID}
              onChange={(e) => setTenantID(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="block text-sm text-slate-400">
            Client ID
            <input
              type="text"
              required
              placeholder="Application (client) ID"
              value={clientID}
              onChange={(e) => setClientID(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="block text-sm text-slate-400">
            Client secret
            <input
              type="password"
              autoComplete="off"
              placeholder={
                settings?.has_client_secret
                  ? "Leave blank to keep the current secret"
                  : "Required"
              }
              value={clientSecret}
              onChange={(e) => setClientSecret(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="block text-sm text-slate-400">
            Redirect URL
            <input
              type="url"
              required
              placeholder="https://mllm.example.com/api/auth/sso/callback"
              value={redirectURL}
              onChange={(e) => setRedirectURL(e.target.value)}
              className={inputClass}
            />
          </label>
        </div>
        {settings?.updated_at && (
          <p className="mt-3 text-xs text-slate-500">
            Last updated {formatDate(settings.updated_at)}
            {settings.has_client_secret ? " · client secret set" : " · no client secret set"}
          </p>
        )}
        <div className="mt-6 flex items-center gap-3">
          <button type="submit" disabled={savingSettings} className={buttonClass}>
            {savingSettings ? "Saving…" : "Save settings"}
          </button>
          {settingsSaved && (
            <span className="text-sm text-emerald-400">Saved.</span>
          )}
        </div>
      </form>

      {/* Group → team mappings */}
      <div className="mt-8">
        <h2 className="text-sm font-medium text-white">Group → team mappings</h2>
        <p className="mt-1 text-sm text-slate-400">
          Entra ID groups are mapped to teams. New SSO users in a group are
          added to the mapped team automatically.
        </p>

        <form
          onSubmit={onAddMapping}
          className="mt-4 flex flex-wrap items-end gap-3"
        >
          <label className="block flex-1 text-sm text-slate-400">
            Group ID (Entra object ID)
            <input
              type="text"
              required
              placeholder="yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"
              value={groupID}
              onChange={(e) => setGroupID(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="block w-56 text-sm text-slate-400">
            Team
            <select
              required
              value={mappingTeamID}
              onChange={(e) => setMappingTeamID(e.target.value)}
              className={inputClass}
            >
              <option value="">Select a team…</option>
              {teams.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </label>
          <button type="submit" disabled={addingMapping} className={buttonClass}>
            {addingMapping ? "Adding…" : "Add mapping"}
          </button>
        </form>

        <div className="mt-4 overflow-x-auto rounded-xl border border-white/10">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-white/10 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Group ID</th>
                <th className="px-4 py-3 font-medium">Team</th>
                <th className="px-4 py-3 font-medium">Created</th>
                <th className="px-4 py-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {mappings.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                    No group mappings yet.
                  </td>
                </tr>
              ) : (
                mappings.map((m) => (
                  <tr key={m.id} className="border-b border-white/5 last:border-0">
                    <td className="px-4 py-3 font-mono text-xs text-slate-300">
                      {m.group_id}
                    </td>
                    <td className="px-4 py-3 text-white">{m.team_name}</td>
                    <td className="px-4 py-3 text-slate-400">
                      {formatDate(m.created_at)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={() => onDeleteMapping(m)}
                        className={dangerButtonClass}
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="mt-8 rounded-xl border border-white/10 bg-white/[0.03] p-6">
        <h2 className="text-sm font-medium text-white">Login link</h2>
        <p className="mt-1 text-sm text-slate-400">
          Users sign in via{" "}
          <a href="/login/sso" className="text-indigo-400 hover:text-indigo-300">
            /login/sso
          </a>
          , which redirects to your Entra ID tenant.
        </p>
      </div>
    </div>
  );
}
