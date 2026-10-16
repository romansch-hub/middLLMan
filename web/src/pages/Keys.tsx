import { useEffect, useState, type FormEvent } from "react";
import {
  createKey,
  listKeys,
  listTeams,
  listProviders,
  listUsers,
  parseModelList,
  revokeKey,
  updateKey,
  type AdminUser,
  type Team,
  type Provider,
  type VirtualKey,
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
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString();
}

export default function Keys() {
  const [keys, setKeys] = useState<VirtualKey[]>([]);
  const [teams, setTeams] = useState<Team[]>([]);
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [providers, setProviders] = useState<Provider[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showForm, setShowForm] = useState(false);
  const [label, setLabel] = useState("");
  const [scope, setScope] = useState<"team" | "user">("team");
  const [teamID, setTeamID] = useState<string>("");
  const [userID, setUserID] = useState<string>("");
  const [providerID, setProviderID] = useState<string>("");
  const [rpmLimit, setRpmLimit] = useState("");
  const [tpmLimit, setTpmLimit] = useState("");
  const [maxParallel, setMaxParallel] = useState("");
  const [rateShadow, setRateShadow] = useState(false);
  const [allowedModels, setAllowedModels] = useState("");
  const [submitting, setSubmitting] = useState(false);

  // Model allowlist editor: modelsKey is the key being edited.
  const [modelsKey, setModelsKey] = useState<VirtualKey | null>(null);
  const [modelsText, setModelsText] = useState("");
  const [modelsSaving, setModelsSaving] = useState(false);

  // After creation, show the plaintext key once.
  const [createdKey, setCreatedKey] = useState<VirtualKey | null>(null);
  const [copied, setCopied] = useState(false);

  const load = async () => {
    setError(null);
    try {
      const [k, t, usr, u] = await Promise.all([
        listKeys(),
        listTeams(),
        listUsers(),
        listProviders(),
      ]);
      setKeys(k);
      setTeams(t);
      setUsers(usr);
      setProviders(u);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load keys.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const resetForm = () => {
    setShowForm(false);
    setLabel("");
    setScope("team");
    setTeamID("");
    setUserID("");
    setProviderID("");
    setRpmLimit("");
    setTpmLimit("");
    setMaxParallel("");
    setRateShadow(false);
    setAllowedModels("");
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const input: {
        label: string;
        team_id?: number;
        user_id?: number;
        upstream_server_id: number;
        rpm_limit?: number;
        tpm_limit?: number;
        max_parallel_requests?: number;
        rate_limit_shadow?: boolean;
        model_allowlist?: string[];
      } = {
        label,
        upstream_server_id: Number(providerID),
      };
      if (scope === "team") {
        input.team_id = Number(teamID);
      } else {
        input.user_id = Number(userID);
      }
      if (rpmLimit.trim() !== "") input.rpm_limit = Number(rpmLimit);
      if (tpmLimit.trim() !== "") input.tpm_limit = Number(tpmLimit);
      if (maxParallel.trim() !== "")
        input.max_parallel_requests = Number(maxParallel);
      if (rateShadow) input.rate_limit_shadow = true;
      const models = parseModelList(allowedModels);
      if (models.length > 0) input.model_allowlist = models;
      const created = await createKey(input);
      setCreatedKey(created);
      setCopied(false);
      resetForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create key.");
    } finally {
      setSubmitting(false);
    }
  };

  const onRevoke = async (k: VirtualKey) => {
    if (!window.confirm(`Revoke key "${k.label}"? This takes effect immediately.`)) {
      return;
    }
    setError(null);
    try {
      await revokeKey(k.id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke key.");
    }
  };

  const copyKey = async () => {
    if (!createdKey?.key) return;
    await navigator.clipboard.writeText(createdKey.key);
    setCopied(true);
  };

  const startEditModels = (k: VirtualKey) => {
    setModelsKey(k);
    setModelsText((k.model_allowlist ?? []).join(", "));
    setError(null);
  };

  const onSaveModels = async () => {
    if (!modelsKey) return;
    setError(null);
    setModelsSaving(true);
    try {
      // An empty list clears the allowlist (all models allowed again).
      await updateKey(modelsKey.id, {
        model_allowlist: parseModelList(modelsText),
      });
      setModelsKey(null);
      await load();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to update allowlist.",
      );
    } finally {
      setModelsSaving(false);
    }
  };

  const ownerLabel = (k: VirtualKey): string => {
    if (k.team_id !== null) {
      return teams.find((t) => t.id === k.team_id)?.name ?? `Team #${k.team_id}`;
    }
    if (k.user_email) return k.user_email;
    if (k.user_id !== null) {
      return users.find((u) => u.id === k.user_id)?.email ?? `User #${k.user_id}`;
    }
    return "—";
  };
  const providerName = (id: number) =>
    providers.find((u) => u.id === id)?.name ?? `#${id}`;

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Virtual keys
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Team-shared and personal keys. The plaintext is shown only once, at
            creation.
          </p>
        </div>
        {!showForm && !createdKey && (
          <button
            onClick={() => {
              setShowForm(true);
              setError(null);
            }}
            className={buttonClass}
          >
            Create key
          </button>
        )}
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {createdKey && createdKey.key && (
        <div className="mt-6 rounded-xl border border-indigo-500/30 bg-indigo-500/10 p-6">
          <h2 className="text-sm font-medium text-white">
            Key created — copy it now
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            This is the only time the plaintext key is shown. Store it
            somewhere safe.
          </p>
          <div className="mt-4 flex items-center gap-2">
            <code className="flex-1 overflow-x-auto rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-indigo-300">
              {createdKey.key}
            </code>
            <button onClick={copyKey} className={ghostButtonClass}>
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <button
            onClick={() => setCreatedKey(null)}
            className="mt-4 text-sm text-slate-400 hover:text-white"
          >
            Done
          </button>
        </div>
      )}

      {showForm && (
        <form
          onSubmit={onSubmit}
          className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6"
        >
          <h2 className="text-sm font-medium text-white">New virtual key</h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <label className="block text-sm text-slate-400">
              Label
              <input
                type="text"
                required
                placeholder="research-team-key"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Scope
              <select
                value={scope}
                onChange={(e) => {
                  setScope(e.target.value as "team" | "user");
                  setTeamID("");
                  setUserID("");
                }}
                className={inputClass}
              >
                <option value="team">Team-shared</option>
                <option value="user">Personal (user)</option>
              </select>
            </label>
            {scope === "team" ? (
              <label className="block text-sm text-slate-400">
                Team
                <select
                  required
                  value={teamID}
                  onChange={(e) => setTeamID(e.target.value)}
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
            ) : (
              <label className="block text-sm text-slate-400">
                User
                <select
                  required
                  value={userID}
                  onChange={(e) => setUserID(e.target.value)}
                  className={inputClass}
                >
                  <option value="">Select a user…</option>
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.email}
                    </option>
                  ))}
                </select>
              </label>
            )}
            <label className="block text-sm text-slate-400">
              Provider server
              <select
                required
                value={providerID}
                onChange={(e) => setProviderID(e.target.value)}
                className={inputClass}
              >
                <option value="">Select a provider…</option>
                {providers.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-sm text-slate-400">
              RPM limit (optional)
              <input
                type="number"
                min={0}
                placeholder="unlimited"
                value={rpmLimit}
                onChange={(e) => setRpmLimit(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              TPM limit (optional)
              <input
                type="number"
                min={0}
                placeholder="unlimited"
                value={tpmLimit}
                onChange={(e) => setTpmLimit(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Max parallel requests (optional)
              <input
                type="number"
                min={0}
                placeholder="unlimited"
                value={maxParallel}
                onChange={(e) => setMaxParallel(e.target.value)}
                className={inputClass}
              />
            </label>
          </div>
          <label className="mt-4 block text-sm text-slate-400">
            Allowed models (optional, comma-separated)
            <input
              type="text"
              placeholder="gpt-4o, claude-sonnet — empty = all models"
              value={allowedModels}
              onChange={(e) => setAllowedModels(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="mt-4 flex items-center gap-2 text-sm text-slate-400">
            <input
              type="checkbox"
              checked={rateShadow}
              onChange={(e) => setRateShadow(e.target.checked)}
              className="rounded border-white/10 bg-[#0f1115]"
            />
            Shadow mode — would-be rate-limit rejections are logged, requests
            are allowed
          </label>
          {scope === "user" && (
            <p className="mt-3 text-xs text-slate-500">
              Personal keys are an enterprise feature and require a valid
              license.
            </p>
          )}
          <div className="mt-6 flex gap-3">
            <button type="submit" disabled={submitting} className={buttonClass}>
              {submitting ? "Creating…" : "Create key"}
            </button>
            <button
              type="button"
              onClick={resetForm}
              className={ghostButtonClass}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {modelsKey && (
        <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
          <h2 className="text-sm font-medium text-white">
            Allowed models — {modelsKey.label}
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Comma-separated model names this key may use. A key's allowlist
            wins over its team's. Leave empty to allow all models.
          </p>
          <input
            type="text"
            placeholder="gpt-4o, claude-sonnet — empty = all models"
            value={modelsText}
            onChange={(e) => setModelsText(e.target.value)}
            className={inputClass}
          />
          <div className="mt-4 flex gap-3">
            <button
              onClick={onSaveModels}
              disabled={modelsSaving}
              className={buttonClass}
            >
              {modelsSaving ? "Saving…" : "Save allowlist"}
            </button>
            <button
              onClick={() => setModelsKey(null)}
              className={ghostButtonClass}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      <div className="mt-6 overflow-x-auto rounded-xl border border-white/10">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-white/10 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">Label</th>
              <th className="px-4 py-3 font-medium">Scope</th>
              <th className="px-4 py-3 font-medium">Owner</th>
              <th className="px-4 py-3 font-medium">Provider</th>
              <th className="px-4 py-3 font-medium">Models</th>
              <th className="px-4 py-3 font-medium">Created</th>
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={8} className="px-4 py-6 text-center text-slate-500">
                  Loading…
                </td>
              </tr>
            ) : keys.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-4 py-6 text-center text-slate-500">
                  No virtual keys yet.
                </td>
              </tr>
            ) : (
              keys.map((k) => (
                <tr key={k.id} className="border-b border-white/5 last:border-0">
                  <td className="px-4 py-3 text-white">{k.label}</td>
                  <td className="px-4 py-3">
                    {k.team_id !== null ? (
                      <span className="text-slate-400">Team</span>
                    ) : (
                      <span className="text-indigo-400">Personal</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-slate-300">{ownerLabel(k)}</td>
                  <td className="px-4 py-3 text-slate-300">
                    {providerName(k.upstream_server_id)}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {k.model_allowlist && k.model_allowlist.length > 0 ? (
                      <span
                        title={k.model_allowlist.join(", ")}
                        className="text-indigo-300"
                      >
                        {k.model_allowlist.length} model
                        {k.model_allowlist.length === 1 ? "" : "s"}
                      </span>
                    ) : (
                      <span className="text-slate-500">All</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-slate-400">
                    {formatDate(k.created_at)}
                  </td>
                  <td className="px-4 py-3">
                    {k.revoked_at ? (
                      <span className="text-red-400">Revoked</span>
                    ) : (
                      <span className="text-emerald-400">Active</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => startEditModels(k)}
                      className={ghostButtonClass + " mr-2"}
                    >
                      Models
                    </button>
                    {!k.revoked_at && (
                      <button
                        onClick={() => onRevoke(k)}
                        className={dangerButtonClass}
                      >
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
