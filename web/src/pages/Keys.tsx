import { useEffect, useState, type FormEvent } from "react";
import {
  createKey,
  listKeys,
  listTeams,
  listUpstreams,
  revokeKey,
  type Team,
  type Upstream,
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
  const [upstreams, setUpstreams] = useState<Upstream[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showForm, setShowForm] = useState(false);
  const [label, setLabel] = useState("");
  const [teamID, setTeamID] = useState<string>("");
  const [upstreamID, setUpstreamID] = useState<string>("");
  const [submitting, setSubmitting] = useState(false);

  // After creation, show the plaintext key once.
  const [createdKey, setCreatedKey] = useState<VirtualKey | null>(null);
  const [copied, setCopied] = useState(false);

  const load = async () => {
    setError(null);
    try {
      const [k, t, u] = await Promise.all([listKeys(), listTeams(), listUpstreams()]);
      setKeys(k);
      setTeams(t);
      setUpstreams(u);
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
    setTeamID("");
    setUpstreamID("");
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const created = await createKey({
        label,
        team_id: Number(teamID),
        upstream_server_id: Number(upstreamID),
      });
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

  const teamName = (id: number | null) =>
    id === null ? "—" : teams.find((t) => t.id === id)?.name ?? `#${id}`;
  const upstreamName = (id: number) =>
    upstreams.find((u) => u.id === id)?.name ?? `#${id}`;

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Virtual keys
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Team-shared keys. The plaintext is shown only once, at creation.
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
          <div className="mt-4 grid gap-4 sm:grid-cols-3">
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
            <label className="block text-sm text-slate-400">
              Upstream server
              <select
                required
                value={upstreamID}
                onChange={(e) => setUpstreamID(e.target.value)}
                className={inputClass}
              >
                <option value="">Select an upstream…</option>
                {upstreams.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.name}
                  </option>
                ))}
              </select>
            </label>
          </div>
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

      <div className="mt-6 overflow-x-auto rounded-xl border border-white/10">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-white/10 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">Label</th>
              <th className="px-4 py-3 font-medium">Team</th>
              <th className="px-4 py-3 font-medium">Upstream</th>
              <th className="px-4 py-3 font-medium">Created</th>
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  Loading…
                </td>
              </tr>
            ) : keys.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  No virtual keys yet.
                </td>
              </tr>
            ) : (
              keys.map((k) => (
                <tr key={k.id} className="border-b border-white/5 last:border-0">
                  <td className="px-4 py-3 text-white">{k.label}</td>
                  <td className="px-4 py-3 text-slate-300">
                    {teamName(k.team_id)}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {upstreamName(k.upstream_server_id)}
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
