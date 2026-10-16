import { useEffect, useState, type FormEvent, type ReactElement } from "react";
import {
  createProvider,
  deleteProvider,
  listProviders,
  updateProvider,
  type Provider,
} from "../lib/admin";

function riskBadge(score: number | null): ReactElement {
  if (score == null) {
    return <span className="text-slate-500">—</span>;
  }
  const cls =
    score >= 70
      ? "bg-red-500/15 text-red-300"
      : score >= 40
        ? "bg-amber-500/15 text-amber-300"
        : "bg-emerald-500/15 text-emerald-300";
  return <span className={`rounded-full px-2 py-0.5 text-xs ${cls}`}>{score}</span>;
}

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

export default function Providers() {
  const [providers, setProviders] = useState<Provider[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Form state: editing holds the provider being edited, null when creating.
  const [editing, setEditing] = useState<Provider | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [name, setName] = useState("");
  const [baseURL, setBaseURL] = useState("");
  const [apiKey, setAPIKey] = useState("");
  const [maxConcurrent, setMaxConcurrent] = useState("");
  const [queueBypass, setQueueBypass] = useState(false);
  const [maxQueueWait, setMaxQueueWait] = useState("");
  const [riskScore, setRiskScore] = useState("");
  const [riskNotes, setRiskNotes] = useState("");
  const [quarantined, setQuarantined] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const load = async () => {
    setError(null);
    try {
      setProviders(await listProviders());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load providers.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const resetForm = () => {
    setEditing(null);
    setShowForm(false);
    setName("");
    setBaseURL("");
    setAPIKey("");
    setMaxConcurrent("");
    setQueueBypass(false);
    setMaxQueueWait("");
    setRiskScore("");
    setRiskNotes("");
    setQuarantined(false);
  };

  const startEdit = (u: Provider) => {
    setEditing(u);
    setShowForm(true);
    setName(u.name);
    setBaseURL(u.base_url);
    setAPIKey("");
    setMaxConcurrent(
      u.max_concurrent_requests > 0 ? String(u.max_concurrent_requests) : "",
    );
    setQueueBypass(u.queue_bypass);
    setMaxQueueWait(
      u.max_queue_wait_seconds != null ? String(u.max_queue_wait_seconds) : "",
    );
    setRiskScore(u.risk_score != null ? String(u.risk_score) : "");
    setRiskNotes(u.risk_notes ?? "");
    setQuarantined(u.quarantined);
    setError(null);
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const qos: {
        max_concurrent_requests?: number;
        queue_bypass?: boolean;
        max_queue_wait_seconds?: number;
      } = {};
      if (maxConcurrent !== "") {
        qos.max_concurrent_requests = Number(maxConcurrent);
      }
      if (queueBypass) qos.queue_bypass = true;
      if (maxQueueWait !== "") {
        qos.max_queue_wait_seconds = Number(maxQueueWait);
      }
      if (editing) {
        // An empty API key field keeps the stored key; the backend only
        // replaces it when a non-empty value is sent.
        const patch: {
          name: string;
          base_url: string;
          api_key?: string;
          max_concurrent_requests?: number;
          queue_bypass?: boolean;
          max_queue_wait_seconds?: number | null;
          risk_score?: number;
          risk_notes?: string;
          quarantined?: boolean;
        } = {
          name,
          base_url: baseURL,
          ...qos,
        };
        if (apiKey !== "") patch.api_key = apiKey;
        // Risk fields only exist on edit (create has no risk fields); an
        // empty score field leaves the stored score unchanged.
        if (riskScore.trim() !== "") patch.risk_score = Number(riskScore);
        patch.risk_notes = riskNotes;
        patch.quarantined = quarantined;
        await updateProvider(editing.id, patch);
      } else {
        await createProvider({
          name,
          base_url: baseURL,
          api_key: apiKey || undefined,
          ...qos,
        });
      }
      resetForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save provider.");
    } finally {
      setSubmitting(false);
    }
  };

  const onDelete = async (u: Provider) => {
    if (
      !window.confirm(
        `Delete provider "${u.name}"? Virtual keys bound to it are revoked.`,
      )
    ) {
      return;
    }
    setError(null);
    try {
      await deleteProvider(u.id);
      if (editing?.id === u.id) resetForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete provider.");
    }
  };

  const onToggleQuarantine = async (u: Provider) => {
    setError(null);
    try {
      await updateProvider(u.id, { quarantined: !u.quarantined });
      await load();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to update quarantine.",
      );
    }
  };

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Provider servers
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Inference servers middLLMan proxies to. API keys are stored
            encrypted and never shown again.
          </p>
        </div>
        {!showForm && (
          <button onClick={() => { setEditing(null); setShowForm(true); setError(null); }} className={buttonClass}>
            Add provider
          </button>
        )}
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {showForm && (
        <form
          onSubmit={onSubmit}
          className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6"
        >
          <h2 className="text-sm font-medium text-white">
            {editing ? `Edit provider "${editing.name}"` : "New provider"}
          </h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <label className="block text-sm text-slate-400">
              Name
              <input
                type="text"
                required
                placeholder="vLLM production"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Base URL
              <input
                type="url"
                required
                placeholder="http://localhost:8000"
                value={baseURL}
                onChange={(e) => setBaseURL(e.target.value)}
                className={inputClass}
              />
            </label>
          </div>
          <label className="mt-4 block text-sm text-slate-400">
            API key
            <input
              type="password"
              autoComplete="off"
              placeholder={
                editing ? "Leave blank to keep the current key" : "Optional"
              }
              value={apiKey}
              onChange={(e) => setAPIKey(e.target.value)}
              className={inputClass}
            />
          </label>
          <div className="mt-4 grid gap-4 sm:grid-cols-3">
            <label className="block text-sm text-slate-400">
              Max concurrent requests
              <input
                type="number"
                min={0}
                placeholder="Unlimited"
                value={maxConcurrent}
                onChange={(e) => setMaxConcurrent(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Max queue wait (seconds)
              <input
                type="number"
                min={0}
                placeholder="No limit"
                value={maxQueueWait}
                onChange={(e) => setMaxQueueWait(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="flex items-end gap-2 pb-2 text-sm text-slate-400">
              <input
                type="checkbox"
                checked={queueBypass}
                onChange={(e) => setQueueBypass(e.target.checked)}
                className="h-4 w-4 rounded border-white/10 bg-[#0f1115] accent-indigo-500"
              />
              Bypass queue (no concurrency limit)
            </label>
          </div>
          {editing && (
            <>
              <div className="mt-4 grid gap-4 sm:grid-cols-2">
                <label className="block text-sm text-slate-400">
                  Risk score (0–100, optional)
                  <input
                    type="number"
                    min={0}
                    max={100}
                    placeholder="unscored"
                    value={riskScore}
                    onChange={(e) => setRiskScore(e.target.value)}
                    className={inputClass}
                  />
                </label>
                <label className="block text-sm text-slate-400">
                  Risk notes
                  <input
                    type="text"
                    placeholder="e.g. elevated error rate, watchlist"
                    value={riskNotes}
                    onChange={(e) => setRiskNotes(e.target.value)}
                    className={inputClass}
                  />
                </label>
              </div>
              <label className="mt-4 flex items-center gap-2 text-sm text-slate-400">
                <input
                  type="checkbox"
                  checked={quarantined}
                  onChange={(e) => setQuarantined(e.target.checked)}
                  className="h-4 w-4 rounded border-white/10 bg-[#0f1115] accent-red-500"
                />
                Quarantine — reject all proxied traffic with 503
              </label>
            </>
          )}
          <div className="mt-6 flex gap-3">
            <button type="submit" disabled={submitting} className={buttonClass}>
              {submitting
                ? "Saving…"
                : editing
                  ? "Save changes"
                  : "Create provider"}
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
              <th className="px-4 py-3 font-medium">Name</th>
              <th className="px-4 py-3 font-medium">Base URL</th>
              <th className="px-4 py-3 font-medium">API key</th>
              <th className="px-4 py-3 font-medium">Max concurrent</th>
              <th className="px-4 py-3 font-medium">Queue</th>
              <th className="px-4 py-3 font-medium">Risk</th>
              <th className="px-4 py-3 font-medium">Created</th>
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
            ) : providers.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-4 py-6 text-center text-slate-500">
                  No provider servers yet.
                </td>
              </tr>
            ) : (
              providers.map((u) => (
                <tr key={u.id} className="border-b border-white/5 last:border-0">
                  <td className="px-4 py-3 text-white">{u.name}</td>
                  <td className="px-4 py-3 text-slate-300">{u.base_url}</td>
                  <td className="px-4 py-3 text-slate-300">
                    {u.has_api_key ? "Set" : "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {u.max_concurrent_requests > 0
                      ? u.max_concurrent_requests
                      : "∞"}
                  </td>
                  <td className="px-4 py-3">
                    {u.queue_bypass ? (
                      <span className="text-indigo-400">Bypass</span>
                    ) : u.max_queue_wait_seconds != null ? (
                      <span className="text-slate-400">
                        {u.max_queue_wait_seconds}s max wait
                      </span>
                    ) : (
                      <span className="text-emerald-400">Fair-share</span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      {riskBadge(u.risk_score)}
                      {u.quarantined && (
                        <span className="rounded-full bg-red-500/15 px-2 py-0.5 text-xs text-red-300">
                          Quarantined
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-slate-400">
                    {formatDate(u.created_at)}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => onToggleQuarantine(u)}
                      className={
                        (u.quarantined ? ghostButtonClass : dangerButtonClass) +
                        " mr-2"
                      }
                    >
                      {u.quarantined ? "Unquarantine" : "Quarantine"}
                    </button>
                    <button
                      onClick={() => startEdit(u)}
                      className={ghostButtonClass + " mr-2"}
                    >
                      Edit
                    </button>
                    <button
                      onClick={() => onDelete(u)}
                      className={dangerButtonClass}
                    >
                      Delete
                    </button>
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
