import { useEffect, useState, type FormEvent } from "react";
import {
  createUpstream,
  deleteUpstream,
  listUpstreams,
  updateUpstream,
  type Upstream,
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

export default function Upstreams() {
  const [upstreams, setUpstreams] = useState<Upstream[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Form state: editing holds the upstream being edited, null when creating.
  const [editing, setEditing] = useState<Upstream | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [name, setName] = useState("");
  const [baseURL, setBaseURL] = useState("");
  const [apiKey, setAPIKey] = useState("");
  const [maxConcurrent, setMaxConcurrent] = useState("");
  const [queueBypass, setQueueBypass] = useState(false);
  const [maxQueueWait, setMaxQueueWait] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const load = async () => {
    setError(null);
    try {
      setUpstreams(await listUpstreams());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load upstreams.");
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
  };

  const startEdit = (u: Upstream) => {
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
        } = {
          name,
          base_url: baseURL,
          ...qos,
        };
        if (apiKey !== "") patch.api_key = apiKey;
        await updateUpstream(editing.id, patch);
      } else {
        await createUpstream({
          name,
          base_url: baseURL,
          api_key: apiKey || undefined,
          ...qos,
        });
      }
      resetForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save upstream.");
    } finally {
      setSubmitting(false);
    }
  };

  const onDelete = async (u: Upstream) => {
    if (
      !window.confirm(
        `Delete upstream "${u.name}"? Virtual keys bound to it are revoked.`,
      )
    ) {
      return;
    }
    setError(null);
    try {
      await deleteUpstream(u.id);
      if (editing?.id === u.id) resetForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete upstream.");
    }
  };

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Upstream servers
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Inference servers middLLMan proxies to. API keys are stored
            encrypted and never shown again.
          </p>
        </div>
        {!showForm && (
          <button onClick={() => { setEditing(null); setShowForm(true); setError(null); }} className={buttonClass}>
            Add upstream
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
            {editing ? `Edit upstream "${editing.name}"` : "New upstream"}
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
          <div className="mt-6 flex gap-3">
            <button type="submit" disabled={submitting} className={buttonClass}>
              {submitting
                ? "Saving…"
                : editing
                  ? "Save changes"
                  : "Create upstream"}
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
              <th className="px-4 py-3 font-medium">Created</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={7} className="px-4 py-6 text-center text-slate-500">
                  Loading…
                </td>
              </tr>
            ) : upstreams.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-6 text-center text-slate-500">
                  No upstream servers yet.
                </td>
              </tr>
            ) : (
              upstreams.map((u) => (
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
                  <td className="px-4 py-3 text-slate-400">
                    {formatDate(u.created_at)}
                  </td>
                  <td className="px-4 py-3 text-right">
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
