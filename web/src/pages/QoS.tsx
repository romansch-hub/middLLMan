import { useEffect, useState } from "react";
import {
  getQoSStatus,
  listProviders,
  listUsage,
  type QoSStatus,
  type Provider,
  type UsageEvent,
} from "../lib/admin";

function formatNumber(n: number): string {
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(1)}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

export default function QoS() {
  const [qos, setQos] = useState<QoSStatus | null>(null);
  const [events, setEvents] = useState<UsageEvent[]>([]);
  const [providers, setProviders] = useState<Provider[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setError(null);
    try {
      const [q, e, u] = await Promise.all([
        getQoSStatus(),
        listUsage(),
        listProviders(),
      ]);
      setQos(q);
      setEvents(e);
      setProviders(u);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    // Poll QoS status every 5 seconds for a live view.
    const interval = setInterval(async () => {
      try {
        setQos(await getQoSStatus());
      } catch {
        // keep polling silently
      }
    }, 5000);
    return () => clearInterval(interval);
  }, []);

  const providerName = (id: number) =>
    providers.find((u) => u.id === id)?.name ?? `#${id}`;

  const totalTokens = events.reduce((sum, e) => sum + e.total_tokens, 0);
  const estimatedCount = events.filter((e) => e.estimated).length;

  if (loading) {
    return <div className="text-sm text-slate-500">Loading…</div>;
  }

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Usage &amp; QoS
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Token consumption events and live queue status for all providers.
            QoS status refreshes every 5 seconds.
          </p>
        </div>
        <button
          onClick={load}
          className="rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white"
        >
          Refresh
        </button>
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {/* Summary cards */}
      <div className="mt-6 grid gap-4 sm:grid-cols-3">
        <div className="rounded-xl border border-white/10 bg-white/[0.03] p-5">
          <div className="text-xs uppercase tracking-wide text-slate-500">
            Total tokens (30d)
          </div>
          <div className="mt-1 text-2xl font-semibold text-white">
            {formatNumber(totalTokens)}
          </div>
        </div>
        <div className="rounded-xl border border-white/10 bg-white/[0.03] p-5">
          <div className="text-xs uppercase tracking-wide text-slate-500">
            Requests (30d)
          </div>
          <div className="mt-1 text-2xl font-semibold text-white">
            {events.length}
          </div>
        </div>
        <div className="rounded-xl border border-white/10 bg-white/[0.03] p-5">
          <div className="text-xs uppercase tracking-wide text-slate-500">
            Estimated events
          </div>
          <div className="mt-1 text-2xl font-semibold text-white">
            {estimatedCount}
          </div>
        </div>
      </div>

      {/* Live QoS status */}
      <h2 className="mt-8 text-sm font-medium text-white">Live queue status</h2>
      <div className="mt-3 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {qos?.upstreams.length === 0 ? (
          <div className="rounded-xl border border-white/10 bg-white/[0.03] p-5 text-sm text-slate-500">
            No providers registered.
          </div>
        ) : (
          qos?.upstreams.map((u) => (
            <div
              key={u.upstream_id}
              className="rounded-xl border border-white/10 bg-white/[0.03] p-5"
            >
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium text-white">{u.name}</span>
                {u.queue_bypass ? (
                  <span className="rounded-full bg-indigo-500/10 px-2 py-0.5 text-xs text-indigo-300">
                    Bypass
                  </span>
                ) : (
                  <span className="rounded-full bg-white/5 px-2 py-0.5 text-xs text-slate-400">
                    Queued
                  </span>
                )}
              </div>
              <dl className="mt-3 grid grid-cols-2 gap-2 text-sm">
                <div>
                  <dt className="text-xs text-slate-500">In flight</dt>
                  <dd className="text-white">
                    {u.in_flight}
                    {u.max_concurrent > 0 && (
                      <span className="text-slate-500"> / {u.max_concurrent}</span>
                    )}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">Queue depth</dt>
                  <dd className="text-white">{u.queue_depth}</dd>
                </div>
                {u.max_queue_wait_seconds !== null && (
                  <div>
                    <dt className="text-xs text-slate-500">Max wait</dt>
                    <dd className="text-white">{u.max_queue_wait_seconds}s</dd>
                  </div>
                )}
              </dl>
              {u.owners.length > 0 && (
                <div className="mt-3 border-t border-white/10 pt-3">
                  <div className="text-xs uppercase tracking-wide text-slate-500">
                    Queued by owner
                  </div>
                  <ul className="mt-2 space-y-1">
                    {u.owners.map((o) => (
                      <li
                        key={`${o.owner_type}:${o.owner_id}`}
                        className="flex items-center justify-between gap-2 text-sm"
                      >
                        <span className="text-slate-300 truncate">
                          <span className="text-slate-500 text-xs uppercase mr-1">
                            {o.owner_type}
                          </span>
                          {o.owner_name ?? `#${o.owner_id}`}
                        </span>
                        <span className="text-slate-400 whitespace-nowrap">
                          {o.queued} queued · pos #{o.min_position} · waiting{" "}
                          {Math.ceil(o.max_wait_seconds)}s
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          ))
        )}
      </div>

      {/* Usage events table */}
      <h2 className="mt-8 text-sm font-medium text-white">Recent usage</h2>
      <div className="mt-3 overflow-x-auto rounded-xl border border-white/10">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-white/10 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">Time</th>
              <th className="px-4 py-3 font-medium">Owner</th>
              <th className="px-4 py-3 font-medium">Provider</th>
              <th className="px-4 py-3 font-medium text-right">Prompt</th>
              <th className="px-4 py-3 font-medium text-right">Completion</th>
              <th className="px-4 py-3 font-medium text-right">Total</th>
              <th className="px-4 py-3 font-medium">Source</th>
            </tr>
          </thead>
          <tbody>
            {events.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-6 text-center text-slate-500">
                  No usage recorded yet.
                </td>
              </tr>
            ) : (
              events.map((e) => (
                <tr key={e.id} className="border-b border-white/5 last:border-0">
                  <td className="px-4 py-3 text-slate-400 whitespace-nowrap">
                    {formatDate(e.created_at)}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    <span className="text-slate-500 text-xs uppercase mr-1">
                      {e.owner_type}
                    </span>
                    #{e.owner_id}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {providerName(e.upstream_server_id)}
                  </td>
                  <td className="px-4 py-3 text-right text-slate-300">
                    {formatNumber(e.prompt_tokens)}
                  </td>
                  <td className="px-4 py-3 text-right text-slate-300">
                    {formatNumber(e.completion_tokens)}
                  </td>
                  <td className="px-4 py-3 text-right text-white font-medium">
                    {formatNumber(e.total_tokens)}
                  </td>
                  <td className="px-4 py-3">
                    {e.estimated ? (
                      <span className="text-amber-400 text-xs">Estimated</span>
                    ) : (
                      <span className="text-emerald-400 text-xs">Reported</span>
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
