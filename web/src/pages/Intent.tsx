import { useEffect, useState, type ReactElement } from "react";
import EnterpriseGate from "../components/EnterpriseGate";
import { useLicense } from "../lib/license";
import {
  listIntentAnomalies,
  listIntentBaselines,
  recomputeIntentBaselines,
  type AnomalyEvent,
  type IntentBaseline,
} from "../lib/enterprise";

const inputClass =
  "mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none";
const buttonClass =
  "rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60";

const ANOMALY_KINDS = ["volume", "model_drift", "time_anomaly", "exfiltration"];
const OWNER_TYPES = ["team", "user", "key"];

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function kindBadge(kind: string): ReactElement {
  const cls =
    kind === "exfiltration"
      ? "bg-red-500/15 text-red-300"
      : kind === "volume"
        ? "bg-amber-500/15 text-amber-300"
        : "bg-indigo-500/15 text-indigo-300";
  return (
    <span className={`rounded-full px-2 py-0.5 text-xs ${cls}`}>{kind}</span>
  );
}

function scoreColor(score: number): string {
  if (score >= 3) return "text-red-400";
  if (score >= 2) return "text-amber-400";
  return "text-slate-300";
}

function truncate(s: string, max: number): string {
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

function IntentContent() {
  const [baselines, setBaselines] = useState<IntentBaseline[]>([]);
  const [events, setEvents] = useState<AnomalyEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [kindFilter, setKindFilter] = useState("");
  const [ownerTypeFilter, setOwnerTypeFilter] = useState("");
  const [recomputing, setRecomputing] = useState(false);
  const [recomputed, setRecomputed] = useState<number | null>(null);

  const load = async () => {
    setError(null);
    try {
      const [b, a] = await Promise.all([
        listIntentBaselines(),
        listIntentAnomalies({
          kind: kindFilter || undefined,
          owner_type: ownerTypeFilter || undefined,
          limit: 50,
        }),
      ]);
      setBaselines(b);
      setEvents(a.events);
      setTotal(a.total);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load intent data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kindFilter, ownerTypeFilter]);

  const onRecompute = async () => {
    setError(null);
    setRecomputed(null);
    setRecomputing(true);
    try {
      const res = await recomputeIntentBaselines();
      setRecomputed(res.baselines);
      setBaselines(await listIntentBaselines());
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to recompute baselines.",
      );
    } finally {
      setRecomputing(false);
    }
  };

  if (loading) {
    return <div className="text-sm text-slate-500">Loading…</div>;
  }

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Intent detection
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Behavioral baselines per owner (volume, model mix, active hours) and
            the anomalies scored against them.
          </p>
        </div>
        <div className="flex items-center gap-3">
          {recomputed != null && (
            <span className="text-sm text-emerald-400">
              Recomputed {recomputed} baseline{recomputed === 1 ? "" : "s"}.
            </span>
          )}
          <button
            onClick={onRecompute}
            disabled={recomputing}
            className={buttonClass}
          >
            {recomputing ? "Recomputing…" : "Recompute baselines"}
          </button>
        </div>
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      <h2 className="mt-6 text-sm font-medium text-white">Baselines</h2>
      <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-white/10 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">Owner</th>
              <th className="px-4 py-3 font-medium">Models</th>
              <th className="px-4 py-3 font-medium">Prompt tokens (mean ± sd)</th>
              <th className="px-4 py-3 font-medium">Completion (mean ± sd)</th>
              <th className="px-4 py-3 font-medium">Req/hour</th>
              <th className="px-4 py-3 font-medium">Active hours (UTC)</th>
              <th className="px-4 py-3 font-medium">Samples</th>
              <th className="px-4 py-3 font-medium">Updated</th>
            </tr>
          </thead>
          <tbody>
            {baselines.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-4 py-6 text-center text-slate-500">
                  No baselines yet — they are computed from recorded usage.
                </td>
              </tr>
            ) : (
              baselines.map((b) => (
                <tr
                  key={`${b.owner_type}:${b.owner_id}`}
                  className="border-b border-white/5 last:border-0"
                >
                  <td className="px-4 py-3 text-white">
                    <span className="mr-1.5 text-xs uppercase text-slate-500">
                      {b.owner_type}
                    </span>
                    {b.owner_name ?? `#${b.owner_id}`}
                  </td>
                  <td
                    className="max-w-40 px-4 py-3 text-xs text-slate-400"
                    title={b.models.join(", ")}
                  >
                    {truncate(b.models.join(", ") || "—", 40)}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {b.prompt_mean != null
                      ? `${Math.round(b.prompt_mean)} ± ${Math.round(b.prompt_stddev ?? 0)}`
                      : "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {b.completion_mean != null
                      ? `${Math.round(b.completion_mean)} ± ${Math.round(b.completion_stddev ?? 0)}`
                      : "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {b.requests_per_hour != null
                      ? b.requests_per_hour.toFixed(1)
                      : "—"}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">
                    {b.active_hours.length > 0
                      ? b.active_hours.map((h) => `${h}:00`).join(" ")
                      : "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-300">{b.sample_size}</td>
                  <td className="px-4 py-3 text-slate-400">
                    {formatDate(b.updated_at)}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="mt-8 flex items-end justify-between gap-4">
        <div>
          <h2 className="text-sm font-medium text-white">Anomalies</h2>
          <p className="mt-1 text-sm text-slate-400">
            {total} event{total === 1 ? "" : "s"}. Scored inline on proxied
            requests; high scores also fire alert channels.
          </p>
        </div>
        <div className="flex items-end gap-3">
          <label className="block text-sm text-slate-400">
            Kind
            <select
              value={kindFilter}
              onChange={(e) => setKindFilter(e.target.value)}
              className={inputClass}
            >
              <option value="">All</option>
              {ANOMALY_KINDS.map((k) => (
                <option key={k} value={k}>
                  {k}
                </option>
              ))}
            </select>
          </label>
          <label className="block text-sm text-slate-400">
            Owner type
            <select
              value={ownerTypeFilter}
              onChange={(e) => setOwnerTypeFilter(e.target.value)}
              className={inputClass}
            >
              <option value="">All</option>
              {OWNER_TYPES.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </label>
        </div>
      </div>
      <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-white/10 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">When</th>
              <th className="px-4 py-3 font-medium">Owner</th>
              <th className="px-4 py-3 font-medium">Key</th>
              <th className="px-4 py-3 font-medium">Kind</th>
              <th className="px-4 py-3 font-medium">Score</th>
              <th className="px-4 py-3 font-medium">Detail</th>
            </tr>
          </thead>
          <tbody>
            {events.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  No anomalies recorded yet.
                </td>
              </tr>
            ) : (
              events.map((ev) => (
                <tr key={ev.id} className="border-b border-white/5 last:border-0">
                  <td className="px-4 py-3 text-slate-400">
                    {formatDate(ev.created_at)}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    <span className="mr-1.5 text-xs uppercase text-slate-500">
                      {ev.owner_type}
                    </span>
                    {ev.owner_name ?? `#${ev.owner_id}`}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {ev.virtual_key_id ?? "—"}
                  </td>
                  <td className="px-4 py-3">{kindBadge(ev.kind)}</td>
                  <td
                    className={`px-4 py-3 font-medium ${scoreColor(ev.score)}`}
                  >
                    {ev.score.toFixed(2)}
                  </td>
                  <td
                    className="max-w-xs px-4 py-3 font-mono text-xs text-slate-500"
                    title={JSON.stringify(ev.detail)}
                  >
                    {truncate(JSON.stringify(ev.detail), 100)}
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

export default function Intent() {
  const { hasFeature } = useLicense();
  return (
    <EnterpriseGate feature="intent" title="Intent detection">
      {hasFeature("intent") ? <IntentContent /> : null}
    </EnterpriseGate>
  );
}
