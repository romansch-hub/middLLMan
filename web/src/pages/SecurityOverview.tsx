import { useEffect, useState, type ReactElement } from "react";
import {
  getAuditSummary,
  listProviders,
  updateProvider,
  type AuditSummary,
  type Provider,
} from "../lib/admin";
import VerdictBadge from "../components/VerdictBadge";

const ghostButtonClass =
  "rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white disabled:opacity-60";
const dangerButtonClass =
  "rounded-md border border-red-500/30 px-3 py-1.5 text-sm text-red-300 hover:bg-red-500/10 disabled:opacity-60";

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

export default function SecurityOverview() {
  const [summary, setSummary] = useState<AuditSummary | null>(null);
  const [providers, setProviders] = useState<Provider[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setError(null);
    try {
      const [s, p] = await Promise.all([getAuditSummary(), listProviders()]);
      setSummary(s);
      setProviders(p);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load security data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const toggleQuarantine = async (p: Provider) => {
    setError(null);
    try {
      await updateProvider(p.id, { quarantined: !p.quarantined });
      await load();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to update quarantine.",
      );
    }
  };

  if (loading) {
    return <div className="text-sm text-slate-500">Loading…</div>;
  }

  const byVerdict = summary?.by_verdict ?? {};
  const cards: { label: string; value: number; verdict?: string }[] = [
    { label: "Total events", value: summary?.total ?? 0 },
    { label: "Allowed", value: byVerdict.allowed ?? 0, verdict: "allowed" },
    { label: "Warned", value: byVerdict.warned ?? 0, verdict: "warned" },
    { label: "Masked", value: byVerdict.masked ?? 0, verdict: "masked" },
    { label: "Blocked", value: byVerdict.blocked ?? 0, verdict: "blocked" },
  ];

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Security overview
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Guardrail verdicts for the last 24 hours, the most-triggered
            rules, and provider risk posture.
          </p>
        </div>
        <button onClick={load} className={ghostButtonClass}>
          Refresh
        </button>
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="mt-6 grid gap-4 sm:grid-cols-5">
        {cards.map((c) => (
          <div
            key={c.label}
            className="rounded-xl border border-white/10 bg-white/[0.03] p-5"
          >
            <div className="text-xs uppercase tracking-wide text-slate-500">
              {c.label}
            </div>
            <div className="mt-1 flex items-center gap-2 text-2xl font-semibold text-white">
              {c.value}
              {c.verdict && <VerdictBadge verdict={c.verdict} />}
            </div>
          </div>
        ))}
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-white/10 bg-white/[0.03] p-5">
          <h2 className="text-sm font-medium text-white">Top rules</h2>
          {(summary?.top_rules ?? []).length === 0 ? (
            <p className="mt-3 text-sm text-slate-500">
              No rule matches in this window.
            </p>
          ) : (
            <ul className="mt-3 space-y-2">
              {(summary?.top_rules ?? []).map((r) => (
                <li
                  key={r.rule}
                  className="flex items-center justify-between text-sm"
                >
                  <code className="truncate text-slate-300">{r.rule}</code>
                  <span className="ml-3 shrink-0 text-slate-500">
                    {r.count}×
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div className="rounded-xl border border-white/10 bg-white/[0.03] p-5">
          <h2 className="text-sm font-medium text-white">Top owners</h2>
          {(summary?.top_owners ?? []).length === 0 ? (
            <p className="mt-3 text-sm text-slate-500">
              No traffic in this window.
            </p>
          ) : (
            <ul className="mt-3 space-y-2">
              {(summary?.top_owners ?? []).map((o) => (
                <li
                  key={`${o.owner_type}-${o.owner_id}`}
                  className="flex items-center justify-between text-sm"
                >
                  <span className="truncate text-slate-300">
                    <span className="mr-1.5 text-xs uppercase text-slate-500">
                      {o.owner_type}
                    </span>
                    {o.owner_name || `#${o.owner_id}`}
                  </span>
                  <span className="ml-3 shrink-0 text-slate-500">
                    {o.count}×
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      <h2 className="mt-8 text-sm font-medium text-white">Provider risk</h2>
      <div className="mt-3 overflow-x-auto rounded-xl border border-white/10">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-white/10 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">Provider</th>
              <th className="px-4 py-3 font-medium">Risk score</th>
              <th className="px-4 py-3 font-medium">Notes</th>
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {providers.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No provider servers yet.
                </td>
              </tr>
            ) : (
              providers.map((p) => (
                <tr key={p.id} className="border-b border-white/5 last:border-0">
                  <td className="px-4 py-3 text-white">{p.name}</td>
                  <td className="px-4 py-3">{riskBadge(p.risk_score)}</td>
                  <td className="max-w-56 truncate px-4 py-3 text-slate-400">
                    {p.risk_notes ?? "—"}
                  </td>
                  <td className="px-4 py-3">
                    {p.quarantined ? (
                      <span className="rounded-full bg-red-500/15 px-2 py-0.5 text-xs text-red-300">
                        Quarantined
                      </span>
                    ) : (
                      <span className="text-emerald-400">Active</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => toggleQuarantine(p)}
                      className={
                        p.quarantined ? ghostButtonClass : dangerButtonClass
                      }
                    >
                      {p.quarantined ? "Unquarantine" : "Quarantine"}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <p className="mt-3 text-xs text-slate-500">
        A quarantined provider rejects all proxied traffic with 503. Risk
        scores and notes are set on the Providers page.
      </p>
    </div>
  );
}
