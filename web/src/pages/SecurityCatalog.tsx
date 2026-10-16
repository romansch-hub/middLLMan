import { useEffect, useState, type ReactElement } from "react";
import { getModelCatalog, type ModelCatalog } from "../lib/admin";

const ghostButtonClass =
  "rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white disabled:opacity-60";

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

export default function SecurityCatalog() {
  const [catalog, setCatalog] = useState<ModelCatalog | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setError(null);
    setLoading(true);
    try {
      setCatalog(await getModelCatalog());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load catalog.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Model catalog
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Models each provider serves (fetched live from{" "}
            <code>/v1/models</code>) merged with models observed in proxied
            traffic. Use it to build key and team model allowlists.
          </p>
        </div>
        <button onClick={load} disabled={loading} className={ghostButtonClass}>
          Refresh
        </button>
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {loading && !catalog ? (
        <div className="mt-6 text-sm text-slate-500">Loading…</div>
      ) : !catalog || catalog.upstreams.length === 0 ? (
        <div className="mt-6 rounded-xl border border-white/10 px-4 py-6 text-center text-sm text-slate-500">
          No provider servers yet.
        </div>
      ) : (
        <div className="mt-6 space-y-4">
          {catalog.upstreams.map((u) => (
            <div
              key={u.id}
              className="rounded-xl border border-white/10 bg-white/[0.03] p-5"
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <h2 className="text-sm font-medium text-white">{u.name}</h2>
                  {riskBadge(u.risk_score)}
                  {u.quarantined && (
                    <span className="rounded-full bg-red-500/15 px-2 py-0.5 text-xs text-red-300">
                      Quarantined
                    </span>
                  )}
                </div>
                <span className="text-xs text-slate-500">
                  {u.live_fetch
                    ? "live fetch ok"
                    : u.fetch_error
                      ? `live fetch failed: ${u.fetch_error}`
                      : "live fetch skipped"}
                </span>
              </div>
              {u.risk_notes && (
                <p className="mt-1 text-xs text-slate-500">{u.risk_notes}</p>
              )}
              {u.models.length === 0 ? (
                <p className="mt-3 text-sm text-slate-500">
                  No models reported or observed.
                </p>
              ) : (
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {u.models.map((m) => (
                    <span
                      key={m.id}
                      title={m.observed ? "Seen in proxied traffic" : "From /v1/models"}
                      className={`rounded-md border px-2 py-1 font-mono text-xs ${
                        m.observed
                          ? "border-indigo-500/30 bg-indigo-500/10 text-indigo-300"
                          : "border-white/10 bg-[#0f1115] text-slate-300"
                      }`}
                    >
                      {m.id}
                      {m.observed && (
                        <span className="ml-1.5 text-[10px] uppercase text-indigo-400">
                          observed
                        </span>
                      )}
                    </span>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
