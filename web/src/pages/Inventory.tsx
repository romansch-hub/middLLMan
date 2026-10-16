import { useEffect, useState } from "react";
import EnterpriseGate from "../components/EnterpriseGate";
import { useLicense } from "../lib/license";
import {
  getInventory,
  getInventoryShadow,
  type InventoryResponse,
  type InventoryShadow,
} from "../lib/enterprise";

const ghostButtonClass =
  "rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white disabled:opacity-60";

function formatNumber(n: number): string {
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(1)}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

function formatDate(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function riskBadge(score: number | null) {
  if (score == null) return <span className="text-slate-500">—</span>;
  const cls =
    score >= 70
      ? "bg-red-500/15 text-red-300"
      : score >= 40
        ? "bg-amber-500/15 text-amber-300"
        : "bg-emerald-500/15 text-emerald-300";
  return <span className={`rounded-full px-2 py-0.5 text-xs ${cls}`}>{score}</span>;
}

function StatCard({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-xl border border-white/10 bg-white/[0.03] p-4">
      <div className="text-xs uppercase tracking-wider text-slate-500">
        {label}
      </div>
      <div className="mt-1 text-xl font-semibold text-white">{value}</div>
    </div>
  );
}

function ShadowTables({ shadow }: { shadow: InventoryShadow }) {
  const violationCols = 6;
  return (
    <div className="mt-4 space-y-6">
      <div>
        <h3 className="text-sm font-medium text-white">
          Model-allowlist violations (shadow)
        </h3>
        <p className="mt-1 text-xs text-slate-500">
          Requests that would be blocked by a model allowlist — logged, not
          enforced.
        </p>
        <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-white/10 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">When</th>
                <th className="px-4 py-3 font-medium">Owner</th>
                <th className="px-4 py-3 font-medium">Key</th>
                <th className="px-4 py-3 font-medium">Model</th>
                <th className="px-4 py-3 font-medium">Path</th>
                <th className="px-4 py-3 font-medium">Matched rules</th>
              </tr>
            </thead>
            <tbody>
              {shadow.allowlist_violations.length === 0 ? (
                <tr>
                  <td
                    colSpan={violationCols}
                    className="px-4 py-6 text-center text-slate-500"
                  >
                    None.
                  </td>
                </tr>
              ) : (
                shadow.allowlist_violations.map((v) => (
                  <tr
                    key={v.id}
                    className="border-b border-white/5 last:border-0"
                  >
                    <td className="px-4 py-3 text-slate-400">
                      {formatDate(v.created_at)}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {v.owner_name || "—"}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {v.virtual_key_id ?? "—"}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {v.model ?? "—"}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-400">
                      {v.path}
                    </td>
                    <td className="px-4 py-3 text-slate-400">
                      {(v.matched_rules ?? []).join(", ") || "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div>
        <h3 className="text-sm font-medium text-white">
          Blocked attempts (shadow)
        </h3>
        <p className="mt-1 text-xs text-slate-500">
          Requests that would be blocked by guardrails — logged, not enforced.
        </p>
        <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-white/10 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">When</th>
                <th className="px-4 py-3 font-medium">Owner</th>
                <th className="px-4 py-3 font-medium">Key</th>
                <th className="px-4 py-3 font-medium">Model</th>
                <th className="px-4 py-3 font-medium">Path</th>
                <th className="px-4 py-3 font-medium">Matched rules</th>
              </tr>
            </thead>
            <tbody>
              {shadow.blocked_attempts.length === 0 ? (
                <tr>
                  <td
                    colSpan={violationCols}
                    className="px-4 py-6 text-center text-slate-500"
                  >
                    None.
                  </td>
                </tr>
              ) : (
                shadow.blocked_attempts.map((v) => (
                  <tr
                    key={v.id}
                    className="border-b border-white/5 last:border-0"
                  >
                    <td className="px-4 py-3 text-slate-400">
                      {formatDate(v.created_at)}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {v.owner_name || "—"}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {v.virtual_key_id ?? "—"}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {v.model ?? "—"}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-400">
                      {v.path}
                    </td>
                    <td className="px-4 py-3 text-slate-400">
                      {(v.matched_rules ?? []).join(", ") || "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div>
        <h3 className="text-sm font-medium text-white">First-seen models</h3>
        <p className="mt-1 text-xs text-slate-500">
          Models observed for the first time recently — candidates for the
          catalog allowlist.
        </p>
        <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-white/10 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Model</th>
                <th className="px-4 py-3 font-medium">First seen</th>
                <th className="px-4 py-3 font-medium">Requests</th>
                <th className="px-4 py-3 font-medium">Providers</th>
              </tr>
            </thead>
            <tbody>
              {shadow.first_seen_models.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                    None.
                  </td>
                </tr>
              ) : (
                shadow.first_seen_models.map((m) => (
                  <tr
                    key={m.model}
                    className="border-b border-white/5 last:border-0"
                  >
                    <td className="px-4 py-3 text-white">{m.model}</td>
                    <td className="px-4 py-3 text-slate-400">
                      {formatDate(m.first_seen)}
                    </td>
                    <td className="px-4 py-3 text-slate-300">{m.requests}</td>
                    <td className="px-4 py-3 text-slate-400">
                      {m.upstream_names.join(", ") || "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function InventoryContent() {
  const [data, setData] = useState<InventoryResponse | null>(null);
  const [shadow, setShadow] = useState<InventoryShadow | null>(null);
  const [showShadow, setShowShadow] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setError(null);
    try {
      const [inv, sh] = await Promise.all([
        getInventory(),
        getInventoryShadow(),
      ]);
      setData(inv);
      setShadow(sh);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load inventory.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  if (loading) {
    return <div className="text-sm text-slate-500">Loading…</div>;
  }

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Inventory
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Everything the gateway touches: providers, models, and owners with
            their usage.
          </p>
        </div>
        <button onClick={() => setShowShadow((v) => !v)} className={ghostButtonClass}>
          {showShadow ? "Hide shadow usage" : "Show shadow usage"}
        </button>
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {data && (
        <>
          <div className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7">
            <StatCard label="Providers" value={String(data.totals.upstreams)} />
            <StatCard label="Teams" value={String(data.totals.teams)} />
            <StatCard label="Users" value={String(data.totals.users)} />
            <StatCard label="Active keys" value={String(data.totals.active_keys)} />
            <StatCard label="Revoked keys" value={String(data.totals.revoked_keys)} />
            <StatCard label="Requests" value={formatNumber(data.totals.requests)} />
            <StatCard label="Tokens" value={formatNumber(data.totals.total_tokens)} />
          </div>

          <h2 className="mt-8 text-sm font-medium text-white">Providers</h2>
          <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/10 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Name</th>
                  <th className="px-4 py-3 font-medium">Base URL</th>
                  <th className="px-4 py-3 font-medium">Keys</th>
                  <th className="px-4 py-3 font-medium">Requests</th>
                  <th className="px-4 py-3 font-medium">Tokens</th>
                  <th className="px-4 py-3 font-medium">Risk</th>
                  <th className="px-4 py-3 font-medium">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {data.upstreams.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      className="px-4 py-6 text-center text-slate-500"
                    >
                      No providers yet.
                    </td>
                  </tr>
                ) : (
                  data.upstreams.map((u) => (
                    <tr
                      key={u.id}
                      className="border-b border-white/5 last:border-0"
                    >
                      <td className="px-4 py-3 text-white">
                        {u.name}
                        {u.quarantined && (
                          <span className="ml-1.5 rounded-full bg-red-500/15 px-2 py-0.5 text-xs text-red-300">
                            Quarantined
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-slate-300">{u.base_url}</td>
                      <td className="px-4 py-3 text-slate-300">{u.key_count}</td>
                      <td className="px-4 py-3 text-slate-300">
                        {formatNumber(u.requests)}
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {formatNumber(u.total_tokens)}
                      </td>
                      <td className="px-4 py-3">{riskBadge(u.risk_score)}</td>
                      <td className="px-4 py-3 text-slate-400">
                        {formatDate(u.last_seen)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <h2 className="mt-8 text-sm font-medium text-white">Models</h2>
          <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/10 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Model</th>
                  <th className="px-4 py-3 font-medium">Providers</th>
                  <th className="px-4 py-3 font-medium">Requests</th>
                  <th className="px-4 py-3 font-medium">Tokens</th>
                  <th className="px-4 py-3 font-medium">First seen</th>
                  <th className="px-4 py-3 font-medium">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {data.models.length === 0 ? (
                  <tr>
                    <td
                      colSpan={6}
                      className="px-4 py-6 text-center text-slate-500"
                    >
                      No model usage recorded yet.
                    </td>
                  </tr>
                ) : (
                  data.models.map((m) => (
                    <tr
                      key={m.model}
                      className="border-b border-white/5 last:border-0"
                    >
                      <td className="px-4 py-3 text-white">{m.model}</td>
                      <td className="px-4 py-3 text-slate-300">
                        {m.upstream_names.join(", ") || "—"}
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {formatNumber(m.requests)}
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {formatNumber(m.total_tokens)}
                      </td>
                      <td className="px-4 py-3 text-slate-400">
                        {formatDate(m.first_seen)}
                      </td>
                      <td className="px-4 py-3 text-slate-400">
                        {formatDate(m.last_seen)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <h2 className="mt-8 text-sm font-medium text-white">Owners</h2>
          <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/10 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Owner</th>
                  <th className="px-4 py-3 font-medium">Models</th>
                  <th className="px-4 py-3 font-medium">Requests</th>
                  <th className="px-4 py-3 font-medium">Tokens</th>
                  <th className="px-4 py-3 font-medium">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {data.owners.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      className="px-4 py-6 text-center text-slate-500"
                    >
                      No owner usage recorded yet.
                    </td>
                  </tr>
                ) : (
                  data.owners.map((o) => (
                    <tr
                      key={`${o.owner_type}:${o.owner_id}`}
                      className="border-b border-white/5 last:border-0"
                    >
                      <td className="px-4 py-3 text-white">
                        <span className="mr-1.5 text-xs uppercase text-slate-500">
                          {o.owner_type}
                        </span>
                        {o.owner_name}
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {o.models.length > 0 ? (
                          <span
                            title={o.models.join(", ")}
                            className="text-indigo-300"
                          >
                            {o.models.length} model
                            {o.models.length === 1 ? "" : "s"}
                          </span>
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {formatNumber(o.requests)}
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {formatNumber(o.total_tokens)}
                      </td>
                      <td className="px-4 py-3 text-slate-400">
                        {formatDate(o.last_seen)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {showShadow && shadow && <ShadowTables shadow={shadow} />}
        </>
      )}
    </div>
  );
}

export default function Inventory() {
  const { hasFeature } = useLicense();
  return (
    <EnterpriseGate feature="inventory" title="Inventory">
      {hasFeature("inventory") ? <InventoryContent /> : null}
    </EnterpriseGate>
  );
}
