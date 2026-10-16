import { useEffect, useState } from "react";
import {
  auditExportURL,
  listAudit,
  type AuditEvent,
} from "../lib/admin";
import VerdictBadge from "../components/VerdictBadge";

const inputClass =
  "mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none";
const buttonClass =
  "rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60";
const ghostButtonClass =
  "rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white disabled:opacity-60";

const PAGE_SIZE = 50;

function formatDateTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

export default function SecurityAudit() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Filters.
  const [verdict, setVerdict] = useState("");
  const [ownerType, setOwnerType] = useState("");
  const [ownerID, setOwnerID] = useState("");
  const [rule, setRule] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");

  type Filters = {
    verdict: string;
    ownerType: string;
    ownerID: string;
    rule: string;
    from: string;
    to: string;
  };

  const currentFilters = (): Filters => ({
    verdict,
    ownerType,
    ownerID,
    rule,
    from,
    to,
  });

  const load = async (newOffset: number, filters: Filters = currentFilters()) => {
    setError(null);
    setLoading(true);
    try {
      const q: Parameters<typeof listAudit>[0] = {
        limit: PAGE_SIZE,
        offset: newOffset,
      };
      if (filters.verdict) q.verdict = filters.verdict;
      if (filters.ownerType) q.owner_type = filters.ownerType;
      if (filters.ownerID.trim() !== "") q.owner_id = Number(filters.ownerID);
      if (filters.rule.trim() !== "") q.rule = filters.rule.trim();
      if (filters.from) q.from = filters.from;
      if (filters.to) q.to = filters.to;
      const res = await listAudit(q);
      setEvents(res.events);
      setTotal(res.total);
      setOffset(newOffset);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load audit log.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load(0);
  }, []);

  const onApplyFilters = () => {
    load(0);
  };

  const onResetFilters = () => {
    setVerdict("");
    setOwnerType("");
    setOwnerID("");
    setRule("");
    setFrom("");
    setTo("");
    load(0, {
      verdict: "",
      ownerType: "",
      ownerID: "",
      rule: "",
      from: "",
      to: "",
    });
  };

  const page = Math.floor(offset / PAGE_SIZE) + 1;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Audit log
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            One event per authenticated request: the guardrail verdict, matched
            rules, owner, and token usage.
          </p>
        </div>
        <div className="flex gap-2">
          <button onClick={() => load(offset)} className={ghostButtonClass}>
            Refresh
          </button>
          <a
            href={auditExportURL({
              verdict: verdict || undefined,
              owner_type: ownerType || undefined,
              owner_id: ownerID.trim() ? Number(ownerID) : undefined,
              rule: rule.trim() || undefined,
              from: from || undefined,
              to: to || undefined,
            })}
            className={ghostButtonClass}
          >
            Export CSV
          </a>
        </div>
      </div>

      <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-4">
        <div className="grid gap-4 sm:grid-cols-3 lg:grid-cols-6">
          <label className="block text-sm text-slate-400">
            Verdict
            <select
              value={verdict}
              onChange={(e) => setVerdict(e.target.value)}
              className={inputClass}
            >
              <option value="">All</option>
              <option value="allowed">Allowed</option>
              <option value="warned">Warned</option>
              <option value="masked">Masked</option>
              <option value="blocked">Blocked</option>
            </select>
          </label>
          <label className="block text-sm text-slate-400">
            Owner type
            <select
              value={ownerType}
              onChange={(e) => setOwnerType(e.target.value)}
              className={inputClass}
            >
              <option value="">All</option>
              <option value="team">Team</option>
              <option value="user">User</option>
            </select>
          </label>
          <label className="block text-sm text-slate-400">
            Owner ID
            <input
              type="number"
              min={1}
              placeholder="any"
              value={ownerID}
              onChange={(e) => setOwnerID(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="block text-sm text-slate-400">
            Rule
            <input
              type="text"
              placeholder="e.g. email"
              value={rule}
              onChange={(e) => setRule(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="block text-sm text-slate-400">
            From
            <input
              type="date"
              value={from}
              onChange={(e) => setFrom(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="block text-sm text-slate-400">
            To
            <input
              type="date"
              value={to}
              onChange={(e) => setTo(e.target.value)}
              className={inputClass}
            />
          </label>
        </div>
        <div className="mt-4 flex gap-3">
          <button onClick={onApplyFilters} className={buttonClass}>
            Apply filters
          </button>
          <button onClick={onResetFilters} className={ghostButtonClass}>
            Reset
          </button>
        </div>
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="mt-6 overflow-x-auto rounded-xl border border-white/10">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-white/10 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">Time</th>
              <th className="px-4 py-3 font-medium">Verdict</th>
              <th className="px-4 py-3 font-medium">Owner</th>
              <th className="px-4 py-3 font-medium">Provider</th>
              <th className="px-4 py-3 font-medium">Matched rules</th>
              <th className="px-4 py-3 font-medium">Path</th>
              <th className="px-4 py-3 font-medium text-right">Tokens</th>
              <th className="px-4 py-3 font-medium text-right">Latency</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={8} className="px-4 py-6 text-center text-slate-500">
                  Loading…
                </td>
              </tr>
            ) : events.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-4 py-6 text-center text-slate-500">
                  No audit events match the filters.
                </td>
              </tr>
            ) : (
              events.map((e) => (
                <tr key={e.id} className="border-b border-white/5 last:border-0">
                  <td className="whitespace-nowrap px-4 py-3 text-slate-400">
                    {formatDateTime(e.created_at)}
                  </td>
                  <td className="px-4 py-3">
                    <VerdictBadge verdict={e.verdict} />
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {e.owner_type ? (
                      <>
                        <span className="mr-1.5 text-xs uppercase text-slate-500">
                          {e.owner_type}
                        </span>
                        {e.owner_name ?? `#${e.owner_id}`}
                      </>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {e.upstream_name ?? (e.upstream_server_id != null ? `#${e.upstream_server_id}` : "—")}
                  </td>
                  <td className="max-w-56 truncate px-4 py-3">
                    {e.matched_rules.length > 0 ? (
                      <code className="text-xs text-slate-400">
                        {e.matched_rules.join(", ")}
                      </code>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </td>
                  <td className="max-w-40 truncate px-4 py-3 text-slate-400">
                    {e.method} {e.path}
                  </td>
                  <td className="px-4 py-3 text-right text-slate-300">
                    {e.prompt_tokens != null || e.completion_tokens != null
                      ? `${e.prompt_tokens ?? 0}+${e.completion_tokens ?? 0}`
                      : "—"}
                  </td>
                  <td className="px-4 py-3 text-right text-slate-400">
                    {e.latency_ms != null ? `${e.latency_ms}ms` : "—"}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="mt-4 flex items-center justify-between text-sm text-slate-400">
        <span>
          {total} event{total === 1 ? "" : "s"} — page {page} of {pages}
        </span>
        <div className="flex gap-2">
          <button
            onClick={() => load(Math.max(0, offset - PAGE_SIZE))}
            disabled={offset === 0 || loading}
            className={ghostButtonClass}
          >
            Previous
          </button>
          <button
            onClick={() => load(offset + PAGE_SIZE)}
            disabled={offset + PAGE_SIZE >= total || loading}
            className={ghostButtonClass}
          >
            Next
          </button>
        </div>
      </div>
      <p className="mt-2 text-xs text-slate-500">
        Export downloads the same filters as CSV (capped at 100k rows).
      </p>
    </div>
  );
}
