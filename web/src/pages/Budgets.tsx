import { useEffect, useState, type FormEvent } from "react";
import EnterpriseField from "../components/EnterpriseField";
import {
  createBudget,
  deleteBudget,
  listBudgets,
  listKeys,
  listTeams,
  listUsers,
  type AdminUser,
  type Budget,
  type Team,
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

function formatNumber(n: number): string {
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(1)}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString();
}

function ratioColor(ratio: number): string {
  if (ratio >= 1) return "bg-red-500";
  if (ratio >= 0.8) return "bg-amber-500";
  if (ratio >= 0.5) return "bg-yellow-500";
  return "bg-emerald-500";
}

export default function Budgets() {
  const [budgets, setBudgets] = useState<Budget[]>([]);
  const [teams, setTeams] = useState<Team[]>([]);
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [keys, setKeys] = useState<VirtualKey[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showForm, setShowForm] = useState(false);
  const [ownerType, setOwnerType] = useState<"team" | "user" | "key">("team");
  const [ownerID, setOwnerID] = useState("");
  const [tokensLimit, setTokensLimit] = useState("");
  const [period, setPeriod] = useState<"monthly" | "daily">("monthly");
  const [hardCap, setHardCap] = useState("");
  const [priorityMultiplier, setPriorityMultiplier] = useState("1");
  // v2.5 E1 reserved minimum share (enterprise, inline-gated). Empty means
  // "not set" and is never sent — the backend 402s on it without a license.
  const [reservedShare, setReservedShare] = useState("");
  const [shadow, setShadow] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const load = async () => {
    setError(null);
    try {
      const [b, t, u, k] = await Promise.all([
        listBudgets(),
        listTeams(),
        listUsers(),
        listKeys(),
      ]);
      setBudgets(b);
      setTeams(t);
      setUsers(u);
      setKeys(k);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load budgets.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const resetForm = () => {
    setShowForm(false);
    setOwnerType("team");
    setOwnerID("");
    setTokensLimit("");
    setPeriod("monthly");
    setHardCap("");
    setPriorityMultiplier("1");
    setReservedShare("");
    setShadow(false);
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const input: {
        owner_type: "team" | "user" | "key";
        owner_id: number;
        tokens_limit: number;
        period: "monthly" | "daily";
        hard_cap_tokens?: number;
        priority_multiplier?: number;
        reserved_share?: number;
        shadow?: boolean;
      } = {
        owner_type: ownerType,
        owner_id: Number(ownerID),
        tokens_limit: Number(tokensLimit),
        period,
      };
      if (hardCap !== "") input.hard_cap_tokens = Number(hardCap);
      const mult = Number(priorityMultiplier);
      if (!Number.isNaN(mult)) input.priority_multiplier = mult;
      if (reservedShare !== "") input.reserved_share = Number(reservedShare);
      if (shadow) input.shadow = true;
      await createBudget(input);
      resetForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create budget.");
    } finally {
      setSubmitting(false);
    }
  };

  const onDelete = async (b: Budget) => {
    if (
      !window.confirm(
        `Delete the ${b.period} budget for ${b.owner_name ?? `${b.owner_type} #${b.owner_id}`}?`,
      )
    ) {
      return;
    }
    setError(null);
    try {
      await deleteBudget(b.owner_type, b.owner_id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete budget.");
    }
  };

  const ownerOptions: { id: number; label: string }[] =
    ownerType === "team"
      ? teams.map((t) => ({ id: t.id, label: t.name }))
      : ownerType === "key"
        ? keys
            .filter((k) => !k.revoked_at)
            .map((k) => ({ id: k.id, label: k.label }))
        : users.map((u) => ({ id: u.id, label: u.email }));
  const ownerTypeLabel =
    ownerType === "team" ? "Team" : ownerType === "key" ? "Key" : "User";

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Token budgets
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Per-team or per-user token limits with SLURM-style fair-share
            priority. Over-budget owners are deprioritized, never locked out
            (unless a hard cap is set).
          </p>
        </div>
        {!showForm && (
          <button
            onClick={() => {
              setShowForm(true);
              setError(null);
            }}
            className={buttonClass}
          >
            Add budget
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
          <h2 className="text-sm font-medium text-white">New budget</h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-3">
            <label className="block text-sm text-slate-400">
              Owner type
              <select
                value={ownerType}
                onChange={(e) => {
                  setOwnerType(e.target.value as "team" | "user" | "key");
                  setOwnerID("");
                }}
                className={inputClass}
              >
                <option value="team">Team</option>
                <option value="user">User</option>
                <option value="key">Virtual key</option>
              </select>
            </label>
            <label className="block text-sm text-slate-400">
              {ownerTypeLabel}
              <select
                required
                value={ownerID}
                onChange={(e) => setOwnerID(e.target.value)}
                className={inputClass}
              >
                <option value="">
                  Select {ownerTypeLabel.toLowerCase()}…
                </option>
                {ownerOptions.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-sm text-slate-400">
              Token limit
              <input
                type="number"
                required
                min={0}
                placeholder="10000000 (0 = unlimited)"
                value={tokensLimit}
                onChange={(e) => setTokensLimit(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Period
              <select
                value={period}
                onChange={(e) => setPeriod(e.target.value as "monthly" | "daily")}
                className={inputClass}
              >
                <option value="monthly">Monthly</option>
                <option value="daily">Daily</option>
              </select>
            </label>
            <label className="block text-sm text-slate-400">
              Hard cap (optional)
              <input
                type="number"
                min={1}
                placeholder="No hard cap"
                value={hardCap}
                onChange={(e) => setHardCap(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Priority multiplier
              <input
                type="number"
                step="0.1"
                min={0}
                placeholder="1.0"
                value={priorityMultiplier}
                onChange={(e) => setPriorityMultiplier(e.target.value)}
                className={inputClass}
              />
            </label>
            <EnterpriseField feature="qos_reservations">
              <label className="block text-sm text-slate-400">
                Reserved share (0–1, optional)
                <input
                  type="number"
                  step="0.05"
                  min={0}
                  max={1}
                  placeholder="0.2 = 20% floor"
                  value={reservedShare}
                  onChange={(e) => setReservedShare(e.target.value)}
                  className={inputClass}
                />
              </label>
            </EnterpriseField>
          </div>
          <label className="mt-4 flex items-center gap-2 text-sm text-slate-400">
            <input
              type="checkbox"
              checked={shadow}
              onChange={(e) => setShadow(e.target.checked)}
              className="rounded border-white/10 bg-[#0f1115]"
            />
            Shadow mode — would-be hard-cap rejections are logged, requests are
            allowed
          </label>
          <p className="mt-3 text-xs text-slate-500">
            Hard cap: when consumption reaches the cap, requests are rejected
            with 429 until the period resets. Priority multiplier scales the
            owner's fair-share weight (&gt;1 = higher priority). Token limit 0 =
            unlimited: the budget carries only the priority multiplier. A
            key's budget wins over its team's. Reserved share (enterprise)
            adds a guaranteed floor to the owner's queue weight.
          </p>
          <div className="mt-6 flex gap-3">
            <button type="submit" disabled={submitting} className={buttonClass}>
              {submitting ? "Saving…" : "Save budget"}
            </button>
            <button type="button" onClick={resetForm} className={ghostButtonClass}>
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="mt-6 overflow-x-auto rounded-xl border border-white/10">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-white/10 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">Owner</th>
              <th className="px-4 py-3 font-medium">Limit</th>
              <th className="px-4 py-3 font-medium">Period</th>
              <th className="px-4 py-3 font-medium">Hard cap</th>
              <th className="px-4 py-3 font-medium">Priority</th>
              <th className="px-4 py-3 font-medium">Mode</th>
              <th className="px-4 py-3 font-medium w-48">Consumption</th>
              <th className="px-4 py-3 font-medium">Weight</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={9} className="px-4 py-6 text-center text-slate-500">
                  Loading…
                </td>
              </tr>
            ) : budgets.length === 0 ? (
              <tr>
                <td colSpan={9} className="px-4 py-6 text-center text-slate-500">
                  No budgets yet. Owners without a budget get full priority.
                </td>
              </tr>
            ) : (
              budgets.map((b) => {
                const ratio = b.usage_ratio ?? 0;
                const pct = Math.min(100, ratio * 100);
                return (
                  <tr key={b.id} className="border-b border-white/5 last:border-0">
                    <td className="px-4 py-3 text-white">
                      <span className="text-slate-500 text-xs uppercase mr-1.5">
                        {b.owner_type}
                      </span>
                      {b.owner_name ?? `#${b.owner_id}`}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {b.tokens_limit === 0
                        ? "Unlimited"
                        : formatNumber(b.tokens_limit)}
                    </td>
                    <td className="px-4 py-3 text-slate-300 capitalize">
                      {b.period}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {b.hard_cap_tokens ? formatNumber(b.hard_cap_tokens) : "—"}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {b.priority_multiplier.toFixed(1)}×
                      {b.reserved_share > 0 && (
                        <span className="ml-1.5 text-indigo-300">
                          +{b.reserved_share.toFixed(2)} reserved
                        </span>
                      )}
                      {b.priority_tier && (
                        <span className="ml-1.5 rounded-full bg-indigo-500/15 px-2 py-0.5 text-xs capitalize text-indigo-300">
                          {b.priority_tier}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      {b.shadow ? (
                        <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-xs text-amber-300">
                          Shadow
                        </span>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      {b.tokens_limit === 0 ? (
                        <span className="text-xs text-slate-400">
                          {formatNumber(b.consumed ?? 0)} (unlimited)
                        </span>
                      ) : (
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 w-24 overflow-hidden rounded-full bg-white/10">
                            <div
                              className={`h-full ${ratioColor(ratio)}`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                          <span className="text-xs text-slate-400">
                            {formatNumber(b.consumed ?? 0)} /{" "}
                            {formatNumber(b.tokens_limit)} ({pct.toFixed(0)}%)
                          </span>
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {(b.current_weight ?? 1).toFixed(2)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={() => onDelete(b)}
                        className={dangerButtonClass}
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
