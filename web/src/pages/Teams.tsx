import { useEffect, useState, type FormEvent } from "react";
import EnterpriseField from "../components/EnterpriseField";
import {
  createTeam,
  deleteTeam,
  listTeams,
  parseModelList,
  updateTeam,
  type Team,
} from "../lib/admin";
import {
  createPriorityTier,
  deletePriorityTier,
  listPriorityTiers,
  listTierAudit,
  type PriorityTier,
  type TierAuditEntry,
} from "../lib/enterprise";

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

export default function Teams() {
  const [teams, setTeams] = useState<Team[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // v2.5 E3 custom tier management (enterprise, inline-gated below).
  const [customTiers, setCustomTiers] = useState<PriorityTier[]>([]);
  const [tierAudit, setTierAudit] = useState<TierAuditEntry[]>([]);
  const [tierName, setTierName] = useState("");
  const [tierMultiplier, setTierMultiplier] = useState("1");
  const [tierReservedSlots, setTierReservedSlots] = useState("0");
  const [tierSubmitting, setTierSubmitting] = useState(false);

  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<Team | null>(null);
  const [name, setName] = useState("");
  const [rpmLimit, setRpmLimit] = useState("");
  const [tpmLimit, setTpmLimit] = useState("");
  const [maxParallel, setMaxParallel] = useState("");
  const [rateShadow, setRateShadow] = useState(false);
  const [priorityTier, setPriorityTier] = useState("normal");
  const [allowedModels, setAllowedModels] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const load = async () => {
    setError(null);
    try {
      setTeams(await listTeams());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load teams.");
    } finally {
      setLoading(false);
    }
    // Both 402 without the tier_management license — the section is dimmed.
    try {
      setCustomTiers(await listPriorityTiers());
      setTierAudit(await listTierAudit());
    } catch {
      setCustomTiers([]);
      setTierAudit([]);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const resetForm = () => {
    setShowForm(false);
    setEditing(null);
    setName("");
    setRpmLimit("");
    setTpmLimit("");
    setMaxParallel("");
    setRateShadow(false);
    setPriorityTier("normal");
    setAllowedModels("");
  };

  const startEdit = (t: Team) => {
    setEditing(t);
    setShowForm(true);
    setName(t.name);
    setRpmLimit(t.rpm_limit != null ? String(t.rpm_limit) : "");
    setTpmLimit(t.tpm_limit != null ? String(t.tpm_limit) : "");
    setMaxParallel(
      t.max_parallel_requests != null ? String(t.max_parallel_requests) : "",
    );
    setRateShadow(t.rate_limit_shadow);
    setAllowedModels((t.model_allowlist ?? []).join(", "));
    // The server reports the built-in tier name; a custom multiplier (set
    // via the Budgets page) reports "" — keep it selected so saving does
    // not silently reset it.
    setPriorityTier(t.priority_tier || "custom");
    setError(null);
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const input: {
        name: string;
        rpm_limit?: number;
        tpm_limit?: number;
        max_parallel_requests?: number;
        rate_limit_shadow?: boolean;
        priority_tier?: string;
        model_allowlist?: string[];
      } = { name };
      if (rpmLimit.trim() !== "") input.rpm_limit = Number(rpmLimit);
      if (tpmLimit.trim() !== "") input.tpm_limit = Number(tpmLimit);
      if (maxParallel.trim() !== "")
        input.max_parallel_requests = Number(maxParallel);
      if (rateShadow) input.rate_limit_shadow = true;
      if (priorityTier !== "custom") input.priority_tier = priorityTier;
      // Team update is a full replace: always send the parsed allowlist
      // (empty clears it back to all models).
      input.model_allowlist = parseModelList(allowedModels);
      if (editing) {
        await updateTeam(editing.id, input);
      } else {
        await createTeam(input);
      }
      resetForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save team.");
    } finally {
      setSubmitting(false);
    }
  };

  const onDelete = async (t: Team) => {
    if (
      !window.confirm(
        `Delete team "${t.name}"? Members keep their accounts, but the team's virtual keys are revoked.`,
      )
    ) {
      return;
    }
    setError(null);
    try {
      await deleteTeam(t.id);
      if (editing?.id === t.id) resetForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete team.");
    }
  };

  const onCreateTier = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setTierSubmitting(true);
    try {
      await createPriorityTier({
        name: tierName.trim(),
        multiplier: Number(tierMultiplier) || 1,
        reserved_slots: Number(tierReservedSlots) || 0,
      });
      setTierName("");
      setTierMultiplier("1");
      setTierReservedSlots("0");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create tier.");
    } finally {
      setTierSubmitting(false);
    }
  };

  const onDeleteTier = async (t: PriorityTier) => {
    if (
      !window.confirm(
        `Delete tier "${t.name}"? Teams assigned to it keep their current multiplier.`,
      )
    ) {
      return;
    }
    setError(null);
    try {
      await deletePriorityTier(t.id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete tier.");
    }
  };

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Teams
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Group users and share virtual keys between them.
          </p>
        </div>
        {!showForm && (
          <button onClick={() => { setEditing(null); setShowForm(true); setError(null); }} className={buttonClass}>
            Add team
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
            {editing ? `Edit team "${editing.name}"` : "New team"}
          </h2>
          <label className="mt-4 block text-sm text-slate-400">
            Name
            <input
              type="text"
              required
              placeholder="research"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className={inputClass}
            />
          </label>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <label className="block text-sm text-slate-400">
              Priority tier
              <select
                value={priorityTier}
                onChange={(e) => setPriorityTier(e.target.value)}
                className={inputClass}
              >
                <option value="critical">Critical (×10)</option>
                <option value="high">High (×2)</option>
                <option value="normal">Normal (×1)</option>
                <option value="low">Low (×0.5)</option>
                {customTiers.map((t) => (
                  <option key={t.id} value={t.name}>
                    {t.name} (×{t.multiplier})
                    {t.reserved_slots > 0 ? ` · ${t.reserved_slots} reserved` : ""}
                  </option>
                ))}
                {editing &&
                  editing.priority_tier === "" &&
                  editing.priority_multiplier !== 1 && (
                    <option value="custom" disabled>
                      Custom (×{editing.priority_multiplier}) — set on Budgets
                    </option>
                  )}
              </select>
            </label>
            <label className="block text-sm text-slate-400">
              Max parallel requests (optional)
              <input
                type="number"
                min={0}
                placeholder="unlimited"
                value={maxParallel}
                onChange={(e) => setMaxParallel(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              RPM limit (optional)
              <input
                type="number"
                min={0}
                placeholder="unlimited"
                value={rpmLimit}
                onChange={(e) => setRpmLimit(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              TPM limit (optional)
              <input
                type="number"
                min={0}
                placeholder="unlimited"
                value={tpmLimit}
                onChange={(e) => setTpmLimit(e.target.value)}
                className={inputClass}
              />
            </label>
          </div>
          <label className="mt-4 block text-sm text-slate-400">
            Allowed models (optional, comma-separated)
            <input
              type="text"
              placeholder="gpt-4o, claude-sonnet — empty = all models"
              value={allowedModels}
              onChange={(e) => setAllowedModels(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="mt-4 flex items-center gap-2 text-sm text-slate-400">
            <input
              type="checkbox"
              checked={rateShadow}
              onChange={(e) => setRateShadow(e.target.checked)}
              className="rounded border-white/10 bg-[#0f1115]"
            />
            Shadow mode — would-be rate-limit rejections are logged, requests
            are allowed
          </label>
          <p className="mt-3 text-xs text-slate-500">
            The priority tier scales the team's fair-share queue weight. RPM /
            TPM / max parallel limits are per team and shared by the team's
            keys; set per-key overrides when creating a key.
          </p>
          <div className="mt-6 flex gap-3">
            <button type="submit" disabled={submitting} className={buttonClass}>
              {submitting
                ? "Saving…"
                : editing
                  ? "Save changes"
                  : "Create team"}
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
              <th className="px-4 py-3 font-medium">Tier</th>
              <th className="px-4 py-3 font-medium">Members</th>
              <th className="px-4 py-3 font-medium">Keys</th>
              <th className="px-4 py-3 font-medium">Models</th>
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
            ) : teams.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-6 text-center text-slate-500">
                  No teams yet.
                </td>
              </tr>
            ) : (
              teams.map((t) => (
                <tr key={t.id} className="border-b border-white/5 last:border-0">
                  <td className="px-4 py-3 text-white">{t.name}</td>
                  <td className="px-4 py-3 text-slate-300 capitalize">
                    {t.priority_tier ||
                      (t.priority_multiplier !== 1
                        ? `custom ×${t.priority_multiplier}`
                        : "normal")}
                  </td>
                  <td className="px-4 py-3 text-slate-300">{t.member_count}</td>
                  <td className="px-4 py-3 text-slate-300">{t.key_count}</td>
                  <td className="px-4 py-3 text-slate-300">
                    {t.model_allowlist && t.model_allowlist.length > 0 ? (
                      <span
                        title={t.model_allowlist.join(", ")}
                        className="text-indigo-300"
                      >
                        {t.model_allowlist.length} model
                        {t.model_allowlist.length === 1 ? "" : "s"}
                      </span>
                    ) : (
                      <span className="text-slate-500">All</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-slate-400">
                    {formatDate(t.created_at)}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => startEdit(t)}
                      className={ghostButtonClass + " mr-2"}
                    >
                      Rename
                    </button>
                    <button
                      onClick={() => onDelete(t)}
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

      <EnterpriseField feature="tier_management">
        <div className="mt-8">
          <h2 className="text-sm font-medium text-white">Custom tiers</h2>
          <p className="mt-1 text-sm text-slate-400">
            Named priority tiers with a fair-share multiplier and a number of
            reserved concurrency slots. Assign a tier to a team in the form
            above; the change is applied to the team's budget and audited.
          </p>

          <form
            onSubmit={onCreateTier}
            className="mt-4 grid gap-4 rounded-xl border border-white/10 bg-white/[0.03] p-6 sm:grid-cols-4"
          >
            <label className="block text-sm text-slate-400">
              Name
              <input
                type="text"
                required
                placeholder="gold"
                value={tierName}
                onChange={(e) => setTierName(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Multiplier
              <input
                type="number"
                step="0.1"
                min={0}
                placeholder="1.0"
                value={tierMultiplier}
                onChange={(e) => setTierMultiplier(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Reserved slots
              <input
                type="number"
                min={0}
                placeholder="0"
                value={tierReservedSlots}
                onChange={(e) => setTierReservedSlots(e.target.value)}
                className={inputClass}
              />
            </label>
            <div className="flex items-end">
              <button
                type="submit"
                disabled={tierSubmitting}
                className={buttonClass}
              >
                {tierSubmitting ? "Saving…" : "Add tier"}
              </button>
            </div>
          </form>

          <div className="mt-4 overflow-x-auto rounded-xl border border-white/10">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/10 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Name</th>
                  <th className="px-4 py-3 font-medium">Multiplier</th>
                  <th className="px-4 py-3 font-medium">Reserved slots</th>
                  <th className="px-4 py-3 font-medium">Created</th>
                  <th className="px-4 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {customTiers.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      className="px-4 py-6 text-center text-slate-500"
                    >
                      No custom tiers yet.
                    </td>
                  </tr>
                ) : (
                  customTiers.map((t) => (
                    <tr
                      key={t.id}
                      className="border-b border-white/5 last:border-0"
                    >
                      <td className="px-4 py-3 text-white">{t.name}</td>
                      <td className="px-4 py-3 text-slate-300">
                        {t.multiplier}×
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {t.reserved_slots}
                      </td>
                      <td className="px-4 py-3 text-slate-400">
                        {formatDate(t.created_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          onClick={() => onDeleteTier(t)}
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

          <h3 className="mt-6 text-sm font-medium text-white">
            Tier change audit
          </h3>
          <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/10 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Team</th>
                  <th className="px-4 py-3 font-medium">Change</th>
                  <th className="px-4 py-3 font-medium">Changed by</th>
                  <th className="px-4 py-3 font-medium">When</th>
                </tr>
              </thead>
              <tbody>
                {tierAudit.length === 0 ? (
                  <tr>
                    <td
                      colSpan={4}
                      className="px-4 py-6 text-center text-slate-500"
                    >
                      No tier changes yet.
                    </td>
                  </tr>
                ) : (
                  tierAudit.map((a) => (
                    <tr
                      key={a.id}
                      className="border-b border-white/5 last:border-0"
                    >
                      <td className="px-4 py-3 text-white">
                        {a.team_name ?? `#${a.team_id}`}
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {a.old_multiplier != null
                          ? `${a.old_multiplier}× → ${a.new_multiplier}×`
                          : `set to ${a.new_multiplier}×`}
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {a.changed_by_name ?? "—"}
                      </td>
                      <td className="px-4 py-3 text-slate-400">
                        {formatDate(a.created_at)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </EnterpriseField>
    </div>
  );
}
