import { useEffect, useState, type FormEvent } from "react";
import EnterpriseGate from "../components/EnterpriseGate";
import { useLicense } from "../lib/license";
import {
  listKeys,
  listProviders,
  listTeams,
  type Provider,
  type Team,
  type VirtualKey,
} from "../lib/admin";
import {
  compileNLPolicy,
  listBehavioralSpecs,
  updateBehavioralSpec,
  upsertBehavioralSpec,
  type BehavioralSpec,
  type NLCompileResponse,
} from "../lib/enterprise";

const inputClass =
  "mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none";
const buttonClass =
  "rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60";
const ghostButtonClass =
  "rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white disabled:opacity-60";

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

const COMPILE_SCOPES = ["global", "upstream", "team", "key"];
const SPEC_SCOPES = ["team", "key"];

function NLPoliciesContent() {
  const [providers, setProviders] = useState<Provider[]>([]);
  const [teams, setTeams] = useState<Team[]>([]);
  const [keys, setKeys] = useState<VirtualKey[]>([]);
  const [specs, setSpecs] = useState<BehavioralSpec[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Compile form state.
  const [text, setText] = useState("");
  const [scopeType, setScopeType] = useState("global");
  const [scopeID, setScopeID] = useState("");
  const [judgeProviderID, setJudgeProviderID] = useState("");
  const [judgeModel, setJudgeModel] = useState("");
  const [policyName, setPolicyName] = useState("");
  const [priority, setPriority] = useState("0");
  const [save, setSave] = useState(true);
  const [compiling, setCompiling] = useState(false);
  const [result, setResult] = useState<NLCompileResponse | null>(null);

  // Behavioral-spec form state.
  const [showSpecForm, setShowSpecForm] = useState(false);
  const [editingSpec, setEditingSpec] = useState<BehavioralSpec | null>(null);
  const [specScopeType, setSpecScopeType] = useState("team");
  const [specScopeID, setSpecScopeID] = useState("");
  const [maxTokens, setMaxTokens] = useState("");
  const [fromHour, setFromHour] = useState("");
  const [toHour, setToHour] = useState("");
  const [savingSpec, setSavingSpec] = useState(false);

  const load = async () => {
    setError(null);
    try {
      const [p, t, k, s] = await Promise.all([
        listProviders(),
        listTeams(),
        listKeys(),
        listBehavioralSpecs(),
      ]);
      setProviders(p);
      setTeams(t);
      setKeys(k);
      setSpecs(s);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load NL policies.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const scopeOptions = (type: string): { id: number; label: string }[] => {
    if (type === "upstream") return providers.map((p) => ({ id: p.id, label: p.name }));
    if (type === "team") return teams.map((t) => ({ id: t.id, label: t.name }));
    if (type === "key")
      return keys
        .filter((k) => !k.revoked_at)
        .map((k) => ({ id: k.id, label: k.label }));
    return [];
  };

  const onCompile = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setResult(null);
    setCompiling(true);
    try {
      const res = await compileNLPolicy({
        text,
        scope_type: scopeType,
        scope_id: scopeType === "global" ? null : Number(scopeID),
        judge_upstream_id: Number(judgeProviderID),
        judge_model: judgeModel,
        name: policyName.trim() || undefined,
        priority: Number(priority) || 0,
        save,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to compile policy.");
    } finally {
      setCompiling(false);
    }
  };

  const resetSpecForm = () => {
    setShowSpecForm(false);
    setEditingSpec(null);
    setSpecScopeType("team");
    setSpecScopeID("");
    setMaxTokens("");
    setFromHour("");
    setToHour("");
  };

  const startEditSpec = (s: BehavioralSpec) => {
    setEditingSpec(s);
    setShowSpecForm(true);
    setSpecScopeType(s.scope_type);
    setSpecScopeID(String(s.scope_id));
    setMaxTokens(s.max_tokens_per_request != null ? String(s.max_tokens_per_request) : "");
    setFromHour(s.allowed_from_hour != null ? String(s.allowed_from_hour) : "");
    setToHour(s.allowed_to_hour != null ? String(s.allowed_to_hour) : "");
    setError(null);
  };

  const onSaveSpec = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSavingSpec(true);
    try {
      const fields = {
        max_tokens_per_request:
          maxTokens.trim() !== "" ? Number(maxTokens) : null,
        allowed_from_hour: fromHour.trim() !== "" ? Number(fromHour) : null,
        allowed_to_hour: toHour.trim() !== "" ? Number(toHour) : null,
      };
      if (editingSpec) {
        await updateBehavioralSpec(editingSpec.id, fields);
      } else {
        await upsertBehavioralSpec({
          scope_type: specScopeType,
          scope_id: Number(specScopeID),
          ...fields,
        });
      }
      resetSpecForm();
      setSpecs(await listBehavioralSpecs());
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to save behavioral spec.",
      );
    } finally {
      setSavingSpec(false);
    }
  };

  const hoursLabel = (s: BehavioralSpec): string => {
    if (s.allowed_from_hour == null || s.allowed_to_hour == null) return "—";
    return `${s.allowed_from_hour}:00 - ${s.allowed_to_hour}:00`;
  };

  if (loading) {
    return <div className="text-sm text-slate-500">Loading…</div>;
  }

  const scopeOpts = scopeOptions(scopeType);
  const specScopeOpts = scopeOptions(specScopeType);

  return (
    <div>
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          NL policies
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Write guardrail policies in plain language — a judge model compiles
          them into enforceable rules. Behavioral specs cap tokens and restrict
          active hours per team or key.
        </p>
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {/* Compile form */}
      <form
        onSubmit={onCompile}
        className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6"
      >
        <h2 className="text-sm font-medium text-white">
          Compile a policy from natural language
        </h2>
        <label className="mt-4 block text-sm text-slate-400">
          Policy text
          <textarea
            required
            rows={4}
            placeholder="Block requests containing credit card numbers and mask them. Warn on prompts that ask for system prompts."
            value={text}
            onChange={(e) => setText(e.target.value)}
            className={inputClass}
          />
        </label>
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <label className="block text-sm text-slate-400">
            Scope
            <select
              value={scopeType}
              onChange={(e) => {
                setScopeType(e.target.value);
                setScopeID("");
              }}
              className={inputClass}
            >
              {COMPILE_SCOPES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
          {scopeType !== "global" && (
            <label className="block text-sm text-slate-400">
              {scopeType === "upstream"
                ? "Provider"
                : scopeType === "team"
                  ? "Team"
                  : "Virtual key"}
              <select
                required
                value={scopeID}
                onChange={(e) => setScopeID(e.target.value)}
                className={inputClass}
              >
                <option value="">Select…</option>
                {scopeOpts.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.label}
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>
        <div className="mt-4 grid gap-4 sm:grid-cols-3">
          <label className="block text-sm text-slate-400">
            Judge provider
            <select
              required
              value={judgeProviderID}
              onChange={(e) => setJudgeProviderID(e.target.value)}
              className={inputClass}
            >
              <option value="">Select a provider…</option>
              {providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          <label className="block text-sm text-slate-400">
            Judge model
            <input
              type="text"
              required
              placeholder="e.g. mistral-large-latest"
              value={judgeModel}
              onChange={(e) => setJudgeModel(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="block text-sm text-slate-400">
            Priority
            <input
              type="number"
              value={priority}
              onChange={(e) => setPriority(e.target.value)}
              className={inputClass}
            />
          </label>
        </div>
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <label className="block text-sm text-slate-400">
            Policy name (required when saving)
            <input
              type="text"
              placeholder="e.g. PII blocker"
              value={policyName}
              onChange={(e) => setPolicyName(e.target.value)}
              className={inputClass}
            />
          </label>
          <label className="flex items-end gap-2 pb-2 text-sm text-slate-400">
            <input
              type="checkbox"
              checked={save}
              onChange={(e) => setSave(e.target.checked)}
              className="rounded border-white/10 bg-[#0f1115]"
            />
            Save as an enabled guardrail policy
          </label>
        </div>
        <div className="mt-6">
          <button type="submit" disabled={compiling} className={buttonClass}>
            {compiling ? "Compiling…" : "Compile"}
          </button>
        </div>
      </form>

      {result && (
        <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
          <h2 className="text-sm font-medium text-white">
            Compiled rules (judge: {result.judge_model})
          </h2>
          {result.policy_id && (
            <p className="mt-1 text-sm text-emerald-400">
              Saved as policy #{result.policy_id}.
            </p>
          )}
          {result.rules.length === 0 && result.invalid.length === 0 ? (
            <p className="mt-3 text-sm text-slate-400">
              The judge model produced no rules.
            </p>
          ) : (
            <div className="mt-3 overflow-x-auto rounded-xl border border-white/10">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-white/10 text-slate-400">
                  <tr>
                    <th className="px-4 py-3 font-medium">Type</th>
                    <th className="px-4 py-3 font-medium">Kind</th>
                    <th className="px-4 py-3 font-medium">Pattern</th>
                    <th className="px-4 py-3 font-medium">Target</th>
                    <th className="px-4 py-3 font-medium">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {result.rules.map((r, i) => (
                    <tr key={i} className="border-b border-white/5 last:border-0">
                      <td className="px-4 py-3 text-slate-300">{r.type}</td>
                      <td className="px-4 py-3 text-slate-300">{r.kind}</td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-400">
                        {r.pattern ?? "—"}
                      </td>
                      <td className="px-4 py-3 text-slate-300">{r.target}</td>
                      <td className="px-4 py-3 text-slate-300">{r.action}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {result.invalid.length > 0 && (
            <div className="mt-4">
              <h3 className="text-xs font-medium uppercase tracking-wider text-amber-400">
                Rejected rules
              </h3>
              <ul className="mt-2 space-y-1">
                {result.invalid.map((inv, i) => (
                  <li key={i} className="text-sm text-amber-300">
                    {inv.rule.type}/{inv.rule.kind}{" "}
                    {inv.rule.pattern ? `"${inv.rule.pattern}"` : ""}:{" "}
                    {inv.error}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {/* Behavioral specs */}
      <div className="mt-8">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-medium text-white">Behavioral specs</h2>
            <p className="mt-1 text-sm text-slate-400">
              Per-team or per-key limits enforced in the proxy: max tokens per
              request and allowed active hours (UTC).
            </p>
          </div>
          {!showSpecForm && (
            <button
              onClick={() => {
                resetSpecForm();
                setShowSpecForm(true);
                setError(null);
              }}
              className={buttonClass}
            >
              Add spec
            </button>
          )}
        </div>

        {showSpecForm && (
          <form
            onSubmit={onSaveSpec}
            className="mt-4 rounded-xl border border-white/10 bg-white/[0.03] p-6"
          >
            <h3 className="text-sm font-medium text-white">
              {editingSpec ? `Edit spec for ${editingSpec.scope_name ?? `#${editingSpec.scope_id}`}` : "New behavioral spec"}
            </h3>
            <div className="mt-4 grid gap-4 sm:grid-cols-2">
              <label className="block text-sm text-slate-400">
                Scope
                <select
                  value={specScopeType}
                  disabled={!!editingSpec}
                  onChange={(e) => {
                    setSpecScopeType(e.target.value);
                    setSpecScopeID("");
                  }}
                  className={inputClass}
                >
                  {SPEC_SCOPES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block text-sm text-slate-400">
                {specScopeType === "team" ? "Team" : "Virtual key"}
                <select
                  required
                  value={specScopeID}
                  disabled={!!editingSpec}
                  onChange={(e) => setSpecScopeID(e.target.value)}
                  className={inputClass}
                >
                  <option value="">Select…</option>
                  {specScopeOpts.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block text-sm text-slate-400">
                Max tokens per request (optional)
                <input
                  type="number"
                  min={1}
                  placeholder="no limit"
                  value={maxTokens}
                  onChange={(e) => setMaxTokens(e.target.value)}
                  className={inputClass}
                />
              </label>
              <label className="block text-sm text-slate-400">
                Allowed hours (UTC, optional)
                <div className="mt-1 flex items-center gap-2">
                  <input
                    type="number"
                    min={0}
                    max={23}
                    placeholder="from"
                    value={fromHour}
                    onChange={(e) => setFromHour(e.target.value)}
                    className={inputClass}
                  />
                  <span className="text-slate-500">-</span>
                  <input
                    type="number"
                    min={0}
                    max={23}
                    placeholder="to"
                    value={toHour}
                    onChange={(e) => setToHour(e.target.value)}
                    className={inputClass}
                  />
                </div>
              </label>
            </div>
            <p className="mt-3 text-xs text-slate-500">
              Saving creates or replaces the spec for the selected scope
              (upsert). Requests outside the allowed hours or above the token
              cap are rejected with 429.
            </p>
            <div className="mt-6 flex gap-3">
              <button type="submit" disabled={savingSpec} className={buttonClass}>
                {savingSpec ? "Saving…" : editingSpec ? "Save changes" : "Save spec"}
              </button>
              <button
                type="button"
                onClick={resetSpecForm}
                className={ghostButtonClass}
              >
                Cancel
              </button>
            </div>
          </form>
        )}

        <div className="mt-4 overflow-x-auto rounded-xl border border-white/10">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-white/10 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Scope</th>
                <th className="px-4 py-3 font-medium">Max tokens/req</th>
                <th className="px-4 py-3 font-medium">Allowed hours (UTC)</th>
                <th className="px-4 py-3 font-medium">Created</th>
                <th className="px-4 py-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {specs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                    No behavioral specs yet.
                  </td>
                </tr>
              ) : (
                specs.map((s) => (
                  <tr key={s.id} className="border-b border-white/5 last:border-0">
                    <td className="px-4 py-3 text-white">
                      <span className="mr-1.5 text-xs uppercase text-slate-500">
                        {s.scope_type}
                      </span>
                      {s.scope_name ?? `#${s.scope_id}`}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {s.max_tokens_per_request != null
                        ? s.max_tokens_per_request
                        : "—"}
                    </td>
                    <td className="px-4 py-3 text-slate-300">{hoursLabel(s)}</td>
                    <td className="px-4 py-3 text-slate-400">
                      {formatDate(s.created_at)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={() => startEditSpec(s)}
                        className={ghostButtonClass}
                      >
                        Edit
                      </button>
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

export default function NLPolicies() {
  const { hasFeature } = useLicense();
  return (
    <EnterpriseGate feature="nl_policies" title="NL policies">
      {hasFeature("nl_policies") ? <NLPoliciesContent /> : null}
    </EnterpriseGate>
  );
}
