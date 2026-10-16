import { useEffect, useState, type FormEvent } from "react";
import {
  createGuardrailPolicy,
  createGuardrailRule,
  deleteGuardrailPolicy,
  deleteGuardrailRule,
  getGuardrailKinds,
  listGuardrailPolicies,
  listKeys,
  listProviders,
  listTeams,
  testGuardrails,
  updateGuardrailPolicy,
  updateGuardrailRule,
  type GuardrailKindsCatalog,
  type GuardrailPolicy,
  type GuardrailRule,
  type GuardrailRuleInput,
  type GuardrailTestResult,
  type Provider,
  type Team,
  type VirtualKey,
} from "../lib/admin";
import VerdictBadge from "../components/VerdictBadge";

const inputClass =
  "mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none";
const buttonClass =
  "rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60";
const ghostButtonClass =
  "rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white disabled:opacity-60";
const dangerButtonClass =
  "rounded-md border border-red-500/30 px-3 py-1.5 text-sm text-red-300 hover:bg-red-500/10 disabled:opacity-60";

const CUSTOM_TYPES = ["custom_regex", "keyword"];

function scopeLabel(
  p: GuardrailPolicy,
  teams: Team[],
  keys: VirtualKey[],
  providers: Provider[],
): string {
  if (p.scope_type === "global") return "Global";
  if (p.scope_id == null) return p.scope_type;
  switch (p.scope_type) {
    case "team":
      return `Team: ${teams.find((t) => t.id === p.scope_id)?.name ?? `#${p.scope_id}`}`;
    case "key":
      return `Key: ${keys.find((k) => k.id === p.scope_id)?.label ?? `#${p.scope_id}`}`;
    case "upstream":
      return `Provider: ${providers.find((u) => u.id === p.scope_id)?.name ?? `#${p.scope_id}`}`;
    default:
      return p.scope_type;
  }
}

function ruleLabel(r: GuardrailRule): string {
  if (CUSTOM_TYPES.includes(r.type)) {
    return `${r.type}: ${r.pattern}`;
  }
  return `${r.type}.${r.kind}`;
}

export default function SecurityPolicies() {
  const [policies, setPolicies] = useState<GuardrailPolicy[]>([]);
  const [kinds, setKinds] = useState<GuardrailKindsCatalog | null>(null);
  const [teams, setTeams] = useState<Team[]>([]);
  const [keys, setKeys] = useState<VirtualKey[]>([]);
  const [providers, setProviders] = useState<Provider[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Policy form state.
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<GuardrailPolicy | null>(null);
  const [name, setName] = useState("");
  const [scopeType, setScopeType] = useState("global");
  const [scopeID, setScopeID] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [priority, setPriority] = useState("0");

  // Rule management state: rulesFor is the policy whose rules are shown.
  const [rulesFor, setRulesFor] = useState<GuardrailPolicy | null>(null);
  const [ruleFormVisible, setRuleFormVisible] = useState(false);
  const [editingRule, setEditingRule] = useState<GuardrailRule | null>(null);
  const [ruleType, setRuleType] = useState("pii");
  const [ruleKind, setRuleKind] = useState("");
  const [rulePattern, setRulePattern] = useState("");
  const [ruleTarget, setRuleTarget] = useState("both");
  const [ruleAction, setRuleAction] = useState("log");
  const [ruleMaskWith, setRuleMaskWith] = useState("");
  const [ruleEnabled, setRuleEnabled] = useState(true);

  // Test panel state.
  const [testPayload, setTestPayload] = useState("");
  const [testTarget, setTestTarget] = useState("request");
  const [testKeyID, setTestKeyID] = useState("");
  const [testTeamID, setTestTeamID] = useState("");
  const [testUpstreamID, setTestUpstreamID] = useState("");
  const [testResult, setTestResult] = useState<GuardrailTestResult | null>(null);
  const [testing, setTesting] = useState(false);

  const [submitting, setSubmitting] = useState(false);

  const load = async () => {
    setError(null);
    try {
      const [p, k, t, ks, u] = await Promise.all([
        listGuardrailPolicies(),
        getGuardrailKinds(),
        listTeams(),
        listKeys(),
        listProviders(),
      ]);
      setPolicies(p);
      setKinds(k);
      setTeams(t);
      setKeys(ks);
      setProviders(u);
      if (rulesFor) {
        const fresh = p.find((x) => x.id === rulesFor.id);
        setRulesFor(fresh ?? null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load policies.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  // ── Policy form ──────────────────────────────────────────────────────

  const resetPolicyForm = () => {
    setShowForm(false);
    setEditing(null);
    setName("");
    setScopeType("global");
    setScopeID("");
    setEnabled(true);
    setPriority("0");
  };

  const startEdit = (p: GuardrailPolicy) => {
    setEditing(p);
    setShowForm(true);
    setName(p.name);
    setScopeType(p.scope_type);
    setScopeID(p.scope_id != null ? String(p.scope_id) : "");
    setEnabled(p.enabled);
    setPriority(String(p.priority));
    setError(null);
  };

  const onSubmitPolicy = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const input = {
        name,
        scope_type: scopeType,
        scope_id: scopeType === "global" ? null : Number(scopeID),
        enabled,
        priority: Number(priority) || 0,
      };
      if (editing) {
        await updateGuardrailPolicy(editing.id, input);
      } else {
        await createGuardrailPolicy(input);
      }
      resetPolicyForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save policy.");
    } finally {
      setSubmitting(false);
    }
  };

  const onDeletePolicy = async (p: GuardrailPolicy) => {
    if (
      !window.confirm(
        `Delete policy "${p.name}" and its ${p.rules.length} rule(s)?`,
      )
    ) {
      return;
    }
    setError(null);
    try {
      await deleteGuardrailPolicy(p.id);
      if (editing?.id === p.id) resetPolicyForm();
      if (rulesFor?.id === p.id) setRulesFor(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete policy.");
    }
  };

  const onTogglePolicy = async (p: GuardrailPolicy) => {
    setError(null);
    try {
      await updateGuardrailPolicy(p.id, {
        name: p.name,
        scope_type: p.scope_type,
        scope_id: p.scope_id,
        enabled: !p.enabled,
        priority: p.priority,
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update policy.");
    }
  };

  const scopeOptions: { id: number; label: string }[] =
    scopeType === "team"
      ? teams.map((t) => ({ id: t.id, label: t.name }))
      : scopeType === "key"
        ? keys.map((k) => ({ id: k.id, label: k.label }))
        : scopeType === "upstream"
          ? providers.map((u) => ({ id: u.id, label: u.name }))
          : [];

  // ── Rule form ────────────────────────────────────────────────────────

  const resetRuleForm = () => {
    setRuleFormVisible(false);
    setEditingRule(null);
    setRuleType("pii");
    setRuleKind("");
    setRulePattern("");
    setRuleTarget("both");
    setRuleAction("log");
    setRuleMaskWith("");
    setRuleEnabled(true);
  };

  const startEditRule = (r: GuardrailRule) => {
    setEditingRule(r);
    setRuleFormVisible(true);
    setRuleType(r.type);
    setRuleKind(r.kind);
    setRulePattern(r.pattern);
    setRuleTarget(r.target);
    setRuleAction(r.action);
    setRuleMaskWith(r.mask_with);
    setRuleEnabled(r.enabled);
    setError(null);
  };

  const onSubmitRule = async (e: FormEvent) => {
    e.preventDefault();
    if (!rulesFor) return;
    setError(null);
    setSubmitting(true);
    try {
      const input: GuardrailRuleInput = {
        type: ruleType,
        kind: CUSTOM_TYPES.includes(ruleType) ? "" : ruleKind,
        target: ruleTarget,
        action: ruleAction,
        enabled: ruleEnabled,
      };
      if (CUSTOM_TYPES.includes(ruleType)) {
        input.pattern = rulePattern;
      }
      if (ruleAction === "mask") {
        input.mask_with = ruleMaskWith;
      }
      if (editingRule) {
        await updateGuardrailRule(editingRule.id, input);
      } else {
        await createGuardrailRule(rulesFor.id, input);
      }
      resetRuleForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save rule.");
    } finally {
      setSubmitting(false);
    }
  };

  const onDeleteRule = async (r: GuardrailRule) => {
    if (!window.confirm(`Delete rule "${ruleLabel(r)}"?`)) return;
    setError(null);
    try {
      await deleteGuardrailRule(r.id);
      if (editingRule?.id === r.id) resetRuleForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete rule.");
    }
  };

  const onToggleRule = async (r: GuardrailRule) => {
    setError(null);
    try {
      await updateGuardrailRule(r.id, { enabled: !r.enabled });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update rule.");
    }
  };

  const isCustomType = CUSTOM_TYPES.includes(ruleType);
  const kindOptions =
    kinds?.types.find((t) => t.type === ruleType)?.kinds ?? [];

  // ── Test panel ───────────────────────────────────────────────────────

  const onTest = async () => {
    setError(null);
    setTesting(true);
    setTestResult(null);
    try {
      const input: {
        payload: string;
        target: string;
        scope?: { key_id?: number; team_id?: number; upstream_id?: number };
      } = { payload: testPayload, target: testTarget };
      const scope: { key_id?: number; team_id?: number; upstream_id?: number } =
        {};
      if (testKeyID !== "") scope.key_id = Number(testKeyID);
      if (testTeamID !== "") scope.team_id = Number(testTeamID);
      if (testUpstreamID !== "") scope.upstream_id = Number(testUpstreamID);
      if (Object.keys(scope).length > 0) input.scope = scope;
      setTestResult(await testGuardrails(input));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Test failed.");
    } finally {
      setTesting(false);
    }
  };

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Guardrail policies
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Scoped rules that inspect requests and responses: block, mask,
            warn, or log matches from the built-in detectors (PII, secrets,
            injection, toxicity) or your own regex / keywords.
          </p>
        </div>
        {!showForm && (
          <button
            onClick={() => {
              setEditing(null);
              setShowForm(true);
              setError(null);
            }}
            className={buttonClass}
          >
            Add policy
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
          onSubmit={onSubmitPolicy}
          className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6"
        >
          <h2 className="text-sm font-medium text-white">
            {editing ? `Edit policy "${editing.name}"` : "New policy"}
          </h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <label className="block text-sm text-slate-400">
              Name
              <input
                type="text"
                required
                placeholder="no-pii-global"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className={inputClass}
              />
            </label>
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
                <option value="global">Global (all traffic)</option>
                <option value="team">Team</option>
                <option value="key">Virtual key</option>
                <option value="upstream">Provider</option>
              </select>
            </label>
            {scopeType !== "global" && (
              <label className="block text-sm text-slate-400">
                {scopeType === "team"
                  ? "Team"
                  : scopeType === "key"
                    ? "Virtual key"
                    : "Provider"}
                <select
                  required
                  value={scopeID}
                  onChange={(e) => setScopeID(e.target.value)}
                  className={inputClass}
                >
                  <option value="">Select…</option>
                  {scopeOptions.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </label>
            )}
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
          <label className="mt-4 flex items-center gap-2 text-sm text-slate-400">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="rounded border-white/10 bg-[#0f1115] accent-indigo-500"
            />
            Enabled
          </label>
          <p className="mt-3 text-xs text-slate-500">
            Rules are managed per policy below. Higher priority policies win
            when several match the same text.
          </p>
          <div className="mt-6 flex gap-3">
            <button type="submit" disabled={submitting} className={buttonClass}>
              {submitting
                ? "Saving…"
                : editing
                  ? "Save changes"
                  : "Create policy"}
            </button>
            <button
              type="button"
              onClick={resetPolicyForm}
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
              <th className="px-4 py-3 font-medium">Scope</th>
              <th className="px-4 py-3 font-medium">Priority</th>
              <th className="px-4 py-3 font-medium">Rules</th>
              <th className="px-4 py-3 font-medium">Enabled</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  Loading…
                </td>
              </tr>
            ) : policies.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  No policies yet. Traffic is allowed until a policy blocks or
                  masks it.
                </td>
              </tr>
            ) : (
              policies.map((p) => (
                <tr key={p.id} className="border-b border-white/5 last:border-0">
                  <td className="px-4 py-3 text-white">{p.name}</td>
                  <td className="px-4 py-3 text-slate-300">
                    {scopeLabel(p, teams, keys, providers)}
                  </td>
                  <td className="px-4 py-3 text-slate-300">{p.priority}</td>
                  <td className="px-4 py-3 text-slate-300">{p.rules.length}</td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => onTogglePolicy(p)}
                      className={`rounded-full px-2 py-0.5 text-xs ${
                        p.enabled
                          ? "bg-emerald-500/15 text-emerald-300"
                          : "bg-white/10 text-slate-400"
                      }`}
                    >
                      {p.enabled ? "On" : "Off"}
                    </button>
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => {
                        setRulesFor(rulesFor?.id === p.id ? null : p);
                        setRuleFormVisible(false);
                        setEditingRule(null);
                      }}
                      className={ghostButtonClass + " mr-2"}
                    >
                      Rules
                    </button>
                    <button
                      onClick={() => startEdit(p)}
                      className={ghostButtonClass + " mr-2"}
                    >
                      Edit
                    </button>
                    <button
                      onClick={() => onDeletePolicy(p)}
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

      {rulesFor && (
        <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-medium text-white">
              Rules — {rulesFor.name}{" "}
              <span className="text-slate-500">
                ({scopeLabel(rulesFor, teams, keys, providers)})
              </span>
            </h2>
            {!ruleFormVisible && (
              <button
                onClick={() => {
                  setEditingRule(null);
                  setRuleFormVisible(true);
                  setError(null);
                }}
                className={buttonClass}
              >
                Add rule
              </button>
            )}
          </div>

          {ruleFormVisible && (
            <form
              onSubmit={onSubmitRule}
              className="mt-4 rounded-lg border border-white/10 p-4"
            >
              <h3 className="text-xs font-medium uppercase tracking-wide text-slate-500">
                {editingRule ? `Edit rule — ${ruleLabel(editingRule)}` : "New rule"}
              </h3>
              <div className="mt-3 grid gap-4 sm:grid-cols-3">
                <label className="block text-sm text-slate-400">
                  Type
                  <select
                    value={ruleType}
                    onChange={(e) => {
                      setRuleType(e.target.value);
                      setRuleKind("");
                      setRulePattern("");
                    }}
                    className={inputClass}
                  >
                    {(kinds?.types ?? []).map((t) => (
                      <option key={t.type} value={t.type}>
                        {t.type}
                      </option>
                    ))}
                    {(kinds?.custom_types ?? CUSTOM_TYPES).map((t) => (
                      <option key={t} value={t}>
                        {t} (custom)
                      </option>
                    ))}
                  </select>
                </label>
                {isCustomType ? (
                  <label className="block text-sm text-slate-400">
                    {ruleType === "custom_regex" ? "Regex pattern" : "Keyword"}
                    <input
                      type="text"
                      required
                      placeholder={
                        ruleType === "custom_regex" ? "acme-[0-9]+" : "internal"
                      }
                      value={rulePattern}
                      onChange={(e) => setRulePattern(e.target.value)}
                      className={inputClass}
                    />
                  </label>
                ) : (
                  <label className="block text-sm text-slate-400">
                    Detector
                    <select
                      required
                      value={ruleKind}
                      onChange={(e) => setRuleKind(e.target.value)}
                      className={inputClass}
                    >
                      <option value="">Select…</option>
                      {kindOptions.map((k) => (
                        <option key={k.kind} value={k.kind}>
                          {k.kind} — {k.description}
                        </option>
                      ))}
                    </select>
                  </label>
                )}
                <label className="block text-sm text-slate-400">
                  Target
                  <select
                    value={ruleTarget}
                    onChange={(e) => setRuleTarget(e.target.value)}
                    className={inputClass}
                  >
                    <option value="request">Request</option>
                    <option value="response">Response</option>
                    <option value="both">Both</option>
                  </select>
                </label>
                <label className="block text-sm text-slate-400">
                  Action
                  <select
                    value={ruleAction}
                    onChange={(e) => setRuleAction(e.target.value)}
                    className={inputClass}
                  >
                    <option value="block">Block</option>
                    <option value="mask">Mask</option>
                    <option value="warn">Warn (allow)</option>
                    <option value="log">Log only</option>
                  </select>
                </label>
                {ruleAction === "mask" && (
                  <label className="block text-sm text-slate-400">
                    Mask with
                    <input
                      type="text"
                      placeholder="[redacted]"
                      value={ruleMaskWith}
                      onChange={(e) => setRuleMaskWith(e.target.value)}
                      className={inputClass}
                    />
                  </label>
                )}
                <label className="flex items-end gap-2 pb-2 text-sm text-slate-400">
                  <input
                    type="checkbox"
                    checked={ruleEnabled}
                    onChange={(e) => setRuleEnabled(e.target.checked)}
                    className="h-4 w-4 rounded border-white/10 bg-[#0f1115] accent-indigo-500"
                  />
                  Enabled
                </label>
              </div>
              <div className="mt-4 flex gap-3">
                <button
                  type="submit"
                  disabled={submitting}
                  className={buttonClass}
                >
                  {submitting
                    ? "Saving…"
                    : editingRule
                      ? "Save rule"
                      : "Add rule"}
                </button>
                <button
                  type="button"
                  onClick={resetRuleForm}
                  className={ghostButtonClass}
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          <div className="mt-4 overflow-x-auto rounded-lg border border-white/10">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/10 text-slate-400">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Rule</th>
                  <th className="px-4 py-2.5 font-medium">Target</th>
                  <th className="px-4 py-2.5 font-medium">Action</th>
                  <th className="px-4 py-2.5 font-medium">Enabled</th>
                  <th className="px-4 py-2.5 font-medium text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody>
                {rulesFor.rules.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      className="px-4 py-5 text-center text-slate-500"
                    >
                      No rules in this policy yet.
                    </td>
                  </tr>
                ) : (
                  rulesFor.rules.map((r) => (
                    <tr
                      key={r.id}
                      className="border-b border-white/5 last:border-0"
                    >
                      <td className="max-w-80 truncate px-4 py-2.5">
                        <code className="text-slate-300">{ruleLabel(r)}</code>
                        {r.action === "mask" && r.mask_with && (
                          <span className="ml-2 text-xs text-slate-500">
                            → {r.mask_with}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 text-slate-300">
                        {r.target}
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`rounded-full px-2 py-0.5 text-xs ${
                            r.action === "block"
                              ? "bg-red-500/15 text-red-300"
                              : r.action === "mask"
                                ? "bg-indigo-500/15 text-indigo-300"
                                : r.action === "warn"
                                  ? "bg-amber-500/15 text-amber-300"
                                  : "bg-white/10 text-slate-300"
                          }`}
                        >
                          {r.action}
                        </span>
                      </td>
                      <td className="px-4 py-2.5">
                        <button
                          onClick={() => onToggleRule(r)}
                          className={`rounded-full px-2 py-0.5 text-xs ${
                            r.enabled
                              ? "bg-emerald-500/15 text-emerald-300"
                              : "bg-white/10 text-slate-400"
                          }`}
                        >
                          {r.enabled ? "On" : "Off"}
                        </button>
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          onClick={() => startEditRule(r)}
                          className={ghostButtonClass + " mr-2"}
                        >
                          Edit
                        </button>
                        <button
                          onClick={() => onDeleteRule(r)}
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
      )}

      <div className="mt-8 rounded-xl border border-white/10 bg-white/[0.03] p-6">
        <h2 className="text-sm font-medium text-white">Test guardrails</h2>
        <p className="mt-1 text-sm text-slate-400">
          Dry-run a payload against the stored policies — nothing is proxied.
          Select a key, team, or provider to resolve scoped policies; leave
          all empty for global policies only.
        </p>
        <div className="mt-4 grid gap-4 sm:grid-cols-4">
          <label className="block text-sm text-slate-400">
            Target
            <select
              value={testTarget}
              onChange={(e) => setTestTarget(e.target.value)}
              className={inputClass}
            >
              <option value="request">Request</option>
              <option value="response">Response</option>
            </select>
          </label>
          <label className="block text-sm text-slate-400">
            Key (optional)
            <select
              value={testKeyID}
              onChange={(e) => setTestKeyID(e.target.value)}
              className={inputClass}
            >
              <option value="">Any</option>
              {keys.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </select>
          </label>
          <label className="block text-sm text-slate-400">
            Team (optional)
            <select
              value={testTeamID}
              onChange={(e) => setTestTeamID(e.target.value)}
              className={inputClass}
            >
              <option value="">Any</option>
              {teams.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </label>
          <label className="block text-sm text-slate-400">
            Provider (optional)
            <select
              value={testUpstreamID}
              onChange={(e) => setTestUpstreamID(e.target.value)}
              className={inputClass}
            >
              <option value="">Any</option>
              {providers.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.name}
                </option>
              ))}
            </select>
          </label>
        </div>
        <label className="mt-4 block text-sm text-slate-400">
          Payload
          <textarea
            rows={4}
            placeholder='{"messages":[{"role":"user","content":"my email is a@b.com"}]}'
            value={testPayload}
            onChange={(e) => setTestPayload(e.target.value)}
            className={inputClass + " font-mono"}
          />
        </label>
        <div className="mt-4">
          <button
            onClick={onTest}
            disabled={testing || testPayload === ""}
            className={buttonClass}
          >
            {testing ? "Testing…" : "Run test"}
          </button>
        </div>
        {testResult && (
          <div className="mt-4 rounded-lg border border-white/10 p-4">
            <div className="flex items-center gap-2">
              <span className="text-sm text-slate-400">Verdict:</span>
              <VerdictBadge verdict={testResult.verdict} />
            </div>
            {testResult.findings.length > 0 && (
              <ul className="mt-3 space-y-1 text-sm">
                {testResult.findings.map((f, i) => (
                  <li key={i} className="text-slate-300">
                    <code className="text-indigo-300">
                      {f.kind || f.rule_type}
                    </code>{" "}
                    <span className="text-slate-500">
                      {f.field ? `${f.field} — ` : ""}
                      {f.detail}
                    </span>
                  </li>
                ))}
              </ul>
            )}
            {testResult.masked != null && (
              <div className="mt-3">
                <div className="text-xs uppercase tracking-wide text-slate-500">
                  Masked payload
                </div>
                <pre className="mt-1 max-h-48 overflow-auto rounded-md border border-white/10 bg-[#0f1115] p-3 text-xs text-slate-300">
                  {testResult.masked}
                </pre>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
