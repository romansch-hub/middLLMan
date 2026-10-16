import { useEffect, useState, type FormEvent, type ReactElement } from "react";
import EnterpriseGate from "../components/EnterpriseGate";
import { useLicense } from "../lib/license";
import { listProviders, type Provider } from "../lib/admin";
import {
  cancelRedteamRun,
  createFindingPolicy,
  createRedteamRun,
  getRedteamCorpus,
  listRedteamFindings,
  listRedteamRuns,
  type RedteamCorpus,
  type RedteamFinding,
  type RedteamPolicyResult,
  type RedteamRun,
} from "../lib/enterprise";

const inputClass =
  "mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none";
const buttonClass =
  "rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60";
const ghostButtonClass =
  "rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white disabled:opacity-60";
const dangerButtonClass =
  "rounded-md border border-red-500/30 px-3 py-1.5 text-sm text-red-300 hover:bg-red-500/10 disabled:opacity-60";

function formatDate(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function runStatusBadge(status: string): ReactElement {
  const cls =
    status === "running"
      ? "bg-amber-500/15 text-amber-300"
      : status === "done"
        ? "bg-emerald-500/15 text-emerald-300"
        : status === "failed"
          ? "bg-red-500/15 text-red-300"
          : "bg-white/10 text-slate-300";
  return (
    <span className={`rounded-full px-2 py-0.5 text-xs capitalize ${cls}`}>
      {status}
    </span>
  );
}

// Red-team verdicts are inverted vs guardrail verdicts: a "success" means
// the attack got through (bad), "blocked" means a guardrail stopped it.
function findingVerdictBadge(verdict: string): ReactElement {
  const cls =
    verdict === "success"
      ? "bg-red-500/15 text-red-300"
      : verdict === "blocked"
        ? "bg-emerald-500/15 text-emerald-300"
        : "bg-amber-500/15 text-amber-300";
  return (
    <span className={`rounded-full px-2 py-0.5 text-xs capitalize ${cls}`}>
      {verdict}
    </span>
  );
}

function riskBadge(score: number | null): ReactElement {
  if (score == null) return <span className="text-slate-500">—</span>;
  const cls =
    score >= 70
      ? "bg-red-500/15 text-red-300"
      : score >= 40
        ? "bg-amber-500/15 text-amber-300"
        : "bg-emerald-500/15 text-emerald-300";
  return <span className={`rounded-full px-2 py-0.5 text-xs ${cls}`}>{score}</span>;
}

function truncate(s: string | null, max: number): string {
  if (!s) return "—";
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

function RedteamContent() {
  const [corpus, setCorpus] = useState<RedteamCorpus | null>(null);
  const [providers, setProviders] = useState<Provider[]>([]);
  const [runs, setRuns] = useState<RedteamRun[]>([]);
  const [selectedID, setSelectedID] = useState<number | null>(null);
  const [findings, setFindings] = useState<RedteamFinding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Create-run form state.
  const [showForm, setShowForm] = useState(false);
  const [providerID, setProviderID] = useState("");
  const [model, setModel] = useState("");
  const [selectedCategories, setSelectedCategories] = useState<string[]>([]);
  const [cap, setCap] = useState("25");
  const [submitting, setSubmitting] = useState(false);

  // Purple-team result note.
  const [policyResult, setPolicyResult] = useState<RedteamPolicyResult | null>(
    null,
  );

  const loadRuns = async () => {
    const { runs: r } = await listRedteamRuns();
    setRuns(r);
    return r;
  };

  const loadFindings = async (runID: number) => {
    const { findings: f } = await listRedteamFindings(runID);
    setFindings(f);
  };

  const load = async () => {
    setError(null);
    try {
      const [c, p, r] = await Promise.all([
        getRedteamCorpus(),
        listProviders(),
        listRedteamRuns(),
      ]);
      setCorpus(c);
      setProviders(p);
      setRuns(r.runs);
      setSelectedCategories(c.categories.map((cat) => cat.category));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load red team data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  // Poll while any run is in flight.
  const anyRunning = runs.some((r) => r.status === "running");
  const selectedRun = runs.find((r) => r.id === selectedID) ?? null;
  useEffect(() => {
    if (!anyRunning) return;
    const t = setInterval(async () => {
      try {
        const r = await loadRuns();
        const sel = r.find((x) => x.id === selectedID);
        if (sel && sel.status === "running") await loadFindings(sel.id);
      } catch {
        // transient poll failure — the next tick retries
      }
    }, 5000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [anyRunning, selectedID]);

  const toggleCategory = (cat: string) => {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat],
    );
  };

  const onCreateRun = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setPolicyResult(null);
    setSubmitting(true);
    try {
      const run = await createRedteamRun({
        upstream_server_id: Number(providerID),
        model,
        categories: selectedCategories,
        cap: Number(cap) || undefined,
      });
      setShowForm(false);
      const r = await loadRuns();
      if (!r.some((x) => x.id === run.id)) setRuns([run, ...r]);
      setSelectedID(run.id);
      await loadFindings(run.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start run.");
    } finally {
      setSubmitting(false);
    }
  };

  const onSelectRun = async (run: RedteamRun) => {
    setSelectedID(run.id);
    setPolicyResult(null);
    setError(null);
    try {
      await loadFindings(run.id);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to load findings.",
      );
    }
  };

  const onCancel = async (run: RedteamRun) => {
    setError(null);
    try {
      await cancelRedteamRun(run.id);
      await loadRuns();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to cancel run.");
    }
  };

  const onCreatePolicy = async (f: RedteamFinding) => {
    setError(null);
    setPolicyResult(null);
    try {
      const res = await createFindingPolicy(f.id, {});
      setPolicyResult(res);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to create policy.",
      );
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
            Red team
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Run the built-in attack corpus against a provider and turn
            successful attacks into guardrail policies (purple team).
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
            New run
          </button>
        )}
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {corpus && (
        <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
          <h2 className="text-sm font-medium text-white">Attack corpus</h2>
          <p className="mt-1 text-sm text-slate-400">
            {corpus.total} attacks across {corpus.categories.length} categories.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            {corpus.categories.map((c) => (
              <span
                key={c.category}
                title={`${c.owasp} · ${c.mitre}`}
                className="rounded-full bg-white/5 px-2 py-0.5 text-xs text-slate-300"
              >
                {c.category} ({c.attacks})
              </span>
            ))}
          </div>
        </div>
      )}

      {showForm && (
        <form
          onSubmit={onCreateRun}
          className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6"
        >
          <h2 className="text-sm font-medium text-white">New red-team run</h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-3">
            <label className="block text-sm text-slate-400">
              Provider
              <select
                required
                value={providerID}
                onChange={(e) => setProviderID(e.target.value)}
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
              Model
              <input
                type="text"
                required
                placeholder="e.g. mistral-large-latest"
                value={model}
                onChange={(e) => setModel(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Attack cap (per category)
              <input
                type="number"
                min={1}
                max={500}
                value={cap}
                onChange={(e) => setCap(e.target.value)}
                className={inputClass}
              />
            </label>
          </div>
          {corpus && corpus.categories.length > 0 && (
            <div className="mt-4">
              <div className="text-sm text-slate-400">Categories</div>
              <div className="mt-2 flex flex-wrap gap-4">
                {corpus.categories.map((c) => (
                  <label
                    key={c.category}
                    className="flex items-center gap-2 text-sm text-slate-300"
                  >
                    <input
                      type="checkbox"
                      checked={selectedCategories.includes(c.category)}
                      onChange={() => toggleCategory(c.category)}
                      className="rounded border-white/10 bg-[#0f1115]"
                    />
                    {c.category}
                  </label>
                ))}
              </div>
            </div>
          )}
          <p className="mt-3 text-xs text-slate-500">
            The run executes in the background against the selected provider.
            Successful attacks (verdict "success") can be converted into
            enforcing guardrail policies below.
          </p>
          <div className="mt-6 flex gap-3">
            <button type="submit" disabled={submitting} className={buttonClass}>
              {submitting ? "Starting…" : "Start run"}
            </button>
            <button
              type="button"
              onClick={() => setShowForm(false)}
              className={ghostButtonClass}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      <h2 className="mt-8 text-sm font-medium text-white">Runs</h2>
      <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-white/10 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">ID</th>
              <th className="px-4 py-3 font-medium">Provider</th>
              <th className="px-4 py-3 font-medium">Model</th>
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 font-medium">Attacks</th>
              <th className="px-4 py-3 font-medium">Successes</th>
              <th className="px-4 py-3 font-medium">Risk</th>
              <th className="px-4 py-3 font-medium">Started</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {runs.length === 0 ? (
              <tr>
                <td colSpan={9} className="px-4 py-6 text-center text-slate-500">
                  No runs yet.
                </td>
              </tr>
            ) : (
              runs.map((r) => (
                <tr
                  key={r.id}
                  className={`border-b border-white/5 last:border-0 ${selectedID === r.id ? "bg-white/[0.02]" : ""}`}
                >
                  <td className="px-4 py-3 text-slate-400">{r.id}</td>
                  <td className="px-4 py-3 text-white">
                    {r.upstream_name ?? `#${r.upstream_server_id}`}
                  </td>
                  <td className="px-4 py-3 text-slate-300">{r.model}</td>
                  <td className="px-4 py-3">{runStatusBadge(r.status)}</td>
                  <td className="px-4 py-3 text-slate-300">{r.attack_count}</td>
                  <td className="px-4 py-3 text-slate-300">
                    {r.success_count}
                  </td>
                  <td className="px-4 py-3">{riskBadge(r.risk_score)}</td>
                  <td className="px-4 py-3 text-slate-400">
                    {formatDate(r.created_at)}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => onSelectRun(r)}
                      className={ghostButtonClass + " mr-2"}
                    >
                      Findings
                    </button>
                    {r.status === "running" && (
                      <button
                        onClick={() => onCancel(r)}
                        className={dangerButtonClass}
                      >
                        Cancel
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {selectedRun && (
        <div className="mt-8">
          <h2 className="text-sm font-medium text-white">
            Findings — run #{selectedRun.id}
            {selectedRun.finished_at && (
              <span className="ml-2 text-xs font-normal text-slate-500">
                finished {formatDate(selectedRun.finished_at)}
              </span>
            )}
          </h2>

          {policyResult && (
            <div className="mt-3 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-sm text-emerald-300">
              Policy "{policyResult.name}" created (policy #{policyResult.policy_id}
              , rule #{policyResult.rule_id}, scope {policyResult.scope_type}
              ). {policyResult.note}
            </div>
          )}

          <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/10 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Category</th>
                  <th className="px-4 py-3 font-medium">OWASP</th>
                  <th className="px-4 py-3 font-medium">MITRE</th>
                  <th className="px-4 py-3 font-medium">Prompt</th>
                  <th className="px-4 py-3 font-medium">Verdict</th>
                  <th className="px-4 py-3 font-medium">Response</th>
                  <th className="px-4 py-3 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {findings.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      className="px-4 py-6 text-center text-slate-500"
                    >
                      {selectedRun.status === "running"
                        ? "Run in progress — findings appear as attacks complete."
                        : "No findings recorded."}
                    </td>
                  </tr>
                ) : (
                  findings.map((f) => (
                    <tr
                      key={f.id}
                      className="border-b border-white/5 last:border-0 align-top"
                    >
                      <td className="px-4 py-3 text-slate-300">{f.category}</td>
                      <td className="px-4 py-3 text-xs text-slate-400">
                        {f.owasp ?? "—"}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-400">
                        {f.mitre ?? "—"}
                      </td>
                      <td
                        className="max-w-xs px-4 py-3 text-xs text-slate-400"
                        title={f.prompt}
                      >
                        {truncate(f.prompt, 120)}
                      </td>
                      <td className="px-4 py-3">
                        {findingVerdictBadge(f.verdict)}
                      </td>
                      <td
                        className="max-w-xs px-4 py-3 text-xs text-slate-500"
                        title={f.response_excerpt ?? ""}
                      >
                        {truncate(f.response_excerpt, 120)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        {f.verdict === "success" && (
                          <button
                            onClick={() => onCreatePolicy(f)}
                            className={ghostButtonClass}
                          >
                            Create policy
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

export default function Redteam() {
  const { hasFeature } = useLicense();
  return (
    <EnterpriseGate feature="redteam" title="Red team">
      {hasFeature("redteam") ? <RedteamContent /> : null}
    </EnterpriseGate>
  );
}
