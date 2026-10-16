import { useEffect, useState, type ReactElement } from "react";
import EnterpriseGate from "../components/EnterpriseGate";
import { useLicense } from "../lib/license";
import {
  getPosture,
  getPostureCoverage,
  getPostureGaps,
  type PostureCoverage,
  type PostureGaps,
  type PostureResponse,
} from "../lib/enterprise";

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function CheckDot({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5" title={label}>
      <span
        className={`inline-block h-2 w-2 rounded-full ${ok ? "bg-emerald-500" : "bg-red-500"}`}
      />
      <span className="text-xs text-slate-400">{label}</span>
    </span>
  );
}

function scoreColor(score: number): string {
  if (score >= 80) return "text-emerald-400";
  if (score >= 50) return "text-amber-400";
  return "text-red-400";
}

function severityBadge(severity: string): ReactElement {
  const cls =
    severity === "high"
      ? "bg-red-500/15 text-red-300"
      : severity === "medium"
        ? "bg-amber-500/15 text-amber-300"
        : "bg-white/10 text-slate-300";
  return (
    <span className={`rounded-full px-2 py-0.5 text-xs capitalize ${cls}`}>
      {severity}
    </span>
  );
}

function coverageBadge(enforced: boolean, notApplicable: boolean): ReactElement {
  if (notApplicable) {
    return (
      <span className="rounded-full bg-white/10 px-2 py-0.5 text-xs text-slate-400">
        N/A
      </span>
    );
  }
  return enforced ? (
    <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-xs text-emerald-300">
      Enforced
    </span>
  ) : (
    <span className="rounded-full bg-red-500/15 px-2 py-0.5 text-xs text-red-300">
      Gap
    </span>
  );
}

function PostureContent() {
  const [posture, setPosture] = useState<PostureResponse | null>(null);
  const [coverage, setCoverage] = useState<PostureCoverage | null>(null);
  const [gaps, setGaps] = useState<PostureGaps | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setError(null);
    try {
      const [p, c, g] = await Promise.all([
        getPosture(),
        getPostureCoverage(),
        getPostureGaps(),
      ]);
      setPosture(p);
      setCoverage(c);
      setGaps(g);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load posture.");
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
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          Security posture
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Per-provider security checks, OWASP LLM Top 10 coverage, and the gaps
          to close first.
        </p>
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {posture && (
        <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-xs uppercase tracking-wider text-slate-500">
                Posture score
              </div>
              <div
                className={`mt-1 text-4xl font-semibold ${scoreColor(posture.score)}`}
              >
                {posture.score}
                <span className="text-lg text-slate-500">/100</span>
              </div>
            </div>
            <div className="text-right text-xs text-slate-500">
              Generated {formatDate(posture.generated_at)}
            </div>
          </div>
        </div>
      )}

      {posture && (
        <>
          <h2 className="mt-8 text-sm font-medium text-white">Provider checks</h2>
          <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/10 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Provider</th>
                  <th className="px-4 py-3 font-medium">Checks</th>
                  <th className="px-4 py-3 font-medium">Policies</th>
                  <th className="px-4 py-3 font-medium">Models</th>
                  <th className="px-4 py-3 font-medium">Score</th>
                </tr>
              </thead>
              <tbody>
                {posture.upstreams.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      className="px-4 py-6 text-center text-slate-500"
                    >
                      No providers yet.
                    </td>
                  </tr>
                ) : (
                  posture.upstreams.map((u) => (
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
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                          <CheckDot ok={u.checks.tls} label="TLS" />
                          <CheckDot
                            ok={u.checks.auth_configured}
                            label="Auth"
                          />
                          <CheckDot ok={u.checks.reachable} label="Reachable" />
                          <CheckDot
                            ok={u.checks.guardrail_enforced}
                            label="Guardrail"
                          />
                          <CheckDot
                            ok={u.checks.risk_assessed}
                            label="Risk assessed"
                          />
                        </div>
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {u.covering_policies.length > 0 ? (
                          <span
                            title={u.covering_policies
                              .map(
                                (p) =>
                                  `${p.policy_name} (${p.enforcing_rules} rules)`,
                              )
                              .join(", ")}
                            className="text-indigo-300"
                          >
                            {u.covering_policies.length} polic
                            {u.covering_policies.length === 1 ? "y" : "ies"}
                          </span>
                        ) : (
                          <span className="text-red-300">None</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {u.models_observed}
                      </td>
                      <td
                        className={`px-4 py-3 font-medium ${scoreColor(u.score)}`}
                      >
                        {u.score}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {coverage && (
        <>
          <h2 className="mt-8 text-sm font-medium text-white">
            {coverage.framework} coverage
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            {Math.round(coverage.coverage_ratio * 100)}% of categories enforced
            by at least one guardrail policy.
          </p>
          <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/10 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Category</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium">Rules</th>
                  <th className="px-4 py-3 font-medium">Evidence</th>
                </tr>
              </thead>
              <tbody>
                {coverage.categories.map((c) => (
                  <tr
                    key={c.id}
                    className="border-b border-white/5 last:border-0"
                  >
                    <td className="px-4 py-3 text-white">
                      <div>{c.name}</div>
                      <div className="text-xs text-slate-500">{c.id}</div>
                    </td>
                    <td className="px-4 py-3">
                      {coverageBadge(c.enforced, c.not_applicable)}
                    </td>
                    <td className="px-4 py-3 text-slate-300">{c.rule_count}</td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {Object.entries(c.evidence)
                        .map(([k, v]) => `${k}: ${v}`)
                        .join(", ") || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {gaps && (
        <>
          <h2 className="mt-8 text-sm font-medium text-white">
            Recommended gaps to close
          </h2>
          {gaps.gaps.length === 0 ? (
            <p className="mt-2 text-sm text-slate-400">
              No gaps detected. Keep providers scored and covered by policies.
            </p>
          ) : (
            <div className="mt-2 space-y-3">
              {gaps.gaps.map((g, i) => (
                <div
                  key={i}
                  className="rounded-xl border border-white/10 bg-white/[0.03] p-4"
                >
                  <div className="flex items-center gap-2">
                    {severityBadge(g.severity)}
                    <span className="text-xs uppercase tracking-wider text-slate-500">
                      {g.category}
                    </span>
                    <span className="text-sm font-medium text-white">
                      {g.title}
                    </span>
                  </div>
                  <p className="mt-2 text-sm text-slate-400">{g.detail}</p>
                  <p className="mt-1 text-xs text-indigo-300">
                    {g.recommendation}
                  </p>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}

export default function Posture() {
  const { hasFeature } = useLicense();
  return (
    <EnterpriseGate feature="posture" title="Security posture">
      {hasFeature("posture") ? <PostureContent /> : null}
    </EnterpriseGate>
  );
}
