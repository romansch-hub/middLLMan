import { useEffect, useState, type FormEvent, type ReactElement } from "react";
import EnterpriseGate from "../components/EnterpriseGate";
import { useLicense } from "../lib/license";
import {
  COMPLIANCE_FRAMEWORKS,
  complianceExportURL,
  createComplianceReport,
  getComplianceReport,
  listComplianceReports,
  type ComplianceReport,
  type ComplianceReportRow,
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

function statusBadge(status: string): ReactElement {
  const cls =
    status === "pass"
      ? "bg-emerald-500/15 text-emerald-300"
      : status === "fail"
        ? "bg-red-500/15 text-red-300"
        : "bg-white/10 text-slate-400";
  return (
    <span className={`rounded-full px-2 py-0.5 text-xs capitalize ${cls}`}>
      {status.replace("_", " ")}
    </span>
  );
}

// datetime-local → RFC3339 (what the API expects); empty stays empty.
function toISO(local: string): string | undefined {
  if (local === "") return undefined;
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

function ComplianceContent() {
  const [history, setHistory] = useState<ComplianceReportRow[]>([]);
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [framework, setFramework] = useState(COMPLIANCE_FRAMEWORKS[0].id);
  const [periodFrom, setPeriodFrom] = useState("");
  const [periodTo, setPeriodTo] = useState("");
  const [generating, setGenerating] = useState(false);

  const load = async () => {
    setError(null);
    try {
      setHistory(await listComplianceReports());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load reports.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const onGenerate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setGenerating(true);
    try {
      const res = await createComplianceReport({
        framework,
        period_from: toISO(periodFrom),
        period_to: toISO(periodTo),
      });
      setReport(res);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate report.");
    } finally {
      setGenerating(false);
    }
  };

  const onView = async (row: ComplianceReportRow) => {
    setError(null);
    try {
      setReport(await getComplianceReport(row.id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load report.");
    }
  };

  if (loading) {
    return <div className="text-sm text-slate-500">Loading…</div>;
  }

  return (
    <div>
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          Compliance reports
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Evidence reports generated from audit events, guardrail verdicts, and
          posture checks — exportable as CSV or HTML.
        </p>
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      <form
        onSubmit={onGenerate}
        className="mt-6 flex flex-wrap items-end gap-3 rounded-xl border border-white/10 bg-white/[0.03] p-6"
      >
        <label className="block text-sm text-slate-400">
          Framework
          <select
            value={framework}
            onChange={(e) => setFramework(e.target.value)}
            className={inputClass}
          >
            {COMPLIANCE_FRAMEWORKS.map((f) => (
              <option key={f.id} value={f.id}>
                {f.label}
              </option>
            ))}
          </select>
        </label>
        <label className="block text-sm text-slate-400">
          Period from (optional)
          <input
            type="datetime-local"
            value={periodFrom}
            onChange={(e) => setPeriodFrom(e.target.value)}
            className={inputClass}
          />
        </label>
        <label className="block text-sm text-slate-400">
          Period to (optional)
          <input
            type="datetime-local"
            value={periodTo}
            onChange={(e) => setPeriodTo(e.target.value)}
            className={inputClass}
          />
        </label>
        <button type="submit" disabled={generating} className={buttonClass}>
          {generating ? "Generating…" : "Generate report"}
        </button>
      </form>

      {report && report.id != null && (
        <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-medium text-white">
                {report.framework_name} — {formatDate(report.period_from)} to{" "}
                {formatDate(report.period_to)}
              </h2>
              <p className="mt-1 text-xs text-slate-500">
                Generated {formatDate(report.generated_at)}
                {report.generated_by ? ` by ${report.generated_by}` : ""}
              </p>
            </div>
            <div className="flex gap-2">
              <a
                href={complianceExportURL(report.id, "csv")}
                className={ghostButtonClass}
              >
                Export CSV
              </a>
              <a
                href={complianceExportURL(report.id, "html")}
                className={ghostButtonClass}
              >
                Export HTML
              </a>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-5">
            {[
              ["Total", report.summary.total, "text-white"],
              ["Pass", report.summary.pass, "text-emerald-400"],
              ["Fail", report.summary.fail, "text-red-400"],
              ["N/A", report.summary.not_applicable, "text-slate-400"],
              [
                "Pass ratio",
                `${Math.round(report.summary.pass_ratio * 100)}%`,
                "text-white",
              ],
            ].map(([label, value, cls]) => (
              <div
                key={label}
                className="rounded-xl border border-white/10 bg-white/[0.03] p-4"
              >
                <div className="text-xs uppercase tracking-wider text-slate-500">
                  {label}
                </div>
                <div className={`mt-1 text-xl font-semibold ${cls}`}>
                  {value}
                </div>
              </div>
            ))}
          </div>

          <div className="mt-4 overflow-x-auto rounded-xl border border-white/10">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/10 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Control</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium">Evidence</th>
                  <th className="px-4 py-3 font-medium">Notes</th>
                </tr>
              </thead>
              <tbody>
                {report.controls.map((c) => (
                  <tr
                    key={c.id}
                    className="border-b border-white/5 last:border-0 align-top"
                  >
                    <td className="px-4 py-3 text-white">
                      <div>{c.name}</div>
                      <div className="text-xs text-slate-500">{c.id}</div>
                    </td>
                    <td className="px-4 py-3">{statusBadge(c.status)}</td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {Object.entries(c.evidence)
                        .map(([k, v]) => `${k}: ${v}`)
                        .join(", ") || "—"}
                    </td>
                    <td className="max-w-xs px-4 py-3 text-xs text-slate-500">
                      {c.notes ?? "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <h2 className="mt-8 text-sm font-medium text-white">Report history</h2>
      <div className="mt-2 overflow-x-auto rounded-xl border border-white/10">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-white/10 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">Framework</th>
              <th className="px-4 py-3 font-medium">Period</th>
              <th className="px-4 py-3 font-medium">Generated by</th>
              <th className="px-4 py-3 font-medium">Created</th>
              <th className="px-4 py-3 font-medium">Pass ratio</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {history.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  No reports generated yet.
                </td>
              </tr>
            ) : (
              history.map((r) => (
                <tr key={r.id} className="border-b border-white/5 last:border-0">
                  <td className="px-4 py-3 text-white">
                    {COMPLIANCE_FRAMEWORKS.find((f) => f.id === r.framework)
                      ?.label ?? r.framework}
                  </td>
                  <td className="px-4 py-3 text-slate-400">
                    {formatDate(r.period_from)} – {formatDate(r.period_to)}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {r.generated_by ?? "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-400">
                    {formatDate(r.created_at)}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {Math.round(r.summary.pass_ratio * 100)}%
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => onView(r)}
                      className={ghostButtonClass + " mr-2"}
                    >
                      View
                    </button>
                    <a
                      href={complianceExportURL(r.id, "csv")}
                      className={ghostButtonClass + " mr-2"}
                    >
                      CSV
                    </a>
                    <a
                      href={complianceExportURL(r.id, "html")}
                      className={ghostButtonClass}
                    >
                      HTML
                    </a>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default function Compliance() {
  const { hasFeature } = useLicense();
  return (
    <EnterpriseGate feature="compliance" title="Compliance reports">
      {hasFeature("compliance") ? <ComplianceContent /> : null}
    </EnterpriseGate>
  );
}
