import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { useLicense } from "../lib/license";

type Props = {
  feature: string;
  title?: string;
  children: ReactNode;
};

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString();
}

// EnterpriseGate wraps a whole page: licensed → children (plus an amber
// banner when the license is expired but still inside the grace period);
// unlicensed → an upsell card. The nav item stays visible either way.
export default function EnterpriseGate({ feature, title, children }: Props) {
  const { status, loading, hasFeature } = useLicense();

  if (loading) {
    return <div className="text-sm text-slate-500">Loading…</div>;
  }

  if (hasFeature(feature)) {
    return (
      <div>
        {status?.in_grace_period && (
          <div className="mb-6 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-sm text-amber-300">
            Your enterprise license has expired. Features stay active during
            the grace period — renew to keep them.
          </div>
        )}
        {children}
      </div>
    );
  }

  return (
    <div>
      {title && (
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          {title}
        </h1>
      )}
      <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="text-sm font-medium text-white">
              {title ?? "Enterprise feature"}
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              {status?.loaded
                ? `The ${status.edition || "enterprise"} license does not include "${feature}".`
                : "This feature requires an enterprise license."}
            </p>
          </div>
          <span className="shrink-0 rounded-full bg-indigo-500/15 px-2 py-0.5 text-xs font-semibold uppercase tracking-wider text-indigo-300">
            Enterprise
          </span>
        </div>
        <p className="mt-3 text-xs text-slate-500">
          {status?.loaded
            ? `License${status.customer ? ` for ${status.customer}` : ""}${
                status.expires_at
                  ? ` expires ${formatDate(status.expires_at)}`
                  : ""
              }.`
            : "No license configured — add one on the License page."}
        </p>
        <Link
          to="/app/settings/license"
          className="mt-4 inline-block rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400"
        >
          Manage license
        </Link>
      </div>
    </div>
  );
}
