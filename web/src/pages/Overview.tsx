import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { getLicenseStatus, type LicenseStatus } from "../lib/admin";

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString();
}

function LicenseCard() {
  const [license, setLicense] = useState<LicenseStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getLicenseStatus()
      .then(setLicense)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load license."));
  }, []);

  if (error) {
    return (
      <div className="mt-6 rounded-xl border border-red-500/30 bg-red-500/10 p-6">
        <h2 className="text-sm font-medium text-red-300">License</h2>
        <p className="mt-1 text-sm text-red-300">{error}</p>
      </div>
    );
  }

  if (!license) {
    return (
      <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
        <h2 className="text-sm font-medium text-white">License</h2>
        <p className="mt-1 text-sm text-slate-500">Loading…</p>
      </div>
    );
  }

  return (
    <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-medium text-white">License</h2>
        {license.valid ? (
          <span className="rounded-full bg-emerald-500/10 px-2.5 py-0.5 text-xs text-emerald-400">
            {license.edition || "Enterprise"} · active
          </span>
        ) : license.in_grace_period ? (
          <span className="rounded-full bg-amber-500/10 px-2.5 py-0.5 text-xs text-amber-400">
            Grace period
          </span>
        ) : (
          <span className="rounded-full bg-white/5 px-2.5 py-0.5 text-xs text-slate-400">
            Community (no license)
          </span>
        )}
      </div>
      {license.valid ? (
        <dl className="mt-3 grid gap-3 sm:grid-cols-3 text-sm">
          <div>
            <dt className="text-xs text-slate-500">Customer</dt>
            <dd className="text-slate-200">{license.customer || "—"}</dd>
          </div>
          <div>
            <dt className="text-xs text-slate-500">Expires</dt>
            <dd className="text-slate-200">{formatDate(license.expires_at)}</dd>
          </div>
          <div>
            <dt className="text-xs text-slate-500">Features</dt>
            <dd className="text-slate-200">
              {license.features.length > 0
                ? license.features.join(", ")
                : "—"}
            </dd>
          </div>
        </dl>
      ) : (
        <p className="mt-3 text-sm text-slate-400">
          {license.error ||
            "No enterprise license loaded. Enterprise features (SSO, personal keys) are unavailable."}
        </p>
      )}
    </div>
  );
}

export default function Overview() {
  const { user } = useAuth();
  return (
    <div>
      <h1 className="text-2xl font-semibold tracking-tight text-white">
        Overview
      </h1>
      <p className="mt-1 text-sm text-slate-400">Welcome, {user}.</p>
      <LicenseCard />
      <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
        <h2 className="text-sm font-medium text-white">Next steps</h2>
        <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-400">
          <li>
            Register an{" "}
            <Link
              to="/app/upstreams"
              className="text-indigo-400 hover:text-indigo-300"
            >
              provider inference server
            </Link>{" "}
            (name, base URL, API key).
          </li>
          <li>
            Create a{" "}
            <Link
              to="/app/teams"
              className="text-indigo-400 hover:text-indigo-300"
            >
              team
            </Link>{" "}
            and invite users with a single-use link.
          </li>
          <li>Issue virtual keys and hand them out via the invite flow.</li>
          <li>
            Set{" "}
            <Link
              to="/app/budgets"
              className="text-indigo-400 hover:text-indigo-300"
            >
              token budgets
            </Link>{" "}
            and watch{" "}
            <Link
              to="/app/usage"
              className="text-indigo-400 hover:text-indigo-300"
            >
              usage &amp; QoS
            </Link>
            .
          </li>
        </ul>
      </div>
    </div>
  );
}
