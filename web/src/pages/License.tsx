import { refreshLicenseCache, useLicense } from "../lib/license";

const buttonClass =
  "rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60";

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function statusPill(valid: boolean, loaded: boolean): string {
  if (!loaded) return "bg-white/10 text-slate-300";
  return valid
    ? "bg-emerald-500/15 text-emerald-300"
    : "bg-red-500/15 text-red-300";
}

// The License page is intentionally NOT enterprise-gated: it shows the OSS
// "no license" state and is where an admin pastes the license (via
// MLLM_LICENSE / MLLM_LICENSE_FILE + restart).
export default function License() {
  const { status, loading, error, refresh } = useLicense();

  const onRefresh = async () => {
    refreshLicenseCache();
    await refresh();
  };

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            License
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Enterprise license status. The license is read at startup from the
            MLLM_LICENSE or MLLM_LICENSE_FILE environment variable.
          </p>
        </div>
        <button onClick={onRefresh} disabled={loading} className={buttonClass}>
          {loading ? "Checking…" : "Re-check"}
        </button>
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
        {loading && !status ? (
          <div className="text-sm text-slate-500">Loading…</div>
        ) : !status ? (
          <div className="text-sm text-slate-500">
            No license status available.
          </div>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`rounded-full px-2 py-0.5 text-xs ${statusPill(status.valid, status.loaded)}`}
              >
                {status.loaded
                  ? status.valid
                    ? "Active"
                    : "Invalid"
                  : "No license"}
              </span>
              {status.in_grace_period && (
                <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-xs text-amber-300">
                  Grace period
                </span>
              )}
              {status.edition && (
                <span className="rounded-full bg-indigo-500/15 px-2 py-0.5 text-xs capitalize text-indigo-300">
                  {status.edition}
                </span>
              )}
            </div>
            <dl className="mt-4 grid gap-3 sm:grid-cols-2">
              <div>
                <dt className="text-xs uppercase tracking-wider text-slate-500">
                  Customer
                </dt>
                <dd className="mt-0.5 text-sm text-white">
                  {status.customer || "—"}
                </dd>
              </div>
              <div>
                <dt className="text-xs uppercase tracking-wider text-slate-500">
                  Expires
                </dt>
                <dd className="mt-0.5 text-sm text-white">
                  {status.expires_at ? formatDate(status.expires_at) : "—"}
                </dd>
              </div>
            </dl>
            {status.error && (
              <p className="mt-3 text-sm text-red-300">{status.error}</p>
            )}
            {status.in_grace_period && (
              <p className="mt-3 text-sm text-amber-300">
                The license expired, but enterprise features stay active for 7
                days after expiry. Renew to keep them.
              </p>
            )}
          </>
        )}
      </div>

      <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
        <h2 className="text-sm font-medium text-white">Enterprise features</h2>
        {status && status.features.length > 0 ? (
          <div className="mt-3 flex flex-wrap gap-2">
            {status.features.map((f) => (
              <span
                key={f}
                className="rounded-full bg-white/5 px-2 py-0.5 text-xs text-slate-300"
              >
                {f}
              </span>
            ))}
          </div>
        ) : (
          <p className="mt-3 text-sm text-slate-400">
            No enterprise features — the gateway is running in OSS mode.
          </p>
        )}
        <p className="mt-4 text-xs text-slate-500">
          To activate, set MLLM_LICENSE (or MLLM_LICENSE_FILE) to the license
          string and restart the server. Expiry is re-evaluated on every
          request, so "Re-check" reflects the current time without a restart.
        </p>
      </div>
    </div>
  );
}
