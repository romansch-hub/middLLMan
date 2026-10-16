import { useCallback, useEffect, useState } from "react";
import { getLicenseStatus, type LicenseStatus } from "./admin";

// Module-level cache: every EnterpriseGate / EnterpriseField on a page shares
// one license fetch instead of racing N requests on mount.
let cached: LicenseStatus | null = null;
let inflight: Promise<LicenseStatus> | null = null;

async function fetchStatus(): Promise<LicenseStatus> {
  if (cached) return cached;
  if (!inflight) {
    inflight = getLicenseStatus().finally(() => {
      inflight = null;
    });
  }
  const st = await inflight;
  cached = st;
  return st;
}

// refreshLicenseCache drops the module-level cache (used after the license
// changes on the License settings page).
export function refreshLicenseCache(): void {
  cached = null;
}

export type LicenseState = {
  status: LicenseStatus | null;
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
  // Mirrors license.Status.HasFeature on the backend: valid (including the
  // grace period) and the feature flag is present.
  hasFeature: (feature: string) => boolean;
  enterprise: boolean;
};

export function useLicense(): LicenseState {
  const [status, setStatus] = useState<LicenseStatus | null>(cached);
  const [loading, setLoading] = useState(!cached);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    cached = null;
    setLoading(true);
    try {
      setStatus(await fetchStatus());
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load license.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (cached) return;
    let cancelled = false;
    fetchStatus()
      .then((st) => {
        if (!cancelled) setStatus(st);
      })
      .catch((e) => {
        if (!cancelled)
          setError(e instanceof Error ? e.message : "Failed to load license.");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const hasFeature = useCallback(
    (feature: string) =>
      !!status && status.valid && (status.features ?? []).includes(feature),
    [status],
  );

  return {
    status,
    loading,
    error,
    refresh,
    hasFeature,
    enterprise: !!status && status.valid && status.edition === "enterprise",
  };
}
