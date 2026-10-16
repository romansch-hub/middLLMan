import type { ReactNode } from "react";
import { useLicense } from "../lib/license";

type Props = {
  feature: string;
  children: ReactNode;
};

// EnterpriseField dims an inline control when the license lacks the feature.
// Unlike EnterpriseGate (which replaces a whole page) this keeps the field
// visible as an upgrade hint. Parents must not send gated values: the dimmed
// inputs are unreachable (pointer-events-none), so they keep their defaults
// and are never submitted.
export default function EnterpriseField({ feature, children }: Props) {
  const { loading, hasFeature } = useLicense();
  if (loading || hasFeature(feature)) return <>{children}</>;
  return (
    <div className="relative pointer-events-none select-none opacity-40">
      {children}
      <span className="absolute right-0 top-0 rounded-full bg-indigo-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-indigo-300">
        Enterprise
      </span>
    </div>
  );
}
