const verdictStyles: Record<string, string> = {
  allowed: "bg-emerald-500/15 text-emerald-300",
  warned: "bg-amber-500/15 text-amber-300",
  masked: "bg-indigo-500/15 text-indigo-300",
  blocked: "bg-red-500/15 text-red-300",
};

export default function VerdictBadge({ verdict }: { verdict: string }) {
  const style = verdictStyles[verdict] ?? "bg-white/10 text-slate-300";
  return (
    <span
      className={`rounded-full px-2 py-0.5 text-xs capitalize ${style}`}
    >
      {verdict}
    </span>
  );
}
