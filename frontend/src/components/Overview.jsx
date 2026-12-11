import { Delta } from "./ui";

function Kpi({ label, sub, value, previous, accent = "text-slate-50" }) {
  return (
    <div className="panel px-4 py-3">
      <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">{label}</div>
      <div className="mt-1 flex items-baseline gap-2">
        <span className={`font-mono text-3xl font-semibold tabular-nums ${accent}`}>{value ?? "–"}</span>
        <span className="text-[11px] text-slate-500">{sub}</span>
      </div>
      <div className="mt-1 text-[11px]">{previous != null && <Delta current={value} previous={previous} />}</div>
    </div>
  );
}

export default function Overview({ data, onFocus, focus }) {
  const inc = data?.incidents || {};
  const f = data?.focus || {};
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
      <Kpi label="Leak-site listings" sub="last 24 h" value={inc["24h"]?.current} previous={inc["24h"]?.previous} accent="text-amber-300" />
      <Kpi label="Leak-site listings" sub="last 7 days" value={inc["7d"]?.current} previous={inc["7d"]?.previous} />
      <Kpi label="Leak-site listings" sub="last 30 days" value={inc["30d"]?.current} previous={inc["30d"]?.previous} />
      <Kpi label="New KEV entries" sub="last 30 days" value={data?.kev?.["30d"]?.current} previous={data?.kev?.["30d"]?.previous} accent="text-cyan-300" />
      <Kpi label="ACSC + NCSC items" sub="last 7 days" value={data?.alerts?.["7d"]?.current} previous={data?.alerts?.["7d"]?.previous} />
      {[["AU", "Australia"], ["GB", "United Kingdom"]].map(([code, name]) => (
        <button
          key={code}
          onClick={() => onFocus(focus === code ? "" : code)}
          className={`panel px-4 py-3 text-left transition hover:border-cyan-600 ${focus === code ? "border-cyan-500 ring-1 ring-cyan-500/40" : ""}`}
          title={`Focus the dashboard on ${name}`}
        >
          <div className="flex items-center justify-between text-[11px] font-medium uppercase tracking-wider text-slate-400">
            <span>{name}</span>
            <span className={focus === code ? "text-cyan-300" : "text-slate-500"}>{focus === code ? "focused" : "focus"}</span>
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-semibold tabular-nums text-slate-50">{f[code]?.["7d"] ?? "–"}</span>
            <span className="text-[11px] text-slate-500">listed, 7 days</span>
          </div>
          <div className="mt-1 text-[11px] text-slate-400">{f[code]?.["30d"] ?? "–"} in 30 days</div>
        </button>
      ))}
    </div>
  );
}
