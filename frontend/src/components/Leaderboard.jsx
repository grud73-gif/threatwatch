import { ago } from "../api";
import { Empty, Panel } from "./ui";

const TREND = {
  up: { icon: "▲", cls: "text-rose-300" },
  down: { icon: "▼", cls: "text-emerald-300" },
  flat: { icon: "■", cls: "text-slate-400" },
  new: { icon: "●", cls: "text-amber-300" },
};

export default function Leaderboard({ data, spikes, windowLabel, onGroup }) {
  const max = Math.max(1, ...(data || []).map((g) => g.current));
  const spiking = new Set((spikes || []).map((s) => s.grp));
  return (
    <Panel title={`Most active groups · ${windowLabel}`} className="h-[440px]" bodyClass="overflow-y-auto scroll-thin">
      {data && data.length === 0 ? <Empty /> : (
        <table className="w-full text-xs">
          <thead className="sticky top-0 bg-slate-900 text-[10.5px] uppercase tracking-wider text-slate-500">
            <tr>
              <th className="px-3 py-2 text-left font-medium">#</th>
              <th className="py-2 text-left font-medium">Group</th>
              <th className="py-2 text-right font-medium">Listings</th>
              <th className="px-3 py-2 text-right font-medium">vs prev.</th>
            </tr>
          </thead>
          <tbody>
            {(data || []).map((g, i) => {
              const t = TREND[g.trend];
              return (
                <tr key={g.name} onClick={() => onGroup(g.name)}
                  className="cursor-pointer border-t border-slate-800/70 hover:bg-slate-800/50">
                  <td className="px-3 py-1.5 font-mono text-slate-500">{i + 1}</td>
                  <td className="py-1.5">
                    <div className="flex items-center gap-1.5">
                      <span className="font-medium text-slate-100">{g.name}</span>
                      {spiking.has(g.name) && (
                        <span className="rounded bg-rose-500/20 px-1 text-[9.5px] font-semibold uppercase text-rose-300" title="24-hour listings over 3x the 30-day daily average">spike</span>
                      )}
                    </div>
                    <div className="mt-0.5 h-1 rounded-full bg-slate-800">
                      <div className="h-1 rounded-full bg-cyan-500/70" style={{ width: `${(g.current / max) * 100}%` }} />
                    </div>
                    <div className="mt-0.5 text-[10px] text-slate-500">{g.countries} {g.countries === 1 ? "country" : "countries"} · last seen {ago(g.last_seen)}</div>
                  </td>
                  <td className="py-1.5 text-right font-mono text-sm tabular-nums text-slate-100">{g.current}</td>
                  <td className={`px-3 py-1.5 text-right font-mono tabular-nums ${t.cls}`}>
                    {t.icon} {g.trend === "new" ? "new" : `${g.change_pct > 0 ? "+" : ""}${g.change_pct}%`}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </Panel>
  );
}
