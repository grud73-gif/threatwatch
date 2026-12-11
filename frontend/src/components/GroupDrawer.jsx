import { useEffect } from "react";
import { countryName, fmtDate, useApi } from "../api";
import MethodView, { Section } from "./Method";
import { Ext, StatusBadge } from "./ui";

function Bars({ rows, label }) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  return (
    <div className="space-y-1">
      {rows.map((r) => (
        <div key={r.name} className="grid grid-cols-[120px_1fr_32px] items-center gap-2 text-xs">
          <span className="truncate text-slate-300" title={label(r.name)}>{label(r.name)}</span>
          <div className="h-2 rounded-full bg-slate-800"><div className="h-2 rounded-full bg-cyan-500/70" style={{ width: `${(r.n / max) * 100}%` }} /></div>
          <span className="text-right font-mono tabular-nums text-slate-200">{r.n}</span>
        </div>
      ))}
    </div>
  );
}

export default function GroupDrawer({ name, params, tick, onClose, onAuth, onIncident }) {
  const { data, loading } = useApi(name ? `/groups/${encodeURIComponent(name)}` : null, params, tick, onAuth);
  useEffect(() => {
    const esc = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, []);
  if (!name) return null;
  return (
    <div className="fixed inset-0 z-[1000] flex justify-end bg-slate-950/60 backdrop-blur-sm" onClick={onClose}>
      <aside className="flex h-full w-full max-w-xl flex-col border-l border-slate-800 bg-slate-900 shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <header className="flex items-start justify-between border-b border-slate-800 p-4">
          <div>
            <div className="text-[11px] uppercase tracking-wider text-slate-500">Group</div>
            <h3 className="text-xl font-semibold text-slate-50">{name}</h3>
            {data?.aliases && <div className="text-xs text-slate-400">Also known as {data.aliases}</div>}
            {data && (
              <div className="mt-1 text-xs text-slate-400">
                {data.count_7d} in 7 days · {data.count_30d} in 30 days · {data.count_90d} in 90 days · first seen here {fmtDate(data.first_seen)}
              </div>
            )}
          </div>
          <button className="btn" onClick={onClose}>Close</button>
        </header>
        <div className="flex-1 space-y-5 overflow-y-auto p-4 scroll-thin">
          {loading && !data && <div className="text-xs text-slate-500">Loading…</div>}
          {data?.description && <p className="text-xs leading-relaxed text-slate-400">{data.description}</p>}
          {data && (
            <Section title="Known playbook">
              <MethodView method={data.method} group={name} />
            </Section>
          )}
          {data && (
            <div className="grid gap-5 sm:grid-cols-2">
              <div><h4 className="mb-2 text-[11px] uppercase tracking-wider text-slate-500">Sectors (current filters)</h4><Bars rows={data.sectors} label={(x) => x} /></div>
              <div><h4 className="mb-2 text-[11px] uppercase tracking-wider text-slate-500">Countries (current filters)</h4><Bars rows={data.countries} label={countryName} /></div>
            </div>
          )}
          {data && (
            <div>
              <h4 className="mb-2 text-[11px] uppercase tracking-wider text-slate-500">Victims ({data.victims.length})</h4>
              <ul className="divide-y divide-slate-800 text-xs">
                {data.victims.map((v) => (
                  <li key={v.id} className="flex items-center justify-between gap-2 py-1.5">
                    <div className="min-w-0">
                      <button className="block truncate text-left text-slate-100 hover:text-cyan-300" onClick={() => onIncident?.(v.id)}>{v.victim}</button>
                      <div className="text-[10.5px] text-slate-500">{countryName(v.country)} · {v.sector || "sector unknown"} · {fmtDate(v.discovered)}</div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2"><StatusBadge status={v.status} /><Ext href={v.source_url} className="text-slate-500">↗</Ext></div>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </aside>
    </div>
  );
}
