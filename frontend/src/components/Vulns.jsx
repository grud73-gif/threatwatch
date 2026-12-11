import { useState } from "react";
import { fmtDate, useApi } from "../api";
import { Empty, Ext, Panel, SourceTag } from "./ui";

const sevCls = (s) =>
  !s ? "text-slate-500" : s >= 9 ? "text-rose-300" : s >= 7 ? "text-orange-300" : s >= 4 ? "text-amber-200" : "text-slate-300";

export default function Vulns({ tick, onAuth }) {
  const [days, setDays] = useState(30);
  const [hl, setHl] = useState(false);
  const [rw, setRw] = useState(false);
  const { data } = useApi("/vulnerabilities", { days, highlight_only: hl, ransomware_only: rw }, tick, onAuth);
  return (
    <Panel
      title="Exploited vulns (KEV)"
      right={
        <>
          <button className={`btn ${hl ? "btn-on" : ""}`} onClick={() => setHl(!hl)}>MS / .NET / IIS</button>
          <button className={`btn ${rw ? "btn-on" : ""}`} onClick={() => setRw(!rw)}>Ransomware</button>
          <select className="inp" value={days} onChange={(e) => setDays(+e.target.value)}>
            <option value={7}>7 d</option><option value={30}>30 d</option><option value={90}>90 d</option><option value={365}>1 yr</option>
          </select>
        </>
      }
      className="h-[560px]"
      bodyClass="overflow-y-auto scroll-thin"
    >
      {data && data.length === 0 ? <Empty>No KEV additions match.</Empty> : (
        <ul className="divide-y divide-slate-800/70">
          {(data || []).map((v) => (
            <li key={v.cve_id} className={`px-4 py-2.5 ${v.highlight ? "border-l-2 border-l-cyan-400 bg-cyan-500/[0.04]" : "border-l-2 border-l-transparent"}`}>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Ext href={`https://nvd.nist.gov/vuln/detail/${v.cve_id}`} className="font-mono text-xs font-semibold text-slate-100">{v.cve_id}</Ext>
                  {v.ransomware_use ? <span className="rounded bg-rose-500/20 px-1 text-[9.5px] font-semibold uppercase text-rose-300">ransomware</span> : null}
                  {v.highlight && <span className="rounded bg-cyan-500/20 px-1 text-[9.5px] font-semibold uppercase text-cyan-200">watch vendor</span>}
                </div>
                <div className="flex items-center gap-3 text-[11px]">
                  {v.cvss != null && <span className={`font-mono ${sevCls(v.cvss)}`}>CVSS {v.cvss}</span>}
                  <span className="text-slate-500">added {fmtDate(v.date_added)}</span>
                </div>
              </div>
              <div className="mt-0.5 text-xs text-slate-300"><span className="font-medium text-slate-200">{v.vendor} {v.product}</span> – {v.name}</div>
              {v.alerts.length > 0 && (
                <div className="mt-1.5 space-y-0.5">
                  {v.alerts.slice(0, 3).map((a) => (
                    <div key={a.url} className="flex items-center gap-1.5 text-[11px]">
                      <SourceTag source={a.source} outlet={a.outlet} />
                      <Ext href={a.url} className="truncate text-slate-400">{a.title}</Ext>
                    </div>
                  ))}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
