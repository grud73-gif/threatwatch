import { useState } from "react";
import { fmtDateTime, useApi } from "../api";
import { Empty, Ext, Panel, SourceTag } from "./ui";

const FILTERS = [
  ["", "All"],
  ["ACSC,NCSC", "Official"],
  ["ACSC", "ACSC"],
  ["NCSC", "NCSC"],
  ["media", "Media"],
];

export default function AlertsFeed({ tick, onAuth }) {
  const [source, setSource] = useState("");
  const [q, setQ] = useState("");
  const { data } = useApi("/alerts", { days: 30, source, q }, tick, onAuth);
  return (
    <Panel
      title="Alerts feed"
      right={
        <>
          {FILTERS.map(([v, l]) => (
            <button key={l} className={`btn ${source === v ? "btn-on" : ""}`} onClick={() => setSource(v)}>{l}</button>
          ))}
          <input className="inp w-20" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} />
        </>
      }
      className="h-[560px]"
      bodyClass="overflow-y-auto scroll-thin"
    >
      {data && data.length === 0 ? <Empty>No items in the last 30 days.</Empty> : (
        <ul className="divide-y divide-slate-800/70">
          {(data || []).map((a) => (
            <li key={a.id} className="px-4 py-2.5">
              <div className="flex items-center justify-between gap-2">
                <SourceTag source={a.source} outlet={a.outlet} />
                <span className="font-mono text-[10.5px] text-slate-500">{fmtDateTime(a.published)}</span>
              </div>
              <Ext href={a.url} className="mt-1 block text-[13px] font-medium leading-snug text-slate-100">{a.title}</Ext>
              {a.summary && <p className="mt-0.5 line-clamp-2 text-xs text-slate-400">{a.summary}</p>}
              {a.linked_cves && (
                <div className="mt-1 flex flex-wrap gap-1">
                  {a.linked_cves.split(",").map((c) => (
                    <span key={c} className="rounded bg-slate-800 px-1 font-mono text-[10px] text-cyan-200">{c}</span>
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
