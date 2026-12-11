import { useState } from "react";
import { api, countryName, fmtDateTime } from "../api";
import { Empty, Ext, Panel, StatusBadge } from "./ui";

function StatusEditor({ item, onSaved }) {
  const [open, setOpen] = useState(false);
  const [status, setStatus] = useState(item.status);
  const [notes, setNotes] = useState(item.notes || "");
  const [busy, setBusy] = useState(false);
  if (!open)
    return (
      <button onClick={() => setOpen(true)} className="hover:opacity-80"
        title={[item.notes, item.updated_by && `Set by ${item.updated_by}`].filter(Boolean).join(" · ") || "Change status"}>
        <StatusBadge status={item.status} />
        {item.notes && <span className="ml-1 text-[10px] text-slate-500">✎</span>}
      </button>
    );
  return (
    <div className="flex flex-col gap-1">
      <select className="inp" value={status} onChange={(e) => setStatus(e.target.value)}>
        <option value="claimed">Claimed (leak site only)</option>
        <option value="company_confirmed">Company confirmed</option>
        <option value="officially_confirmed">Officially confirmed</option>
      </select>
      <input className="inp" placeholder="Evidence or link" value={notes} onChange={(e) => setNotes(e.target.value)} />
      <div className="flex gap-1">
        <button className="btn btn-on" disabled={busy} onClick={async () => {
          setBusy(true);
          await api(`/incidents/${item.id}`, { method: "PATCH", body: { status, notes } });
          setBusy(false); setOpen(false); onSaved();
        }}>Save</button>
        <button className="btn" onClick={() => setOpen(false)}>Cancel</button>
      </div>
    </div>
  );
}

export default function Incidents({ data, windowLabel, onGroup, onCountry, onSaved, onMore, onOpen }) {
  return (
    <Panel
      title={`Latest listings · ${windowLabel}`}
      right={data && <span className="text-[11px] text-slate-400">{data.items.length} of {data.total.toLocaleString()}</span>}
      className="h-[480px]"
      bodyClass="overflow-auto scroll-thin"
    >
      {data && data.total === 0 ? <Empty /> : (
        <table className="w-full text-xs">
          <thead className="sticky top-0 z-10 bg-slate-900 text-[10.5px] uppercase tracking-wider text-slate-500">
            <tr>
              <th className="px-3 py-2 text-left font-medium">Discovered</th>
              <th className="py-2 text-left font-medium">Victim</th>
              <th className="py-2 text-left font-medium">Country</th>
              <th className="py-2 text-left font-medium">Sector</th>
              <th className="py-2 text-left font-medium">Group</th>
              <th className="py-2 text-left font-medium">Status</th>
              <th className="px-3 py-2 text-left font-medium">Source</th>
            </tr>
          </thead>
          <tbody>
            {(data?.items || []).map((i) => (
              <tr key={i.id} className="border-t border-slate-800/70 align-top hover:bg-slate-800/30">
                <td className="whitespace-nowrap px-3 py-1.5 font-mono text-[11px] text-slate-400">{fmtDateTime(i.discovered)}</td>
                <td className="max-w-[280px] py-1.5 pr-2">
                  <button className="block max-w-full text-left" onClick={() => onOpen(i.id)} title="What's impacted and how this group operates">
                    <div className="truncate font-medium text-slate-100 hover:text-cyan-300">{i.victim}</div>
                    <div className="truncate text-[10.5px] text-slate-500">
                      {[i.domain, i.data_size && `${i.data_size} claimed`].filter(Boolean).join(" · ")}
                      <span className="ml-1 text-cyan-400/70">details ›</span>
                    </div>
                  </button>
                </td>
                <td className="whitespace-nowrap py-1.5 pr-2">
                  <button className="hover:text-cyan-300" onClick={() => i.country && onCountry(i.country)}>{countryName(i.country)}</button>
                </td>
                <td className="max-w-[160px] truncate py-1.5 pr-2 text-slate-300" title={i.sector}>{i.sector || "–"}</td>
                <td className="py-1.5 pr-2"><button className="text-cyan-300 hover:underline" onClick={() => onGroup(i.group)}>{i.group}</button></td>
                <td className="py-1.5 pr-2"><StatusEditor item={i} onSaved={onSaved} /></td>
                <td className="whitespace-nowrap px-3 py-1.5 text-slate-400"><Ext href={i.source_url}>{i.source} ↗</Ext></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {data && data.items.length < data.total && (
        <div className="p-2 text-center"><button className="btn" onClick={onMore}>Show more</button></div>
      )}
    </Panel>
  );
}
