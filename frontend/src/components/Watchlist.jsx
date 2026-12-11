import { useState } from "react";
import { api, countryName, fmtDate, fmtDateTime, useApi } from "../api";
import { Empty, Panel } from "./ui";

function AliasEditor({ watch, onSaved }) {
  const [open, setOpen] = useState(false);
  const [value, setValue] = useState(watch.aliases || "");
  if (!open)
    return (
      <button className="text-left text-[10.5px] text-slate-500 hover:text-cyan-300" onClick={() => setOpen(true)}
        title="Edit the other names and websites this watch matches">
        {watch.aliases ? `also: ${watch.aliases}` : "+ other names / websites"}
      </button>
    );
  return (
    <form className="mt-1 flex gap-1" onSubmit={async (e) => {
      e.preventDefault();
      await api(`/watchlist/${watch.id}`, { method: "PATCH", body: { aliases: value } });
      setOpen(false); onSaved();
    }}>
      <input autoFocus className="inp flex-1" value={value} onChange={(e) => setValue(e.target.value)}
        placeholder="e.g. hl.co.uk, Hargreaves Lansdown" />
      <button className="btn btn-on" type="submit">Save</button>
      <button className="btn" type="button" onClick={() => setOpen(false)}>Cancel</button>
    </form>
  );
}

export default function Watchlist({ tick, onAuth, bump, onSelect }) {
  const { data: watches } = useApi("/watchlist", {}, tick, onAuth);
  const { data: notes } = useApi("/notifications", { limit: 30 }, tick, onAuth);
  const [kind, setKind] = useState("organisation");
  const [value, setValue] = useState("");
  const [aliases, setAliases] = useState("");
  const [msg, setMsg] = useState("");

  const add = async (e) => {
    e.preventDefault();
    if (!value.trim()) return;
    await api("/watchlist", { method: "POST", body: { kind, value, aliases } });
    setValue(""); setAliases(""); bump();
  };

  return (
    <Panel
      title="Watchlist and notifications"
      right={
        <button className="btn" onClick={async () => {
          const r = await api("/notifications/test-spike", { method: "POST" });
          setMsg(`Test sent: ${r.delivered}`); bump();
        }}>Send test spike</button>
      }
      className="h-[560px]"
      bodyClass="flex flex-col overflow-hidden"
    >
      <form onSubmit={add} className="space-y-1.5 border-b border-slate-800 p-3">
        <div className="flex gap-1.5">
          <select className="inp" value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="organisation">Organisation</option>
            <option value="sector">Sector</option>
            <option value="country">Country (ISO code)</option>
          </select>
          <input className="inp flex-1" value={value} onChange={(e) => setValue(e.target.value)}
            placeholder={kind === "country" ? "AU" : kind === "sector" ? "Financial Services" : "Company name"} />
          <button className="btn btn-on" type="submit">Add</button>
        </div>
        {kind === "organisation" && (
          <input className="inp w-full" value={aliases} onChange={(e) => setAliases(e.target.value)}
            placeholder="Other names and websites, comma-separated (e.g. hl.co.uk, HL)" />
        )}
      </form>
      <div className="max-h-[45%] overflow-y-auto border-b border-slate-800 scroll-thin">
        {watches && watches.length === 0 ? <Empty>No watches yet. New listings matching a watch are flagged and notified.</Empty> : (
          <ul className="divide-y divide-slate-800/70 text-xs">
            {(watches || []).map((w) => (
              <li key={w.id} className="flex items-start justify-between gap-2 px-3 py-1.5">
                <div className="min-w-0">
                  <button className="text-left hover:text-cyan-300" title="Show its listings from the last year"
                    onClick={() => onSelect(w)}>
                    <span className="mr-2 text-[10px] uppercase tracking-wider text-slate-500">{w.kind}</span>
                    <span className="text-slate-100">{w.kind === "country" ? `${countryName(w.value)} (${w.value})` : w.value}</span>
                  </button>
                  {w.kind === "organisation" && <div><AliasEditor watch={w} onSaved={bump} /></div>}
                </div>
                <span className="flex shrink-0 items-center gap-3">
                  <span className={w.matches_30d ? "text-amber-300" : w.matches_12m ? "text-amber-200/70" : "text-slate-500"}
                    title={`${w.matches_30d} in the last 30 days, ${w.matches_12m} in the last 12 months`}>
                    {w.matches_12m ? `${w.matches_12m} in 12 mo · last ${fmtDate(w.last_match)}` : "no listings, 12 mo"}
                  </span>
                  <button className="text-slate-500 hover:text-rose-300" title="Remove"
                    onClick={async () => { await api(`/watchlist/${w.id}`, { method: "DELETE" }); bump(); }}>✕</button>
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="flex items-center justify-between px-3 pt-2 text-[10.5px] uppercase tracking-wider text-slate-500">
        <span>Recent notifications</span>
        <span className="normal-case tracking-normal">
          {notes?.channels?.length ? `Sending to ${notes.channels.join(", ")}` : "No channel set in .env: shown here only"}
        </span>
      </div>
      {msg && <div className="px-3 pt-1 text-[11px] text-cyan-300">{msg}</div>}
      <ul className="flex-1 divide-y divide-slate-800/70 overflow-y-auto text-xs scroll-thin">
        {(notes?.items || []).map((n) => (
          <li key={n.id} className="px-3 py-1.5">
            <div className="flex justify-between gap-2">
              <span className={n.kind === "spike" ? "text-rose-300" : n.kind === "watchlist" ? "text-amber-300" : "text-slate-400"}>
                {n.message.split("\n")[0]}
              </span>
              <span className="shrink-0 font-mono text-[10.5px] text-slate-500">{fmtDateTime(n.created)}</span>
            </div>
          </li>
        ))}
      </ul>
    </Panel>
  );
}
