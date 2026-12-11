import { useEffect } from "react";
import { countryName, fmtDate, useApi } from "../api";
import MethodView, { Section } from "./Method";
import { Ext, StatusBadge } from "./ui";

const days = (a, b) => Math.round((new Date(b) - new Date(a)) / 86400000);

function Fact({ label, children }) {
  return (
    <div>
      <div className="text-[10.5px] uppercase tracking-wider text-slate-500">{label}</div>
      <div className="text-sm text-slate-100">{children}</div>
    </div>
  );
}

export default function IncidentDrawer({ id, tick, onClose, onAuth, onGroup }) {
  const { data: i } = useApi(id ? `/incidents/${id}` : null, null, tick, onAuth);
  useEffect(() => {
    const esc = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, []);
  if (!id) return null;
  const gap = i?.attack_date && days(i.attack_date, i.discovered);
  return (
    <div className="fixed inset-0 z-[1000] flex justify-end bg-slate-950/60 backdrop-blur-sm" onClick={onClose}>
      <aside className="flex h-full w-full max-w-2xl flex-col border-l border-slate-800 bg-slate-900 shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <header className="flex items-start justify-between gap-3 border-b border-slate-800 p-4">
          <div className="min-w-0">
            <div className="text-[11px] uppercase tracking-wider text-slate-500">Leak-site listing</div>
            <h3 className="truncate text-xl font-semibold text-slate-50" title={i?.victim}>{i?.victim || "…"}</h3>
            {i && (
              <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <StatusBadge status={i.status} />
                <span>listed by</span>
                <button className="text-cyan-300 hover:underline" onClick={() => onGroup(i.group)}>{i.group}</button>
                <span>on {fmtDate(i.discovered)}</span>
              </div>
            )}
          </div>
          <button className="btn shrink-0" onClick={onClose}>Close</button>
        </header>
        {i && (
          <div className="flex-1 space-y-6 overflow-y-auto p-4 scroll-thin">
            <Section title="What's impacted">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <Fact label="Country">{countryName(i.country)}</Fact>
                <Fact label="Sector">{i.sector || "Unknown"}</Fact>
                <Fact label="Data claimed">{i.data_size || <span className="text-slate-500">not stated</span>}</Fact>
                <Fact label="Website">{i.domain ? <Ext href={`https://${i.domain}`}>{i.domain}</Ext> : <span className="text-slate-500">–</span>}</Fact>
              </div>
              {i.description && (
                <p className="mt-3 text-xs leading-relaxed text-slate-300">
                  {!i.ai_description && <span className="text-slate-500">Group's note on the listing: </span>}
                  {i.description}
                  {i.ai_description && <span className="ml-1 text-[10.5px] text-slate-500">(organisation profile written by AI on ransomware.live; check before relying on it)</span>}
                </p>
              )}
              {i.attack_date && gap > 0 && (
                <p className="mt-2 text-xs text-slate-400">
                  The group dates the attack to <b className="text-slate-200">{fmtDate(i.attack_date)}</b>, {gap} {gap === 1 ? "day" : "days"} before it was posted.
                </p>
              )}
              {i.press?.length > 0 && (
                <div className="mt-3">
                  <div className="mb-1 text-[10.5px] uppercase tracking-wider text-slate-500">Press coverage</div>
                  <ul className="space-y-0.5 text-xs">
                    {i.press.map((p) => <li key={p.url}><Ext href={p.url} className="text-slate-300">{p.title || p.url} ↗</Ext></li>)}
                  </ul>
                </div>
              )}
              {i.notes && <p className="mt-2 text-xs text-slate-300"><span className="text-slate-500">Note:</span> {i.notes}</p>}
              {i.updated_by && (
                <p className="mt-1 text-[11px] text-slate-500">Status last set by {i.updated_by} on {fmtDate(i.updated_at)}.</p>
              )}
            </Section>

            <Section
              title={`How ${i.group} operates`}
              note={`The group's known playbook from published reporting. It is how ${i.group} usually gets in, not a confirmed account of this attack. ${i.group} has listed ${i.group_activity_90d.n} victims in ${i.group_activity_90d.countries} countries in the last 90 days.`}
            >
              <MethodView method={i.method} group={i.group} />
            </Section>

            <p className="border-t border-slate-800 pt-3 text-[10.5px] text-slate-500">
              Listing via <Ext href={i.source_url}>ransomware.live</Ext>. The criminal leak site itself is never linked or contacted, and no leaked data is collected.
            </p>
          </div>
        )}
      </aside>
    </div>
  );
}
