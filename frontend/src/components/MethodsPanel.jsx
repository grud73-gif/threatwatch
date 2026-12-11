import { CveChip, mitreUrl, plainName } from "./Method";
import { Empty, Ext, Panel } from "./ui";

function Bar({ label, sub, value, max, suffix, href, title, tone = "bg-cyan-500/70" }) {
  return (
    <div className="grid grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)_44px] items-center gap-2 py-1 text-xs" title={title}>
      <div className="min-w-0">
        <div className="truncate text-slate-200">{href ? <Ext href={href}>{label}</Ext> : label}</div>
        {sub && <div className="truncate text-[10.5px] text-slate-500">{sub}</div>}
      </div>
      <div className="h-2 rounded-full bg-slate-800">
        <div className={`h-2 rounded-full ${tone}`} style={{ width: `${Math.max(2, (value / max) * 100)}%` }} />
      </div>
      <div className="text-right font-mono tabular-nums text-slate-200">{value}{suffix}</div>
    </div>
  );
}

export default function MethodsPanel({ data, windowLabel }) {
  const t = data?.techniques || [];
  const s = data?.sectors || [];
  const maxS = Math.max(1, ...s.map((x) => x.n));
  const pct = data?.total ? Math.round((data.covered / data.total) * 100) : 0;
  return (
    <Panel title={`Method and impact · ${windowLabel}`} bodyClass="grid gap-0 lg:grid-cols-[1.25fr_1fr_1fr]">
      <div className="border-slate-800 p-4 lg:border-r">
        <h3 className="text-sm font-semibold text-slate-100">How the groups get in</h3>
        <p className="mb-2 text-[11px] text-slate-500">
          Share of listings whose group is known to use each way in. Based on {data?.covered?.toLocaleString() ?? "–"} of {data?.total?.toLocaleString() ?? "–"} listings ({pct}%) from groups with a published playbook; one group can use several.
        </p>
        {data && t.length === 0 ? <Empty>No playbooks for the groups in this view.</Empty> : t.map((x) => (
          <Bar key={x.id} label={plainName(x.id, x.name)} sub={`${x.name} ${x.id} · ${x.groups.slice(0, 4).join(", ")}${x.groups.length > 4 ? ` +${x.groups.length - 4}` : ""}`}
            value={x.share} max={100} suffix="%" href={mitreUrl(x.id)}
            title={`${x.listings} listings from ${x.groups.length} groups: ${x.groups.join(", ")}`} />
        ))}
        {data?.unprofiled_groups?.length > 0 && (
          <p className="mt-2 text-[10.5px] text-slate-500">No playbook published for: {data.unprofiled_groups.join(", ")}.</p>
        )}
      </div>
      <div className="border-slate-800 p-4 lg:border-r">
        <h3 className="text-sm font-semibold text-slate-100">Who's impacted</h3>
        <p className="mb-2 text-[11px] text-slate-500">
          Listings by sector. {data?.with_data_size ?? 0} of {data?.total ?? 0} state how much data was taken; click a listing for its detail.
        </p>
        {s.map((x) => <Bar key={x.name} label={x.name} value={x.n} max={maxS} tone={x.name === "Unknown" ? "bg-slate-600" : "bg-amber-400/70"} />)}
        {data?.sectors_other > 0 && <div className="pt-1 text-[11px] text-slate-500">+ {data.sectors_other} in other sectors</div>}
      </div>
      <div className="p-4">
        <h3 className="text-sm font-semibold text-slate-100">Vulnerabilities in their playbooks</h3>
        <p className="mb-2 text-[11px] text-slate-500">CVEs these groups are reported to exploit. KEV = CISA confirms it is exploited in the wild: patch first.</p>
        {data && data.cves.length === 0 ? <Empty>None named for the groups in this view.</Empty> : (
          <ul className="space-y-1.5">
            {(data?.cves || []).map((c) => (
              <li key={c.cve_id}>
                <CveChip c={c} />
                <div className="mt-0.5 text-[10.5px] text-slate-500">used by {c.groups.join(", ")}</div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Panel>
  );
}
