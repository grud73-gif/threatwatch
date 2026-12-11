import { Area, AreaChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { fmtDate, GROUP_COLOURS } from "../api";
import { Empty, Panel } from "./ui";

const EVENT_COLOUR = { ACSC: "#34d399", NCSC: "#818cf8" };

function Tip({ active, payload, label, events }) {
  if (!active || !payload?.length) return null;
  const rows = payload.filter((p) => p.value > 0).sort((a, b) => b.value - a.value);
  const ev = events.filter((e) => e.date === label);
  const total = payload.reduce((s, p) => s + (p.value || 0), 0);
  return (
    <div className="max-w-xs rounded-md border border-slate-700 bg-slate-900/95 p-2.5 text-xs shadow-xl">
      <div className="mb-1 font-semibold text-slate-100">{fmtDate(label)} · {total} listings</div>
      {rows.map((p) => (
        <div key={p.dataKey} className="flex justify-between gap-4">
          <span style={{ color: p.color }}>{p.dataKey}</span><span className="font-mono tabular-nums">{p.value}</span>
        </div>
      ))}
      {ev.length > 0 && (
        <div className="mt-2 border-t border-slate-700 pt-1.5">
          {ev.slice(0, 4).map((e, i) => (
            <div key={i} className="truncate" style={{ color: EVENT_COLOUR[e.source] }}>{e.source}: {e.title}</div>
          ))}
          {ev.length > 4 && <div className="text-slate-500">+{ev.length - 4} more</div>}
        </div>
      )}
    </div>
  );
}

export default function Timeline({ data, windowLabel, onGroup }) {
  const groups = data ? [...data.groups, "other"] : [];
  const events = data?.events || [];
  const eventDays = [...new Map(events.map((e) => [`${e.date}|${e.source}`, e])).values()];
  const empty = data && data.days.every((d) => d.total === 0);
  return (
    <Panel
      title={`New listings per day, by group · ${windowLabel}`}
      right={
        <div className="flex items-center gap-3 text-[11px] text-slate-400">
          <span className="flex items-center gap-1"><i className="inline-block h-3 w-0.5 bg-emerald-400" /> ACSC item</span>
          <span className="flex items-center gap-1"><i className="inline-block h-3 w-0.5 bg-indigo-400" /> NCSC item</span>
        </div>
      }
      className="h-[340px]"
      bodyClass="px-2 pb-2 pt-3"
    >
      {empty ? <Empty /> : (
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data?.days || []} margin={{ top: 14, right: 12, left: -12, bottom: 0 }}>
            <CartesianGrid stroke="#1e293b" vertical={false} />
            <XAxis dataKey="date" tickFormatter={fmtDate} tick={{ fill: "#94a3b8", fontSize: 11 }}
              axisLine={{ stroke: "#334155" }} tickLine={false} minTickGap={24} />
            <YAxis tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={false} tickLine={false} allowDecimals={false} />
            <Tooltip content={<Tip events={events} />} cursor={{ stroke: "#475569" }} />
            {eventDays.map((e) => (
              <ReferenceLine key={`${e.date}${e.source}`} x={e.date} stroke={EVENT_COLOUR[e.source]}
                strokeDasharray="2 3" strokeOpacity={0.7} ifOverflow="hidden"
                label={{ value: e.source[0], position: "top", fill: EVENT_COLOUR[e.source], fontSize: 9 }} />
            ))}
            {groups.map((g, i) => (
              <Area key={g} type="linear" dataKey={g} stackId="1" isAnimationActive={false}
                stroke={g === "other" ? "#475569" : GROUP_COLOURS[i % GROUP_COLOURS.length]}
                fill={g === "other" ? "#334155" : GROUP_COLOURS[i % GROUP_COLOURS.length]}
                fillOpacity={0.35} strokeWidth={1.2}
                onClick={() => g !== "other" && onGroup(g)} />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      )}
    </Panel>
  );
}
