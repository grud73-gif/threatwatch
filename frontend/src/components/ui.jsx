import { STATUS } from "../api";

export function Panel({ title, right, children, className = "", bodyClass = "" }) {
  return (
    <section className={`panel flex min-h-0 flex-col ${className}`}>
      {title && (
        <header className="panel-h">
          <h2 className="panel-t whitespace-nowrap">{title}</h2>
          <div className="flex flex-wrap items-center justify-end gap-1.5">{right}</div>
        </header>
      )}
      <div className={`min-h-0 flex-1 ${bodyClass}`}>{children}</div>
    </section>
  );
}

export function StatusBadge({ status }) {
  const s = STATUS[status] || STATUS.claimed;
  return (
    <span className={`inline-flex whitespace-nowrap rounded border px-1.5 py-px text-[10.5px] font-medium ${s.cls}`}>
      {s.label}
    </span>
  );
}

export function SourceTag({ source, outlet }) {
  const cls =
    source === "ACSC" ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
    : source === "NCSC" ? "bg-indigo-500/15 text-indigo-200 border-indigo-400/40"
    : "bg-slate-700/40 text-slate-300 border-slate-600";
  return (
    <span className={`inline-flex whitespace-nowrap rounded border px-1.5 py-px text-[10.5px] font-medium ${cls}`}>
      {source === "media" ? `Media · ${outlet}` : source}
    </span>
  );
}

export function Empty({ children = "Nothing in this window." }) {
  return <div className="px-4 py-8 text-center text-xs text-slate-500">{children}</div>;
}

export function Delta({ current, previous }) {
  if (previous === 0 && current === 0) return <span className="text-slate-500">no change</span>;
  if (previous === 0) return <span className="text-amber-300">new activity</span>;
  const pct = Math.round(((current - previous) / previous) * 100);
  const up = pct > 0;
  return (
    <span className={up ? "text-rose-300" : pct < 0 ? "text-emerald-300" : "text-slate-400"}>
      {up ? "▲" : pct < 0 ? "▼" : "■"} {Math.abs(pct)}% <span className="text-slate-500">vs previous {previous}</span>
    </span>
  );
}

// Only ordinary web links are ever made clickable. Feed data partly comes from criminal
// leak sites, so anything else (javascript:, data:, Tor addresses) is shown as plain text.
export const safeHref = (href) => {
  try {
    const u = new URL(href);
    return (u.protocol === "https:" || u.protocol === "http:") && !u.hostname.endsWith(".onion") ? u.href : null;
  } catch {
    return null;
  }
};

export const Ext = ({ href, children, className = "" }) => {
  const safe = safeHref(href);
  if (!safe) return <span className={className}>{children}</span>;
  return (
    <a href={safe} target="_blank" rel="noopener noreferrer" className={`hover:text-cyan-300 hover:underline ${className}`}>
      {children}
    </a>
  );
};
