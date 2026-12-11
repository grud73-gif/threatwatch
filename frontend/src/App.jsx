import { useCallback, useEffect, useMemo, useState } from "react";
import { ago, api, AuthError, countryName, useApi } from "./api";
import AlertsFeed from "./components/AlertsFeed";
import GroupDrawer from "./components/GroupDrawer";
import Incidents from "./components/Incidents";
import IncidentDrawer from "./components/IncidentDrawer";
import Leaderboard from "./components/Leaderboard";
import MethodsPanel from "./components/MethodsPanel";
import Overview from "./components/Overview";
import Timeline from "./components/Timeline";
import Vulns from "./components/Vulns";
import Watchlist from "./components/Watchlist";
import { AccountMenu, PasswordDrawer, UsersDrawer } from "./components/Account";
import WorldMap from "./components/WorldMap";

const REFRESH_MS = 60_000;
const WINDOWS = [[1, "24 hours"], [7, "7 days"], [30, "30 days"], [90, "90 days"], [365, "1 year"]];

function Login({ onDone }) {
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [err, setErr] = useState("");
  return (
    <div className="grid h-full place-items-center p-6">
      <form className="panel w-full max-w-sm space-y-3 p-6" onSubmit={async (e) => {
        e.preventDefault();
        try { await api("/login", { method: "POST", body: { username: u, password: p } }); onDone(); }
        catch (x) { setErr(x.message); }
      }}>
        <div>
          <h1 className="text-lg font-semibold text-slate-50">ThreatWatch</h1>
          <p className="text-xs text-slate-400">Ransomware, exploited-vulnerability and government-alert intelligence.</p>
        </div>
        <input className="inp w-full py-2 text-sm" value={u} onChange={(e) => setU(e.target.value)} placeholder="Username or email" autoComplete="username" autoFocus />
        <input className="inp w-full py-2 text-sm" type="password" value={p} onChange={(e) => setP(e.target.value)} placeholder="Password" autoComplete="current-password" />
        {err && <div className="text-xs text-rose-300">{err}</div>}
        <button className="btn btn-on w-full py-2 text-sm" type="submit">Sign in</button>
      </form>
    </div>
  );
}

function SourceHealth({ sources, onPoll }) {
  const dot = { ok: "bg-emerald-400", running: "bg-sky-400 animate-pulse", pending: "bg-slate-500", stale: "bg-amber-400", failing: "bg-rose-500" };
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {(sources || []).map((s) => (
        <button key={s.name} onClick={() => onPoll(s.name)}
          title={`${s.label}: ${s.status}. Last good poll ${ago(s.last_ok)}; every ${s.interval_min} min.${s.last_error ? `\nLast error: ${s.last_error}` : ""}\nClick to poll now.`}
          className={`flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[10.5px] ${["stale", "failing"].includes(s.status) ? "border-amber-500/50 text-amber-200" : "border-slate-700 text-slate-400"} hover:border-slate-500`}>
          <i className={`h-1.5 w-1.5 rounded-full ${dot[s.status] || "bg-slate-500"}`} />
          {s.label}{["stale", "failing"].includes(s.status) ? " · stale" : s.status === "running" ? " · updating" : ""}
        </button>
      ))}
    </div>
  );
}

export default function App() {
  const [authed, setAuthed] = useState(null);
  const [me, setMe] = useState({});
  const [panel, setPanel] = useState("");
  const [tick, setTick] = useState(0);
  const [updated, setUpdated] = useState(new Date());
  const [f, setF] = useState({ days: 30, country: "", group: "", sector: "", status: "", q: "" });
  const [drawer, setDrawer] = useState("");
  const [incident, setIncident] = useState(null);
  const [limit, setLimit] = useState(100);

  const onAuth = useCallback(() => setAuthed(false), []);
  const bump = useCallback(() => { setTick((t) => t + 1); setUpdated(new Date()); }, []);

  useEffect(() => {
    api("/me").then((m) => { setMe(m); setAuthed(true); }).catch((e) => setAuthed(e instanceof AuthError ? false : true));
  }, []);
  useEffect(() => {
    if (authed) api("/me").then(setMe).catch(() => {});
  }, [authed]);
  useEffect(() => {
    if (!authed) return;
    const id = setInterval(bump, REFRESH_MS);
    return () => clearInterval(id);
  }, [authed]);

  const set = (k) => (v) => { setF((x) => ({ ...x, [k]: v })); setLimit(100); };
  const params = useMemo(() => ({ ...f }), [f]);
  const windowLabel = WINDOWS.find(([d]) => d === f.days)?.[1];
  const ov = useApi(authed ? "/overview" : null, params, tick, onAuth);
  const map = useApi(authed ? "/map" : null, params, tick, onAuth);
  const tl = useApi(authed ? "/timeline" : null, params, tick, onAuth);
  const lb = useApi(authed ? "/groups" : null, params, tick, onAuth);
  const inc = useApi(authed ? "/incidents" : null, { ...params, limit }, tick, onAuth);
  const meth = useApi(authed ? "/methods" : null, params, tick, onAuth);
  const opts = useApi(authed ? "/filters" : null, null, tick, onAuth);
  const src = useApi(authed ? "/sources" : null, null, tick, onAuth);

  if (authed === null) return null;
  if (!authed) return <Login onDone={() => { setAuthed(true); bump(); }} />;

  const active = [
    f.country && ["country", countryName(f.country)],
    f.group && ["group", f.group],
    f.sector && ["sector", f.sector],
    f.status && ["status", f.status],
    f.q && ["q", `“${f.q}”`],
  ].filter(Boolean);

  return (
    <div className="mx-auto max-w-[1800px] space-y-3 p-3 md:p-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <svg viewBox="0 0 32 32" className="h-7 w-7"><circle cx="16" cy="16" r="13" fill="none" stroke="#22d3ee" strokeWidth="2.5" /><circle cx="16" cy="16" r="7" fill="none" stroke="#22d3ee" strokeOpacity=".4" /><circle cx="16" cy="16" r="3.5" fill="#fbbf24" /></svg>
          <div>
            <h1 className="text-base font-semibold leading-tight text-slate-50">ThreatWatch</h1>
            <p className="text-[11px] text-slate-500">
              Updated {updated.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })} · refreshes every minute · {ov.data?.total_incidents?.toLocaleString() ?? "–"} listings stored
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <SourceHealth sources={src.data} onPoll={async (n) => { await api(`/sources/${n}/poll`, { method: "POST" }); bump(); }} />
          <button className="btn" onClick={bump}>Refresh</button>
          <AccountMenu me={me} onUsers={() => setPanel("users")} onPassword={() => setPanel("password")}
            onSignOut={async () => { await api("/logout", { method: "POST" }); setAuthed(false); setMe({}); }} />
        </div>
      </header>

      <div className="panel flex flex-wrap items-center gap-2 px-3 py-2">
        <div className="flex gap-1">
          {WINDOWS.map(([d, l]) => (
            <button key={d} className={`btn ${f.days === d ? "btn-on" : ""}`} onClick={() => set("days")(d)}>{l}</button>
          ))}
        </div>
        <span className="mx-1 h-5 w-px bg-slate-800" />
        <button className={`btn ${f.country === "AU" ? "btn-on" : ""}`} onClick={() => set("country")(f.country === "AU" ? "" : "AU")}>Australia</button>
        <button className={`btn ${f.country === "GB" ? "btn-on" : ""}`} onClick={() => set("country")(f.country === "GB" ? "" : "GB")}>United Kingdom</button>
        <select className="inp max-w-[160px]" value={f.country} onChange={(e) => set("country")(e.target.value)}>
          <option value="">All countries</option>
          {(opts.data?.countries || []).map((c) => <option key={c.value} value={c.value}>{countryName(c.value)} ({c.n})</option>)}
        </select>
        <select className="inp max-w-[160px]" value={f.group} onChange={(e) => set("group")(e.target.value)}>
          <option value="">All groups</option>
          {(opts.data?.groups || []).map((c) => <option key={c.value} value={c.value}>{c.value} ({c.n})</option>)}
        </select>
        <select className="inp max-w-[180px]" value={f.sector} onChange={(e) => set("sector")(e.target.value)}>
          <option value="">All sectors</option>
          {(opts.data?.sectors || []).map((c) => <option key={c.value} value={c.value}>{c.value} ({c.n})</option>)}
        </select>
        <select className="inp" value={f.status} onChange={(e) => set("status")(e.target.value)}>
          <option value="">Claimed and confirmed</option>
          <option value="claimed">Claimed only</option>
          <option value="confirmed">Confirmed only</option>
        </select>
        <input className="inp w-40" placeholder="Search victim or domain" value={f.q} onChange={(e) => set("q")(e.target.value)} />
        {active.length > 0 && (
          <div className="ml-auto flex flex-wrap items-center gap-1">
            {active.map(([k, l]) => (
              <button key={k} className="rounded-full bg-cyan-500/15 px-2 py-0.5 text-[11px] text-cyan-200 hover:bg-cyan-500/25" onClick={() => set(k)("")}>{l} ✕</button>
            ))}
            <button className="text-[11px] text-slate-400 hover:text-slate-200" onClick={() => setF({ ...f, country: "", group: "", sector: "", status: "", q: "" })}>Clear all</button>
          </div>
        )}
      </div>

      <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 px-3 py-1.5 text-[11.5px] text-amber-200/90">
        Leak-site listings are <b>claims by criminal groups</b>, not confirmed incidents. Items stay marked <i>Claimed</i> until you record company or official confirmation.
      </div>

      <Overview data={ov.data} focus={f.country} onFocus={set("country")} />

      <div className="grid gap-3 xl:grid-cols-[1fr_380px]">
        <WorldMap data={map.data} focus={f.country} onCountry={set("country")} windowLabel={windowLabel} />
        <Leaderboard data={lb.data} spikes={ov.data?.spikes} windowLabel={windowLabel} onGroup={setDrawer} />
      </div>

      <Timeline data={tl.data} windowLabel={windowLabel} onGroup={setDrawer} />

      <MethodsPanel data={meth.data} windowLabel={windowLabel} />

      <Incidents data={inc.data} windowLabel={windowLabel} onGroup={setDrawer} onCountry={set("country")}
        onSaved={bump} onMore={() => setLimit((l) => l + 200)} onOpen={setIncident} />

      <div className="grid gap-3 lg:grid-cols-2 2xl:grid-cols-3">
        <Vulns tick={tick} onAuth={onAuth} />
        <AlertsFeed tick={tick} onAuth={onAuth} />
        <Watchlist tick={tick} onAuth={onAuth} bump={bump} onSelect={(w) => {
          setLimit(100);
          setF((x) => ({ ...x, days: 365, country: w.kind === "country" ? w.value : "", group: "",
            sector: w.kind === "sector" ? w.value : "", status: "", q: w.kind === "organisation" ? w.value : "" }));
          window.scrollTo({ top: 0, behavior: "smooth" });
        }} />
      </div>

      <footer className="pb-4 pt-2 text-center text-[10.5px] text-slate-600">
        Sources: ransomware.live API, CISA KEV, ACSC, UK NCSC, The Record, BleepingComputer, NVD. Metadata only; no leaked data is collected.
      </footer>

      {panel === "users" && <UsersDrawer me={me} onClose={() => setPanel("")} />}
      {panel === "password" && <PasswordDrawer me={me} onClose={() => setPanel("")} />}

      <IncidentDrawer id={incident} tick={tick} onClose={() => setIncident(null)} onAuth={onAuth}
        onGroup={(g) => { setIncident(null); setDrawer(g); }} />

      <GroupDrawer name={drawer} params={{ days: f.days, country: f.country, sector: f.sector, status: f.status }}
        tick={tick} onClose={() => setDrawer("")} onAuth={onAuth}
        onIncident={(id) => { setDrawer(""); setIncident(id); }} />
    </div>
  );
}
