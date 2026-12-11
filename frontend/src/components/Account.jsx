import { useEffect, useState } from "react";
import { api, ago, fmtDate } from "../api";

function Drawer({ title, onClose, children, width = "max-w-xl" }) {
  useEffect(() => {
    const esc = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, []);
  return (
    <div className="fixed inset-0 z-[1000] flex justify-end bg-slate-950/60 backdrop-blur-sm" onClick={onClose}>
      <aside className={`flex h-full w-full ${width} flex-col border-l border-slate-800 bg-slate-900 shadow-2xl`} onClick={(e) => e.stopPropagation()}>
        <header className="flex items-center justify-between border-b border-slate-800 p-4">
          <h3 className="text-lg font-semibold text-slate-50">{title}</h3>
          <button className="btn" onClick={onClose}>Close</button>
        </header>
        <div className="flex-1 overflow-y-auto p-4 scroll-thin">{children}</div>
      </aside>
    </div>
  );
}

/** Shows a new password once, with a copy button, for the admin to pass on. */
function OneTimePassword({ username, password, onDone }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
      <div className="font-semibold text-amber-200">Password for {username}: shown once</div>
      <p className="mt-1 text-amber-100/80">
        Copy it now and send it to them separately from the web address, e.g. by text or Teams. It isn't stored and can't be shown again.
        They can change it themselves after signing in.
      </p>
      <div className="mt-2 flex items-center gap-2">
        <code className="rounded bg-slate-950 px-2 py-1 font-mono text-sm tracking-wider text-slate-50">{password}</code>
        <button className="btn" onClick={async () => {
          try { await navigator.clipboard.writeText(password); setCopied(true); } catch { setCopied(false); }
        }}>{copied ? "Copied" : "Copy"}</button>
        <button className="btn ml-auto" onClick={onDone}>Done</button>
      </div>
    </div>
  );
}

export function UsersDrawer({ me, onClose }) {
  const [users, setUsers] = useState(null);
  const [form, setForm] = useState({ username: "", display_name: "", role: "member" });
  const [shown, setShown] = useState(null);
  const [err, setErr] = useState("");
  const load = () => api("/users").then(setUsers).catch((e) => setErr(e.message));
  useEffect(() => { load(); }, []);

  const act = async (fn) => {
    setErr("");
    try { await fn(); } catch (e) { setErr(e.message); }
  };

  return (
    <Drawer title="Users" onClose={onClose}>
      <p className="mb-4 text-xs text-slate-400">
        Everyone sees the same dashboard. <b className="text-slate-200">Admins</b> can also add and remove users;
        <b className="text-slate-200"> members</b> can do everything else. Removing someone or resetting their password signs them out straight away.
      </p>

      <form className="mb-4 space-y-2 rounded-lg border border-slate-800 p-3" onSubmit={(e) => {
        e.preventDefault();
        act(async () => {
          const r = await api("/users", { method: "POST", body: form });
          setUsers(r.users); setShown({ username: r.username, password: r.password });
          setForm({ username: "", display_name: "", role: "member" });
        });
      }}>
        <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Add a person</div>
        <div className="flex flex-wrap gap-1.5">
          <input className="inp min-w-[200px] flex-1" placeholder="Username or email, e.g. dana@intelliflo.com" value={form.username}
            onChange={(e) => setForm({ ...form, username: e.target.value })} />
          <input className="inp w-36" placeholder="Name (optional)" value={form.display_name}
            onChange={(e) => setForm({ ...form, display_name: e.target.value })} />
          <select className="inp" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
            <option value="member">Member</option>
            <option value="admin">Admin</option>
          </select>
          <button className="btn btn-on" type="submit" disabled={!form.username.trim()}>Add</button>
        </div>
        <p className="text-[11px] text-slate-500">A strong password is made for them and shown once.</p>
      </form>

      {shown && <div className="mb-4"><OneTimePassword {...shown} onDone={() => setShown(null)} /></div>}
      {err && <div className="mb-3 text-xs text-rose-300">{err}</div>}

      <ul className="divide-y divide-slate-800 text-xs">
        {(users || []).map((u) => (
          <li key={u.username} className="flex flex-wrap items-center justify-between gap-2 py-2">
            <div className="min-w-0">
              <div className="truncate font-medium text-slate-100">
                {u.username} {u.username === me.user && <span className="text-slate-500">(you)</span>}
              </div>
              <div className="text-[10.5px] text-slate-500">
                {u.owner ? "Owner: password set in the server's settings file" : (
                  <>{u.display_name ? `${u.display_name} · ` : ""}added {fmtDate(u.created)}{u.created_by ? ` by ${u.created_by}` : ""} · last signed in {u.last_login ? ago(u.last_login) : "never"}</>
                )}
              </div>
            </div>
            {u.owner ? (
              <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10.5px] text-cyan-200">Admin · owner</span>
            ) : (
              <div className="flex items-center gap-1.5">
                <select className="inp" value={u.role} onChange={(e) => act(async () => setUsers(await api(`/users/${u.id}`, { method: "PATCH", body: { role: e.target.value } })))}>
                  <option value="member">Member</option>
                  <option value="admin">Admin</option>
                </select>
                <button className="btn" onClick={() => act(async () => {
                  const r = await api(`/users/${u.id}/reset-password`, { method: "POST" });
                  setShown({ username: r.username, password: r.password });
                })}>Reset password</button>
                {u.username !== me.user && (
                  <button className="btn hover:border-rose-500/60 hover:text-rose-200" onClick={() => {
                    if (window.confirm(`Remove ${u.username}? They'll be signed out and can't sign in again.`))
                      act(async () => setUsers(await api(`/users/${u.id}`, { method: "DELETE" })));
                  }}>Remove</button>
                )}
              </div>
            )}
          </li>
        ))}
      </ul>
    </Drawer>
  );
}

export function PasswordDrawer({ me, onClose }) {
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [msg, setMsg] = useState("");
  const [ok, setOk] = useState(false);
  return (
    <Drawer title="Change your password" onClose={onClose} width="max-w-md">
      {me.owner ? (
        <p className="text-xs text-slate-300">
          You're signed in as the owner account, whose password lives in the server's settings file. To change it, open the server terminal,
          edit <code>ADMIN_PASSWORD</code> in <code>threatwatch/.env</code>, then run <code>sudo bash threatwatch/deploy/update.sh</code>.
          The hosting guide has the exact steps.
        </p>
      ) : ok ? (
        <p className="text-sm text-emerald-300">Password changed. Any other browsers signed in as you have been signed out.</p>
      ) : (
        <form className="space-y-2" onSubmit={async (e) => {
          e.preventDefault();
          if (next !== again) return setMsg("The new passwords don't match.");
          try { await api("/me/password", { method: "POST", body: { current: cur, new: next } }); setOk(true); }
          catch (x) { setMsg(x.message); }
        }}>
          <input className="inp w-full py-2 text-sm" type="password" placeholder="Current password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} />
          <input className="inp w-full py-2 text-sm" type="password" placeholder="New password (12+ characters)" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
          <input className="inp w-full py-2 text-sm" type="password" placeholder="New password again" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} />
          {msg && <div className="text-xs text-rose-300">{msg}</div>}
          <button className="btn btn-on w-full py-2 text-sm" type="submit">Change password</button>
        </form>
      )}
    </Drawer>
  );
}

export function AccountMenu({ me, onUsers, onPassword, onSignOut }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="relative">
      <button className="btn flex items-center gap-1.5" onClick={() => setOpen(!open)}>
        <span className="grid h-4 w-4 place-items-center rounded-full bg-cyan-500/25 text-[9px] font-bold uppercase text-cyan-200">{(me.user || "?")[0]}</span>
        <span className="max-w-[140px] truncate">{me.user}</span>
        <span className="text-slate-500">▾</span>
      </button>
      {open && (
        <div className="absolute right-0 z-[900] mt-1 w-48 overflow-hidden rounded-md border border-slate-700 bg-slate-900 text-xs shadow-xl" onMouseLeave={() => setOpen(false)}>
          <div className="border-b border-slate-800 px-3 py-2 text-slate-400">Signed in as <b className="text-slate-200">{me.user}</b><br />{me.role === "admin" ? "Admin" : "Member"}</div>
          {me.role === "admin" && <button className="block w-full px-3 py-2 text-left hover:bg-slate-800" onClick={() => { setOpen(false); onUsers(); }}>Users</button>}
          <button className="block w-full px-3 py-2 text-left hover:bg-slate-800" onClick={() => { setOpen(false); onPassword(); }}>Change password</button>
          <button className="block w-full px-3 py-2 text-left hover:bg-slate-800" onClick={() => { setOpen(false); onSignOut(); }}>Sign out</button>
        </div>
      )}
    </div>
  );
}
