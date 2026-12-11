"""ThreatWatch REST API, and the dashboard itself when frontend/dist is present."""
try:  # use the operating system's certificate store (works behind corporate TLS inspection)
    import truststore
    truststore.inject_into_ssl()
except Exception:
    pass

import logging
import os
from pathlib import Path
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import analytics, auth, db, scheduler
from .config import settings
from .notify import channels, notify

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

STATUSES = ("claimed", "company_confirmed", "officially_confirmed")


@asynccontextmanager
async def lifespan(app: FastAPI):
    if db._conn is None:
        db.init()
    if settings.run_scheduler:
        scheduler.start()
    yield
    scheduler.stop()


# Browser security policy for every response. Scripts, data and fonts only from this site;
# inline styles are allowed because the charts and map set them.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; font-src 'self'; manifest-src 'self'; "
        "worker-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
}

_api_docs = os.getenv("ENABLE_API_DOCS", "false").lower() == "true"
app = FastAPI(title="ThreatWatch", version="1.1", lifespan=lifespan,
              docs_url="/api/docs" if _api_docs else None, redoc_url=None,
              openapi_url="/api/openapi.json" if _api_docs else None)
User = Depends(auth.require_user)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    return response


# ---------- helpers ----------

def ago(days: float = 0, hours: float = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days, hours=hours)).isoformat(timespec="seconds")


def incident_where(days: float | None = None, country: str | None = None, group: str | None = None,
                   sector: str | None = None, status: str | None = None, q: str | None = None,
                   since: str | None = None):
    where, params = ["1=1"], []
    if since:
        where.append("discovered >= ?"); params.append(since)
    elif days:
        where.append("discovered >= ?"); params.append(ago(days=days))
    if country:
        codes = [c.strip().upper() for c in country.split(",") if c.strip()]
        where.append(f"country IN ({','.join('?' * len(codes))})"); params += codes
    if group:
        where.append("grp = ?"); params.append(group.lower())
    if sector:
        where.append("sector = ?"); params.append(sector)
    if status == "claimed":
        where.append("status = 'claimed'")
    elif status == "confirmed":
        where.append("status != 'claimed'")
    elif status in STATUSES:
        where.append("status = ?"); params.append(status)
    if q:
        # A search for a watched organisation also finds its other names and domains,
        # e.g. "Hargreaves" finds the listing posted as hl.co.uk.
        terms = {q.strip()}
        for w in db.rows("SELECT value, aliases FROM watchlist WHERE kind='organisation' AND (value LIKE ? OR aliases LIKE ?)",
                         (f"%{q}%", f"%{q}%")):
            terms |= set(analytics.watch_terms(w))
        clause = " OR ".join(["victim LIKE ? OR domain LIKE ?"] * len(terms))
        where.append(f"({clause})")
        for t in terms:
            params += [f"%{t}%", f"%{t}%"]
    return " AND ".join(where), params


class Filters(BaseModel):
    days: float = 30
    country: str | None = None
    group: str | None = None
    sector: str | None = None
    status: str | None = None
    q: str | None = None


def filters(days: float = Query(30, ge=0.04, le=3650), country: str | None = None,
            group: str | None = None, sector: str | None = None, status: str | None = None,
            q: str | None = None) -> Filters:
    return Filters(days=days, country=country, group=group, sector=sector, status=status, q=q)


# ---------- auth ----------

class Login(BaseModel):
    username: str
    password: str


@app.post("/api/login")
def login(body: Login, request: Request, response: Response):
    ip = request.client.host if request.client else "unknown"
    if auth.too_many_attempts(ip):
        raise HTTPException(429, "Too many wrong attempts. Try again in 15 minutes.")
    account = auth.check_credentials(body.username, body.password)
    if not account:
        auth.record_failure(ip)
        raise HTTPException(401, "Wrong username or password")
    auth.clear_failures(ip)
    response.set_cookie(auth.COOKIE, auth.make_token(account), httponly=True,
                        secure=auth.COOKIE_SECURE, samesite="strict",
                        max_age=settings.session_hours * 3600)
    return {"user": account["username"], "role": account["role"]}


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie(auth.COOKIE)
    return {"ok": True}


@app.get("/api/me")
def me(account: dict = Depends(auth.current_account)):
    return {"user": account["username"], "role": account["role"], "owner": account.get("owner", False),
            "auth_disabled": auth.AUTH_DISABLED}


class PasswordChange(BaseModel):
    current: str
    new: str


@app.post("/api/me/password")
def change_own_password(body: PasswordChange, response: Response,
                        account: dict = Depends(auth.current_account)):
    if account.get("owner"):
        raise HTTPException(400, "The owner password is set in the server's .env file. "
                                 "Change ADMIN_PASSWORD there, then run the update command.")
    if not auth.check_credentials(account["username"], body.current):
        raise HTTPException(400, "Your current password isn't right.")
    if problem := auth.password_problem(body.new):
        raise HTTPException(400, problem)
    with db.tx() as conn:
        conn.execute("UPDATE users SET password_hash=? WHERE username=?",
                     (auth.hash_password(body.new), account["username"]))
    # keep this browser signed in; every other session for this user ends
    response.set_cookie(auth.COOKIE, auth.make_token(account["username"]), httponly=True,
                        secure=auth.COOKIE_SECURE, samesite="strict",
                        max_age=settings.session_hours * 3600)
    return {"ok": True}


# ---------- users (admins only) ----------

class NewUser(BaseModel):
    username: str
    display_name: str | None = None
    role: Literal["admin", "member"] = "member"


class UserUpdate(BaseModel):
    role: Literal["admin", "member"] | None = None
    display_name: str | None = None


def _user_list() -> list[dict]:
    owner = auth.owner_name()
    rows = [{"id": 0, "username": owner, "display_name": "Owner (from server settings)", "role": "admin",
             "created": None, "created_by": None, "last_login": None, "owner": True}]
    rows += [dict(r, owner=False) for r in db.rows(
        "SELECT id, username, display_name, role, created, created_by, last_login FROM users ORDER BY username")]
    return rows


@app.get("/api/users")
def list_users(admin: dict = Depends(auth.require_admin)):
    return _user_list()


@app.post("/api/users")
def add_user(body: NewUser, admin: dict = Depends(auth.require_admin)):
    username = auth.clean_username(body.username)
    if not auth.USERNAME_RE.match(username):
        raise HTTPException(400, "Use 2-64 letters, numbers or . _ @ + - (an email address works well).")
    if username == auth.owner_name() or db.one("SELECT 1 FROM users WHERE username=?", (username,)):
        raise HTTPException(400, "That username is already taken.")
    password = auth.generate_password()
    with db.tx() as conn:
        conn.execute(
            """INSERT INTO users (username, display_name, role, password_hash, created, created_by)
               VALUES (?,?,?,?,?,?)""",
            (username, (body.display_name or "").strip()[:80] or None, body.role,
             auth.hash_password(password), db.utcnow(), admin["username"]))
    # The password is returned once, for the admin to pass on. It is never stored.
    return {"username": username, "password": password, "users": _user_list()}


@app.post("/api/users/{user_id}/reset-password")
def reset_password(user_id: int, admin: dict = Depends(auth.require_admin)):
    row = db.one("SELECT username FROM users WHERE id=?", (user_id,))
    if not row:
        raise HTTPException(404, "No such user")
    password = auth.generate_password()
    with db.tx() as conn:
        conn.execute("UPDATE users SET password_hash=? WHERE id=?", (auth.hash_password(password), user_id))
    return {"username": row["username"], "password": password}


@app.patch("/api/users/{user_id}")
def update_user(user_id: int, body: UserUpdate, admin: dict = Depends(auth.require_admin)):
    if not db.one("SELECT 1 FROM users WHERE id=?", (user_id,)):
        raise HTTPException(404, "No such user")
    with db.tx() as conn:
        if body.role:
            conn.execute("UPDATE users SET role=? WHERE id=?", (body.role, user_id))
        if body.display_name is not None:
            conn.execute("UPDATE users SET display_name=? WHERE id=?", (body.display_name.strip()[:80] or None, user_id))
    return _user_list()


@app.delete("/api/users/{user_id}")
def remove_user(user_id: int, admin: dict = Depends(auth.require_admin)):
    row = db.one("SELECT username FROM users WHERE id=?", (user_id,))
    if not row:
        raise HTTPException(404, "No such user")
    if row["username"] == admin["username"]:
        raise HTTPException(400, "You can't remove yourself.")
    with db.tx() as conn:
        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
    return _user_list()


@app.get("/api/health")
def health():
    return {"ok": True, "time": db.utcnow()}


# ---------- overview ----------

@app.get("/api/overview")
def overview(f: Filters = Depends(filters), user: str = User):
    def count(table, col, start, end, extra="1=1", params=()):
        return db.one(f"SELECT COUNT(*) n FROM {table} WHERE {col} >= ? AND {col} < ? AND {extra}",
                      (start, end, *params))["n"]

    now = datetime.now(timezone.utc)
    base_where, base_params = incident_where(country=f.country, group=f.group, sector=f.sector,
                                             status=f.status, q=f.q)
    windows = {"24h": 1, "7d": 7, "30d": 30}
    out = {"incidents": {}, "kev": {}, "alerts": {}}
    for label, d in windows.items():
        cur_start = (now - timedelta(days=d)).isoformat(timespec="seconds")
        prev_start = (now - timedelta(days=2 * d)).isoformat(timespec="seconds")
        end = (now + timedelta(minutes=1)).isoformat(timespec="seconds")
        cur = count("incidents", "discovered", cur_start, end, base_where, base_params)
        prev = count("incidents", "discovered", prev_start, cur_start, base_where, base_params)
        out["incidents"][label] = {"current": cur, "previous": prev}
        # KEV dates are days, alerts are timestamps
        out["kev"][label] = {
            "current": count("vulnerabilities", "date_added", cur_start[:10], "9999-12-31"),
            "previous": count("vulnerabilities", "date_added", prev_start[:10], cur_start[:10]),
        }
        out["alerts"][label] = {
            "current": count("alerts", "published", cur_start, end, "source != 'media'"),
            "previous": count("alerts", "published", prev_start, cur_start, "source != 'media'"),
        }
    out["focus"] = {
        c: {
            "7d": db.one("SELECT COUNT(*) n FROM incidents WHERE country=? AND discovered>=?", (c, ago(days=7)))["n"],
            "30d": db.one("SELECT COUNT(*) n FROM incidents WHERE country=? AND discovered>=?", (c, ago(days=30)))["n"],
        } for c in ("AU", "GB")
    }
    out["spikes"] = analytics.spike_candidates()
    out["total_incidents"] = db.one("SELECT COUNT(*) n FROM incidents")["n"]
    return out


# ---------- incidents ----------

@app.get("/api/incidents")
def incidents(f: Filters = Depends(filters), limit: int = Query(100, le=1000), offset: int = 0,
              user: str = User):
    where, params = incident_where(f.days, f.country, f.group, f.sector, f.status, f.q)
    total = db.one(f"SELECT COUNT(*) n FROM incidents WHERE {where}", params)["n"]
    items = db.rows(
        f"""SELECT id, victim, country, sector, grp AS "group", discovered, source, source_url,
                   domain, status, notes, data_size, updated_by, updated_at FROM incidents WHERE {where}
            ORDER BY discovered DESC LIMIT ? OFFSET ?""",
        (*params, limit, offset),
    )
    return {"total": total, "items": items}


class IncidentUpdate(BaseModel):
    status: Literal["claimed", "company_confirmed", "officially_confirmed"] | None = None
    notes: str | None = None


@app.patch("/api/incidents/{incident_id}")
def update_incident(incident_id: int, body: IncidentUpdate, user: str = User):
    if not db.one("SELECT id FROM incidents WHERE id=?", (incident_id,)):
        raise HTTPException(404, "No such incident")
    with db.tx() as conn:
        if body.status:
            conn.execute("UPDATE incidents SET status=? WHERE id=?", (body.status, incident_id))
        if body.notes is not None:
            conn.execute("UPDATE incidents SET notes=? WHERE id=?", (body.notes[:2000], incident_id))
        conn.execute("UPDATE incidents SET updated_by=?, updated_at=? WHERE id=?",
                     (user, db.utcnow(), incident_id))
    return db.one("SELECT * FROM incidents WHERE id=?", (incident_id,))


@app.get("/api/map")
def map_data(f: Filters = Depends(filters), user: str = User):
    where, params = incident_where(f.days, f.country, f.group, f.sector, f.status, f.q)
    return db.rows(
        f"""SELECT country, COUNT(*) AS count,
                   SUM(status='claimed') AS claimed, SUM(status!='claimed') AS confirmed
            FROM incidents WHERE {where} AND country IS NOT NULL
            GROUP BY country ORDER BY count DESC""",
        params,
    )


@app.get("/api/timeline")
def timeline(f: Filters = Depends(filters), top: int = Query(8, le=20), user: str = User):
    where, params = incident_where(f.days, f.country, f.group, f.sector, f.status, f.q)
    top_groups = [r["grp"] for r in db.rows(
        f"SELECT grp, COUNT(*) n FROM incidents WHERE {where} GROUP BY grp ORDER BY n DESC LIMIT ?",
        (*params, top))]
    counts = db.rows(
        f"SELECT discovered_day AS day, grp, COUNT(*) n FROM incidents WHERE {where} GROUP BY day, grp",
        params,
    )
    start = datetime.now(timezone.utc).date() - timedelta(days=int(f.days) - 1 if f.days >= 1 else 0)
    days = {}
    d = start
    while d <= datetime.now(timezone.utc).date():
        days[d.isoformat()] = {"date": d.isoformat(), **{g: 0 for g in top_groups}, "other": 0, "total": 0}
        d += timedelta(days=1)
    for c in counts:
        row = days.get(c["day"])
        if not row:
            continue
        row[c["grp"] if c["grp"] in top_groups else "other"] += c["n"]
        row["total"] += c["n"]
    # Official alerts as timeline events; follow the country focus (ACSC for AU, NCSC for GB).
    official = ["ACSC", "NCSC"]
    if f.country and f.country.upper() == "AU":
        official = ["ACSC"]
    elif f.country and f.country.upper() == "GB":
        official = ["NCSC"]
    events = db.rows(
        f"""SELECT substr(published,1,10) AS date, source, title, url FROM alerts
           WHERE source IN ({','.join('?' * len(official))}) AND published >= ? ORDER BY published""",
        (*official, start.isoformat()),
    )
    return {"groups": top_groups, "days": list(days.values()), "events": events}


# ---------- method and impact ----------

INITIAL_ACCESS = "TA0001"


def _json(v, default):
    import json
    try:
        return json.loads(v) if v else default
    except ValueError:
        return default


def group_profile(g: dict | None) -> dict:
    """A group's known playbook, shaped for display, with its CVEs checked against KEV."""
    if not g:
        return {"has_profile": False}
    ttps = _json(g.get("ttps"), [])
    tools = _json(g.get("tools"), {})
    cves = [c for c in (g.get("cves") or "").split(",") if c]
    kev = {v["cve_id"]: v for v in db.rows(
        f"SELECT cve_id, vendor, product, date_added, ransomware_use, cvss FROM vulnerabilities WHERE cve_id IN ({','.join('?' * len(cves))})",
        cves)} if cves else {}
    initial = next((t["techniques"] for t in ttps if t.get("tactic_id") == INITIAL_ACCESS), [])
    return {
        "has_profile": bool(ttps or tools or cves),
        "checked": g.get("profile_checked") is not None,
        "profile_url": g.get("profile_url") or f"https://www.ransomware.live/group/{g['name']}",
        "initial_access": initial,
        "tactics": [t for t in ttps if t.get("tactic_id") != INITIAL_ACCESS],
        "tools": tools,
        "cves": [{"cve_id": c, "in_kev": c in kev, **(kev.get(c) or {})} for c in cves],
    }


def _technique_base(t: dict) -> tuple[str, str]:
    tid = (t.get("id") or "").split(".")[0]
    name = (t.get("name") or tid).split(":")[0].strip()
    return tid, name


@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: int, user: str = User):
    i = db.one("""SELECT id, victim, country, sector, grp AS "group", discovered, attack_date, source,
                         source_url, domain, status, notes, description, data_size, press,
                         updated_by, updated_at
                  FROM incidents WHERE id=?""", (incident_id,))
    if not i:
        raise HTTPException(404, "No such incident")
    i["press"] = _json(i["press"], [])
    i["ai_description"] = bool(i["description"] and i["description"].startswith("[AI generated]"))
    if i["ai_description"]:
        i["description"] = i["description"].replace("[AI generated]", "", 1).strip()
    i["method"] = group_profile(db.one("SELECT * FROM groups WHERE name=?", (i["group"],)))
    others = db.rows("""SELECT COUNT(*) n, COUNT(DISTINCT country) countries FROM incidents
                        WHERE grp=? AND discovered >= ?""", (i["group"], ago(days=90)))[0]
    i["group_activity_90d"] = others
    return i


@app.get("/api/methods")
def methods(f: Filters = Depends(filters), user: str = User):
    """How the groups behind the filtered listings are known to get in, and who is hit.

    Each listing counts toward every initial-access technique in its group's published
    playbook: this is the group's known method, not a confirmed cause for that victim."""
    where, params = incident_where(f.days, f.country, f.group, f.sector, f.status, f.q)
    by_group = {r["grp"]: r["n"] for r in db.rows(
        f"SELECT grp, COUNT(*) n FROM incidents WHERE {where} GROUP BY grp", params)}
    total = sum(by_group.values())
    profiles = {g["name"]: g for g in db.rows(
        f"SELECT name, ttps, cves, profile_checked FROM groups WHERE name IN ({','.join('?' * len(by_group))})",
        list(by_group))} if by_group else {}
    techniques: dict[str, dict] = {}
    covered = 0
    cve_groups: dict[str, set] = {}
    for grp, n in by_group.items():
        g = profiles.get(grp) or {}
        ttps = _json(g.get("ttps"), [])
        initial = next((t["techniques"] for t in ttps if t.get("tactic_id") == INITIAL_ACCESS), [])
        if initial:
            covered += n
        seen = set()
        for t in initial:
            tid, name = _technique_base(t)
            if tid in seen:
                continue
            seen.add(tid)
            e = techniques.setdefault(tid, {"id": tid, "name": name, "listings": 0, "groups": []})
            e["listings"] += n
            e["groups"].append(grp)
        for c in (g.get("cves") or "").split(","):
            if c:
                cve_groups.setdefault(c, set()).add(grp)
    tech = sorted(techniques.values(), key=lambda x: -x["listings"])
    for t in tech:
        t["share"] = round(t["listings"] / covered * 100) if covered else 0
        t["groups"] = sorted(t["groups"], key=lambda g: -by_group[g])
    sectors = db.rows(
        f"""SELECT COALESCE(sector, 'Unknown') AS name, COUNT(*) n FROM incidents WHERE {where}
            GROUP BY 1 ORDER BY n DESC""", params)
    kev = {v["cve_id"]: v for v in db.rows(
        f"SELECT cve_id, vendor, product, ransomware_use FROM vulnerabilities WHERE cve_id IN ({','.join('?' * len(cve_groups))})",
        list(cve_groups))} if cve_groups else {}
    cves = sorted(
        [{"cve_id": c, "groups": sorted(gs), "in_kev": c in kev, **(kev.get(c) or {})} for c, gs in cve_groups.items()],
        key=lambda x: (-len(x["groups"]), x["cve_id"]))
    sized = db.one(f"SELECT COUNT(*) n FROM incidents WHERE {where} AND data_size IS NOT NULL", params)["n"]
    return {
        "total": total,
        "covered": covered,
        "unprofiled_groups": sorted([g for g in by_group if not _json((profiles.get(g) or {}).get("ttps"), [])],
                                    key=lambda g: -by_group[g])[:10],
        "techniques": tech[:12],
        "sectors": sectors[:10],
        "sectors_other": sum(s["n"] for s in sectors[10:]),
        "cves": cves[:20],
        "with_data_size": sized,
    }


# ---------- groups ----------

@app.get("/api/groups")
def groups(f: Filters = Depends(filters), limit: int = Query(25, le=200), user: str = User):
    now = datetime.now(timezone.utc)
    cur_start = (now - timedelta(days=f.days)).isoformat(timespec="seconds")
    prev_start = (now - timedelta(days=2 * f.days)).isoformat(timespec="seconds")
    where, params = incident_where(None, f.country, None, f.sector, f.status, f.q)
    rows_ = db.rows(
        f"""SELECT grp AS name,
                   SUM(discovered >= ?) AS current,
                   SUM(discovered < ? AND discovered >= ?) AS previous,
                   COUNT(DISTINCT CASE WHEN discovered >= ? THEN country END) AS countries,
                   MAX(discovered) AS last_seen
            FROM incidents WHERE {where} AND discovered >= ?
            GROUP BY grp HAVING current > 0 ORDER BY current DESC LIMIT ?""",
        (cur_start, cur_start, prev_start, cur_start, *params, prev_start, limit),
    )
    meta = {g["name"]: g for g in db.rows("SELECT name, aliases, count_7d, count_30d, count_90d FROM groups")}
    for r in rows_:
        prev, cur = r["previous"] or 0, r["current"]
        r["trend"] = "new" if prev == 0 else ("up" if cur > prev * 1.1 else "down" if cur < prev * 0.9 else "flat")
        r["change_pct"] = None if prev == 0 else round((cur - prev) / prev * 100)
        r.update({k: meta.get(r["name"], {}).get(k) for k in ("aliases", "count_7d", "count_30d", "count_90d")})
    return rows_


@app.get("/api/groups/{name}")
def group_detail(name: str, f: Filters = Depends(filters), user: str = User):
    g = db.one("SELECT * FROM groups WHERE name=?", (name.lower(),))
    if not g:
        raise HTTPException(404, "Unknown group")
    where, params = incident_where(f.days, f.country, name, f.sector, f.status, f.q)
    g["victims"] = db.rows(
        f"""SELECT id, victim, country, sector, discovered, status, source_url FROM incidents
            WHERE {where} ORDER BY discovered DESC LIMIT 200""", params)
    g["sectors"] = db.rows(
        f"SELECT COALESCE(sector,'Unknown') AS name, COUNT(*) n FROM incidents WHERE {where} GROUP BY 1 ORDER BY n DESC LIMIT 12",
        params)
    g["countries"] = db.rows(
        f"SELECT COALESCE(country,'??') AS name, COUNT(*) n FROM incidents WHERE {where} GROUP BY 1 ORDER BY n DESC LIMIT 12",
        params)
    g["method"] = group_profile(g)
    for k in ("ttps", "tools", "cves"):
        g.pop(k, None)
    return g


# ---------- vulnerabilities & alerts ----------

def _highlight(v: dict) -> bool:
    hay = f"{v.get('vendor') or ''} {v.get('product') or ''} {v.get('name') or ''}".lower()
    return any(h.lower() in hay for h in settings.highlight_vendors)


@app.get("/api/vulnerabilities")
def vulnerabilities(days: float = Query(30, le=3650), highlight_only: bool = False,
                    ransomware_only: bool = False, q: str | None = None,
                    limit: int = Query(200, le=2000), user: str = User):
    where, params = ["date_added >= ?"], [ago(days=days)[:10]]
    if ransomware_only:
        where.append("ransomware_use = 1")
    if q:
        where.append("(cve_id LIKE ? OR vendor LIKE ? OR product LIKE ? OR name LIKE ?)")
        params += [f"%{q}%"] * 4
    items = db.rows(
        f"SELECT * FROM vulnerabilities WHERE {' AND '.join(where)} ORDER BY date_added DESC, cve_id DESC LIMIT ?",
        (*params, limit))
    alerts = db.rows("SELECT id, source, outlet, title, url, published, linked_cves FROM alerts WHERE linked_cves != ''")
    by_cve: dict[str, list] = {}
    for a in alerts:
        for c in a["linked_cves"].split(","):
            by_cve.setdefault(c, []).append({k: a[k] for k in ("source", "outlet", "title", "url", "published")})
    out = []
    for v in items:
        v["highlight"] = _highlight(v)
        v["alerts"] = by_cve.get(v["cve_id"], [])
        if highlight_only and not v["highlight"]:
            continue
        out.append(v)
    return out


@app.get("/api/alerts")
def alerts(days: float = Query(30, le=3650), source: str | None = None, q: str | None = None,
           limit: int = Query(200, le=1000), user: str = User):
    where, params = ["published >= ?"], [ago(days=days)]
    if source:
        srcs = [s.strip() for s in source.split(",") if s.strip()]
        where.append(f"source IN ({','.join('?' * len(srcs))})"); params += srcs
    if q:
        where.append("(title LIKE ? OR summary LIKE ?)"); params += [f"%{q}%", f"%{q}%"]
    return db.rows(
        f"SELECT * FROM alerts WHERE {' AND '.join(where)} ORDER BY published DESC LIMIT ?",
        (*params, limit))


@app.get("/api/filters")
def filter_options(user: str = User):
    return {
        "countries": db.rows("SELECT country AS value, COUNT(*) n FROM incidents WHERE country IS NOT NULL GROUP BY 1 ORDER BY n DESC"),
        "sectors": db.rows("SELECT sector AS value, COUNT(*) n FROM incidents WHERE sector IS NOT NULL GROUP BY 1 ORDER BY n DESC"),
        "groups": db.rows("SELECT grp AS value, COUNT(*) n FROM incidents GROUP BY 1 ORDER BY n DESC"),
    }


# ---------- sources ----------

@app.get("/api/sources")
def sources(user: str = User):
    now = datetime.now(timezone.utc)
    out = []
    for s in scheduler.SOURCES:
        last = db.one("SELECT * FROM poll_log WHERE source=? ORDER BY id DESC LIMIT 1", (s.name,))
        last_ok = db.one("SELECT finished FROM poll_log WHERE source=? AND ok=1 ORDER BY id DESC LIMIT 1", (s.name,))
        # Stale = the latest poll failed, or no successful poll within 3 intervals.
        stale = True
        if last_ok and last_ok["finished"]:
            age_min = (now - datetime.fromisoformat(last_ok["finished"])).total_seconds() / 60
            stale = age_min > max(3 * s.interval_min, 30)
        if last and last["ok"] == 0:
            stale = True
        out.append({
            "name": s.name, "label": s.label, "interval_min": s.interval_min,
            "last_poll": last["started"] if last else None,
            "last_ok": last_ok["finished"] if last_ok else None,
            "last_error": last["error"] if last and last["ok"] == 0 else None,
            "running": bool(last and last["finished"] is None),
            "stale": stale,
            "status": "pending" if not last else
                      "running" if last["finished"] is None else
                      "failing" if last["ok"] == 0 else
                      "stale" if stale else "ok",
        })
    return out


@app.get("/api/poll-log")
def poll_log(limit: int = Query(100, le=1000), user: str = User):
    return db.rows("SELECT * FROM poll_log ORDER BY id DESC LIMIT ?", (limit,))


@app.post("/api/sources/{name}/poll")
def poll_now(name: str, user: str = User):
    src = next((s for s in scheduler.SOURCES if s.name == name), None)
    if not src:
        raise HTTPException(404, "Unknown source")
    r = scheduler.run_source(src)
    return {k: v for k, v in r.items() if k != "new"} | {"new": len(r["new"])}


# ---------- watchlist & notifications ----------

class Watch(BaseModel):
    kind: Literal["organisation", "sector", "country"]
    value: str
    aliases: str = ""


def _clean_aliases(a: str) -> str:
    return ", ".join(dict.fromkeys(x.strip() for x in a.split(",") if x.strip()))


@app.get("/api/watchlist")
def get_watchlist(user: str = User):
    items = db.rows("SELECT * FROM watchlist ORDER BY kind, value")
    year = db.rows("SELECT victim, domain, sector, country, discovered FROM incidents WHERE discovered >= ? ORDER BY discovered DESC",
                   (ago(days=365),))
    t30 = ago(days=30)
    for w in items:
        hits = [i for i in year if analytics.watch_matches(i, [w])]
        w["matches_30d"] = sum(1 for i in hits if i["discovered"] >= t30)
        w["matches_12m"] = len(hits)
        w["last_match"] = hits[0]["discovered"] if hits else None
    return items


@app.post("/api/watchlist")
def add_watch(body: Watch, user: str = User):
    value = body.value.strip().upper() if body.kind == "country" else body.value.strip()
    if not value:
        raise HTTPException(400, "Value is required")
    aliases = _clean_aliases(body.aliases) if body.kind == "organisation" else ""
    with db.tx() as conn:
        conn.execute("""INSERT INTO watchlist (kind, value, aliases, created_by) VALUES (?,?,?,?)
                        ON CONFLICT(kind, value) DO UPDATE SET aliases=excluded.aliases""",
                     (body.kind, value, aliases, user))
    return get_watchlist(user)


class WatchUpdate(BaseModel):
    aliases: str


@app.patch("/api/watchlist/{watch_id}")
def update_watch(watch_id: int, body: WatchUpdate, user: str = User):
    with db.tx() as conn:
        conn.execute("UPDATE watchlist SET aliases=? WHERE id=?", (_clean_aliases(body.aliases), watch_id))
    return get_watchlist(user)


@app.delete("/api/watchlist/{watch_id}")
def delete_watch(watch_id: int, user: str = User):
    with db.tx() as conn:
        conn.execute("DELETE FROM watchlist WHERE id=?", (watch_id,))
    return {"ok": True}


@app.get("/api/notifications")
def notifications(limit: int = Query(50, le=500), user: str = User):
    return {"channels": channels(),
            "items": db.rows("SELECT * FROM notifications ORDER BY id DESC LIMIT ?", (limit,))}


@app.post("/api/notifications/test-spike")
def test_spike(user: str = User):
    """Sends a clearly labelled test spike through every configured channel."""
    stamp = db.utcnow()
    notify("test", f"test:{stamp}", "TEST spike: example-group posted 12 listings in 24 hours",
           "This is a test notification from ThreatWatch. No real spike has occurred.")
    return db.one("SELECT * FROM notifications ORDER BY id DESC LIMIT 1")


# ---------- dashboard (single-process mode, no Docker or Node needed) ----------

STATIC_DIR = Path(os.getenv("STATIC_DIR", Path(__file__).resolve().parents[2] / "frontend" / "dist"))

if (STATIC_DIR / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")

    _root = STATIC_DIR.resolve()

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404, "Not found")
        # Files at the top of the dashboard build (app manifest, icons, service worker)
        candidate = (_root / path).resolve()
        if path and candidate.is_file() and _root in candidate.parents:
            headers = {"Cache-Control": "no-cache"} if path == "sw.js" else None
            return FileResponse(candidate, headers=headers)
        # never cache the page itself, so an update shows on the next load
        return FileResponse(_root / "index.html", headers={"Cache-Control": "no-cache"})
