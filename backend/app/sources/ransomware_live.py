"""ransomware.live aggregator API: leak-site victim listings (claims, not confirmations).

We only call the aggregator's API. We never connect to criminal leak sites.
"""
import re
from datetime import datetime, timezone

from .. import db
from ..config import settings
from .base import Source, safe_domain, safe_url

UNKNOWN = {"", "not found", "unknown", "n/a", "none", "null"}


def _clean(v):
    if v is None:
        return None
    v = str(v).strip()
    return None if v.lower() in UNKNOWN else v


def _iso(v: str | None) -> str | None:
    if not v:
        return None
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00").replace(" ", "T"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _press(v) -> str | None:
    """Press coverage links as a JSON list of {title, url}; accepts the shapes the API uses."""
    import json
    out = []
    items = v if isinstance(v, list) else [v] if v else []
    for it in items:
        if isinstance(it, str) and safe_url(it):
            out.append({"title": None, "url": safe_url(it)})
        elif isinstance(it, dict):
            url = safe_url(it.get("url") or it.get("link") or it.get("source"))
            if url:
                title = it.get("title") or it.get("name")
                out.append({"title": str(title)[:300] if title else None, "url": url})
    return json.dumps(out[:10]) if out else None


SIZE_RE = re.compile(r"data\s*size\s*[:=]\s*([\d.,]+\s*(?:[KMGTP]i?B|bytes))", re.I)


def normalise(item: dict) -> dict | None:
    victim = _clean(item.get("victim") or item.get("post_title"))
    group = _clean(item.get("group") or item.get("group_name"))
    discovered = _iso(item.get("discovered") or item.get("published"))
    if not (victim and group and discovered):
        return None
    country = _clean(item.get("country"))
    return {
        "victim": victim[:300],
        "victim_key": db.normalise_victim(victim) or victim.lower(),
        "country": country.upper()[:2] if country else None,
        "sector": _clean(item.get("activity") or item.get("sector")),
        "grp": group.lower(),
        "discovered": discovered,
        "discovered_day": discovered[:10],
        "source": "ransomware.live",
        "source_url": safe_url(_clean(item.get("url"))) or "https://www.ransomware.live/",
        "domain": safe_domain(_clean(item.get("domain") or item.get("website"))),
        # What's impacted. claim_url / screenshot point at the criminal leak site: never stored.
        "description": (_clean(item.get("description")) or "")[:1500] or None,
        # Some groups put the size only in their note, e.g. "Status: Not paid | Data size: 149.5 MB"
        "data_size": _clean(item.get("data_size")) or (
            (m := SIZE_RE.search(str(item.get("description") or ""))) and m.group(1).replace(" ", " ")),
        "attack_date": _iso(item.get("attackdate")),
        "press": _press(item.get("press")),
    }


class RansomwareLive(Source):
    name = "ransomware_live"
    label = "ransomware.live"

    def __init__(self, client=None):
        super().__init__(client)
        self.interval_min = settings.poll_ransomware_live

    def _get(self, path: str):
        headers = {"Accept": "application/json"}
        if settings.ransomware_live_api_key:
            headers["X-API-KEY"] = settings.ransomware_live_api_key
        r = self.client.get(f"{settings.ransomware_live_base}{path}", headers=headers)
        r.raise_for_status()
        data = r.json()
        if isinstance(data, dict):  # some endpoints wrap results
            data = data.get("victims") or data.get("data") or []
        return data

    def fetch(self) -> list[dict]:
        raw = self._get("/recentvictims")
        raw += self._backfill()
        return [n for n in (normalise(i) for i in raw) if n]

    def _backfill(self) -> list:
        """Load whole past months once each, up to BACKFILL_MONTHS back, so trends and
        older claims are there from day one. Raising BACKFILL_MONTHS later loads the
        extra months on the next poll. The current month is re-read every 6 hours (recent
        victims cover the gaps in between)."""
        now = datetime.now(timezone.utc)
        done = {r["key"][9:] for r in db.rows("SELECT key FROM meta WHERE key LIKE 'backfill:%'")}
        slot = f"{now:%Y-%m-%d}/{now.hour // 6}"
        cur = db.one("SELECT value FROM meta WHERE key='current_month_read'")
        if cur and cur["value"] == slot:
            done.add(f"{now:%Y-%m}")
        else:
            with db.tx() as conn:
                conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('current_month_read', ?)", (slot,))
        raw, finished = [], []
        y, m = now.year, now.month
        for i in range(max(settings.backfill_months, 0)):
            month = f"{y}-{m:02d}"
            if month not in done:
                try:
                    raw += self._get(f"/victims/{y}/{m:02d}")
                    if i > 0:  # past months are complete; mark them done
                        finished.append(month)
                except Exception:
                    pass  # best effort; retried next poll
            m -= 1
            if m == 0:
                y, m = y - 1, 12
        if finished:
            with db.tx() as conn:
                conn.executemany("INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)",
                                 [(f"backfill:{mo}", db.utcnow()) for mo in finished])
        return raw

    def store(self, records: list[dict]) -> list[dict]:
        new = []
        now = db.utcnow()
        with db.tx() as conn:
            for r in records:
                existing = conn.execute(
                    "SELECT id, discovered FROM incidents WHERE victim_key=? AND grp=? AND discovered_day=?",
                    (r["victim_key"], r["grp"], r["discovered_day"]),
                ).fetchone()
                if existing:
                    # keep the earliest sighting; fill in details the earlier sighting lacked
                    conn.execute(
                        """UPDATE incidents SET discovered = MIN(discovered, ?),
                           description = COALESCE(description, ?), data_size = COALESCE(data_size, ?),
                           attack_date = COALESCE(attack_date, ?), press = COALESCE(?, press),
                           sector = COALESCE(sector, ?), domain = COALESCE(domain, ?)
                           WHERE id = ?""",
                        (r["discovered"], r["description"], r["data_size"], r["attack_date"],
                         r["press"], r["sector"], r["domain"], existing["id"]),
                    )
                    continue
                cur = conn.execute(
                    """INSERT INTO incidents (victim, victim_key, country, sector, grp, discovered,
                       discovered_day, source, source_url, domain, status, created_at,
                       description, data_size, attack_date, press)
                       VALUES (?,?,?,?,?,?,?,?,?,?, 'claimed', ?, ?,?,?,?)""",
                    (r["victim"], r["victim_key"], r["country"], r["sector"], r["grp"],
                     r["discovered"], r["discovered_day"], r["source"], r["source_url"],
                     r["domain"], now, r["description"], r["data_size"], r["attack_date"], r["press"]),
                )
                new.append({**r, "id": cur.lastrowid, "status": "claimed"})
        return new


class RansomwareLiveGroups(Source):
    """Group names and aliases, refreshed daily. Counts are computed locally from incidents."""

    name = "ransomware_live_groups"
    label = "ransomware.live groups"
    interval_min = 24 * 60

    def fetch(self) -> list[dict]:
        headers = {"Accept": "application/json"}
        if settings.ransomware_live_api_key:
            headers["X-API-KEY"] = settings.ransomware_live_api_key
        r = self.client.get(f"{settings.ransomware_live_base}/groups", headers=headers)
        r.raise_for_status()
        out = []
        for g in r.json():
            name = _clean(g.get("name"))
            if not name:
                continue
            alt = g.get("altname")
            aliases = ", ".join(alt) if isinstance(alt, list) else (_clean(alt) or "")
            out.append({
                "name": name.lower(),
                "aliases": aliases,
                "description": (_clean(g.get("description")) or "")[:1500],
            })
        return out

    def store(self, records: list[dict]) -> list[dict]:
        with db.tx() as conn:
            for g in records:
                conn.execute(
                    """INSERT INTO groups (name, aliases, description) VALUES (?,?,?)
                       ON CONFLICT(name) DO UPDATE SET aliases=excluded.aliases,
                       description=excluded.description""",
                    (g["name"], g["aliases"], g["description"]),
                )
        return []


class RansomwareLiveGroupProfiles(Source):
    """Each active group's published playbook: MITRE ATT&CK techniques, tools and named CVEs.

    This describes how a group is known to operate in general. ransomware.live does not say
    how any single victim was breached. Leak-site addresses in the profile are never stored.
    """

    name = "ransomware_live_profiles"
    label = "Group playbooks"
    interval_min = 6 * 60

    def __init__(self, client=None, pause: float = 0.6, batch: int = 150):
        super().__init__(client)
        self.pause, self.batch = pause, batch

    def fetch(self) -> list[dict]:
        import json
        import re
        import time
        from datetime import timedelta

        week_ago = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat(timespec="seconds")
        q90 = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat(timespec="seconds")
        todo = db.rows(
            """SELECT i.grp AS name, COUNT(*) n FROM incidents i LEFT JOIN groups g ON g.name = i.grp
               WHERE i.discovered >= ? AND (g.profile_checked IS NULL OR g.profile_checked < ?)
               GROUP BY i.grp ORDER BY n DESC LIMIT ?""",
            (q90, week_ago, self.batch),
        )
        headers = {"Accept": "application/json"}
        if settings.ransomware_live_api_key:
            headers["X-API-KEY"] = settings.ransomware_live_api_key
        out = []
        for i, row in enumerate(todo):
            if i:
                time.sleep(self.pause)
            r = self.client.get(f"{settings.ransomware_live_base}/group/{row['name']}", headers=headers)
            if r.status_code == 404:
                out.append({"name": row["name"], "ttps": None, "tools": None, "cves": "", "profile_url": None})
                continue
            if r.status_code == 429:
                break  # rate limited; carry on next run
            r.raise_for_status()
            d = r.json()
            d = d[0] if isinstance(d, list) and d else d
            if not isinstance(d, dict):
                d = {}
            ttps = [
                {"tactic_id": t.get("tactic_id"), "tactic": t.get("tactic_name"),
                 "techniques": [{"id": x.get("technique_id"), "name": x.get("technique_name"),
                                 "details": (x.get("technique_details") or "")[:400]}
                                for x in (t.get("techniques") or []) if x.get("technique_id")]}
                for t in (d.get("ttps") or []) if isinstance(t, dict)
            ]
            tools = {}
            for block in d.get("tools") or []:
                if isinstance(block, dict):
                    for cat, names in block.items():
                        if isinstance(names, list):
                            tools.setdefault(cat, []).extend(str(n) for n in names)
            text = json.dumps({"ttps": d.get("ttps"), "tools": d.get("tools"), "d": d.get("description")})
            cves = sorted({c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,7}", text, re.I)})
            out.append({
                "name": row["name"],
                "ttps": json.dumps(ttps) if ttps else None,
                "tools": json.dumps(tools) if tools else None,
                "cves": ",".join(cves),
                "profile_url": f"https://www.ransomware.live/group/{row['name']}",
            })
        return out

    def store(self, records: list[dict]) -> list[dict]:
        now = db.utcnow()
        with db.tx() as conn:
            for g in records:
                conn.execute("INSERT OR IGNORE INTO groups (name) VALUES (?)", (g["name"],))
                conn.execute(
                    """UPDATE groups SET ttps=?, tools=?, cves=?, profile_url=?, profile_checked=?
                       WHERE name=?""",
                    (g["ttps"], g["tools"], g["cves"], g["profile_url"], now, g["name"]),
                )
        return []
