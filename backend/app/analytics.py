"""Derived data: group activity counts, spike detection and watchlist matching."""
import re
from datetime import datetime, timedelta, timezone

from . import db
from .config import settings
from .notify import notify


def _ago(**kw) -> str:
    return (datetime.now(timezone.utc) - timedelta(**kw)).isoformat(timespec="seconds")


def refresh_group_counts():
    t7, t30, t90 = _ago(days=7), _ago(days=30), _ago(days=90)
    with db.tx() as conn:
        conn.execute(
            """INSERT INTO groups (name) SELECT DISTINCT grp FROM incidents
               WHERE grp NOT IN (SELECT name FROM groups)"""
        )
        conn.execute(
            """UPDATE groups SET
                 first_seen = (SELECT MIN(discovered) FROM incidents WHERE grp = groups.name),
                 last_seen  = (SELECT MAX(discovered) FROM incidents WHERE grp = groups.name),
                 count_7d   = (SELECT COUNT(*) FROM incidents WHERE grp = groups.name AND discovered >= ?),
                 count_30d  = (SELECT COUNT(*) FROM incidents WHERE grp = groups.name AND discovered >= ?),
                 count_90d  = (SELECT COUNT(*) FROM incidents WHERE grp = groups.name AND discovered >= ?)""",
            (t7, t30, t90),
        )


def spike_candidates(now: datetime | None = None) -> list[dict]:
    """Groups whose last-24h listings exceed SPIKE_MULTIPLIER x their 30-day daily average.

    The 30-day baseline is the 30 days before the last 24 hours, so a burst does not
    inflate its own baseline. SPIKE_MIN_LISTINGS stops 1-vs-0 noise for quiet groups.
    """
    now = now or datetime.now(timezone.utc)
    d1 = (now - timedelta(days=1)).isoformat(timespec="seconds")
    d31 = (now - timedelta(days=31)).isoformat(timespec="seconds")
    out = []
    for r in db.rows(
        """SELECT grp,
                  SUM(CASE WHEN discovered >= ? THEN 1 ELSE 0 END) AS last24,
                  SUM(CASE WHEN discovered < ? AND discovered >= ? THEN 1 ELSE 0 END) AS prior30
           FROM incidents WHERE discovered >= ? GROUP BY grp""",
        (d1, d1, d31, d31),
    ):
        avg = r["prior30"] / 30.0
        if r["last24"] >= settings.spike_min_listings and r["last24"] > settings.spike_multiplier * avg:
            out.append({**r, "daily_avg": round(avg, 2),
                        "ratio": round(r["last24"] / avg, 1) if avg else None})
    return sorted(out, key=lambda x: -x["last24"])


def check_spikes() -> list[dict]:
    fired = []
    today = datetime.now(timezone.utc).date().isoformat()
    for s in spike_candidates():
        ratio = f"{s['ratio']}x its 30-day daily average of {s['daily_avg']}" if s["ratio"] else \
            "no listings in the previous 30 days"
        if notify(
            "spike",
            f"spike:{s['grp']}:{today}",
            f"Spike: {s['grp']} posted {s['last24']} listings in 24 hours",
            f"{s['grp']} listed {s['last24']} victims in the last 24 hours, {ratio}. "
            "These are leak-site claims, not confirmed incidents.",
        ):
            fired.append(s)
    return fired


def watch_terms(w: dict) -> list[str]:
    """The watch's name plus its aliases (other names and domains), lower-case."""
    terms = [w["value"]] + (w.get("aliases") or "").split(",")
    return [t.strip().lower() for t in terms if t.strip()]


def _domain_hit(term: str, text: str) -> bool:
    """hl.co.uk matches 'hl.co.uk', 'www.hl.co.uk', 'https://hl.co.uk/...', not 'shl.co.uk'."""
    host = re.sub(r"^[a-z]+://", "", text).split("/")[0]
    return host == term or host.endswith("." + term)


def org_matches(w: dict, victim: str, domain: str) -> bool:
    victim, domain = victim.lower(), domain.lower()
    vkey = db.normalise_victim(victim)
    for t in watch_terms(w):
        if "." in t and " " not in t:  # a domain
            if _domain_hit(t, victim) or (domain and _domain_hit(t, domain)):
                return True
        else:  # a name: whole-word match on the normalised victim name
            tkey = db.normalise_victim(t)
            if tkey and re.search(rf"\b{re.escape(tkey)}\b", vkey):
                return True
    return False


def watch_matches(incident: dict, watches: list[dict]) -> list[dict]:
    hits = []
    victim = incident.get("victim") or ""
    domain = incident.get("domain") or ""
    sector = (incident.get("sector") or "").lower()
    country = (incident.get("country") or "").upper()
    for w in watches:
        v = w["value"].strip()
        if w["kind"] == "organisation" and v and org_matches(w, victim, domain):
            hits.append(w)
        elif w["kind"] == "sector" and v and v.lower() in sector:
            hits.append(w)
        elif w["kind"] == "country" and v.upper() == country:
            hits.append(w)
    return hits


def check_watchlist(new_incidents: list[dict]) -> int:
    watches = db.rows("SELECT * FROM watchlist")
    if not watches:
        return 0
    sent = 0
    recent = _ago(days=7)
    for inc in new_incidents:
        if inc["discovered"] < recent:
            continue  # history loaded in bulk is shown in the dashboard, not notified
        for w in watch_matches(inc, watches):
            if notify(
                "watchlist",
                f"watch:{inc['id']}:{w['id']}",
                f"Watchlist match ({w['kind']}: {w['value']}): {inc['victim']}",
                f"{inc['victim']} ({inc.get('country') or 'country unknown'}, "
                f"{inc.get('sector') or 'sector unknown'}) was listed by {inc['grp']} on "
                f"{inc['discovered'][:10]}. Status: claimed, not confirmed.\nSource: {inc['source_url']}",
            ):
                sent += 1
    return sent
