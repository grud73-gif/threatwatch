from datetime import datetime, timedelta, timezone

from app import analytics, db, notify
from app.sources import CisaKev, Ncsc, RansomwareLive

from .conftest import fixture_bytes, mock_client


def seed(group: str, when: datetime, n: int, country="AU", sector="Healthcare", prefix="v"):
    with db.tx() as conn:
        for i in range(n):
            ts = (when - timedelta(minutes=i)).isoformat(timespec="seconds")
            conn.execute(
                """INSERT INTO incidents (victim, victim_key, country, sector, grp, discovered,
                   discovered_day, source, source_url, status, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?, 'claimed', ?)""",
                (f"{prefix}{i} {group}", f"{prefix}{i} {group} {ts}", country, sector, group, ts,
                 ts[:10], "test", "https://example.org", ts),
            )


def test_spike_rule_fires_and_notifies(monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "channels", lambda: ["slack"])
    monkeypatch.setitem(notify.SENDERS, "slack", lambda title, text: sent.append(title))
    now = datetime.now(timezone.utc)
    # Baseline: 30 listings over the prior 30 days = 1/day. Spike: 5 in the last 24h (> 3x).
    for d in range(2, 32):
        seed("steady", now - timedelta(days=d), 1, prefix=f"s{d}-")
        seed("bursty", now - timedelta(days=d), 1, prefix=f"b{d}-")
    seed("bursty", now - timedelta(hours=2), 5, prefix="burst-")
    seed("steady", now - timedelta(hours=2), 2, prefix="norm-")
    fired = analytics.check_spikes()
    assert [f["grp"] for f in fired] == ["bursty"]
    assert sent and "bursty" in sent[0]
    # Same group same day does not notify twice
    assert analytics.check_spikes() == []


def test_watchlist_match(monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "channels", lambda: ["teams"])
    monkeypatch.setitem(notify.SENDERS, "teams", lambda title, text: sent.append(title))
    with db.tx() as conn:
        conn.execute("INSERT INTO watchlist (kind, value) VALUES ('country','AU')")
        conn.execute("INSERT INTO watchlist (kind, value) VALUES ('organisation','monash')")
    inc = {"id": 1, "victim": "Monash IVF", "country": "AU", "sector": "Healthcare", "grp": "x",
           "discovered": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "source_url": "https://e.org", "domain": None}
    assert analytics.check_watchlist([inc]) == 2
    assert len(sent) == 2
    old = dict(inc, id=2, discovered=(datetime.now(timezone.utc) - timedelta(days=200)).isoformat(timespec="seconds"))
    assert analytics.check_watchlist([old]) == 0  # backfilled history is not notified


def test_api_requires_login():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        assert c.get("/api/overview").status_code == 401
        assert c.post("/api/login", json={"username": "admin", "password": "nope"}).status_code == 401


def test_api_end_to_end(api):
    client = mock_client({
        "recentvictims": (200, fixture_bytes("recentvictims.json")),
        "known_exploited": (200, fixture_bytes("kev.json")),
        "ncsc": (200, fixture_bytes("ncsc.xml")),
    })
    RansomwareLive(client).run(); CisaKev(client).run(); Ncsc(client).run()
    analytics.refresh_group_counts()
    seed("akira", datetime.now(timezone.utc) - timedelta(hours=3), 2, country="AU")

    ov = api.get("/api/overview").json()
    assert ov["incidents"]["30d"]["current"] >= 2 and ov["focus"]["AU"]["7d"] == 2

    inc = api.get("/api/incidents", params={"country": "AU", "days": 7}).json()
    assert inc["total"] == 2 and all(i["status"] == "claimed" and i["source_url"] for i in inc["items"])

    m = api.get("/api/map", params={"country": "AU", "days": 7}).json()
    assert m[0]["country"] == "AU" and m[0]["count"] == 2

    tl = api.get("/api/timeline", params={"country": "AU", "days": 7}).json()
    assert sum(d["total"] for d in tl["days"]) == 2 and len(tl["days"]) == 7

    lb = api.get("/api/groups", params={"days": 30}).json()
    assert lb and lb[0]["current"] >= 1
    assert api.get(f"/api/groups/{lb[0]['name']}").json()["victims"]

    vid = inc["items"][0]["id"]
    r = api.patch(f"/api/incidents/{vid}", json={"status": "officially_confirmed", "notes": "ACSC statement"})
    assert r.json()["status"] == "officially_confirmed"
    assert api.get("/api/incidents", params={"status": "confirmed", "days": 7}).json()["total"] == 1

    vulns = api.get("/api/vulnerabilities", params={"days": 3650}).json()
    linked = [v for v in vulns if v["cve_id"] == "CVE-2020-29583"]
    assert linked and linked[0]["alerts"][0]["source"] == "NCSC"

    assert len(api.get("/api/alerts", params={"days": 3650}).json()) == 2


def test_test_spike_endpoint(api):
    r = api.post("/api/notifications/test-spike").json()
    assert r["kind"] == "test" and "none configured" in r["delivered"]
    assert api.get("/api/notifications").json()["items"][0]["kind"] == "test"


def test_sources_shows_stale_when_down(api, monkeypatch):
    from app import scheduler
    down = RansomwareLive(mock_client({}))
    monkeypatch.setattr(scheduler, "SOURCES", [down])
    down.run()
    s = api.get("/api/sources").json()[0]
    assert s["stale"] is True and s["last_error"]
