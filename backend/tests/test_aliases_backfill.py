import json
from datetime import datetime, timezone

from app import analytics, db
from app.config import settings
from app.sources import RansomwareLive

from .conftest import mock_client


def hl_watch():
    return db.one("SELECT * FROM watchlist WHERE value='Hargreaves Lansdown'")


def test_default_uk_watches_are_seeded_once():
    names = {w["value"] for w in db.rows("SELECT value FROM watchlist")}
    assert {"Hargreaves Lansdown", "AJ Bell", "Quilter", "St. James's Place", "Transact", "abrdn"} <= names
    with db.tx() as conn:
        conn.execute("DELETE FROM watchlist WHERE value='Quilter'")
    db._migrate(db.get())  # restart: a removed default must not come back
    assert not db.one("SELECT 1 FROM watchlist WHERE value='Quilter'")


def test_alias_matching():
    w = hl_watch()
    assert analytics.org_matches(w, "hl.co.uk", "")
    assert analytics.org_matches(w, "www.hl.co.uk", "")
    assert analytics.org_matches(w, "Hargreaves Lansdown Ltd", "")
    assert analytics.org_matches(w, "Some Victim", "https://hl.co.uk/contact")
    assert not analytics.org_matches(w, "shl.co.uk", "")       # different domain
    aj = db.one("SELECT * FROM watchlist WHERE value='AJ Bell'")
    assert not analytics.org_matches(aj, "Ajax Bellows plc", "")  # whole words only


def test_backfill_loads_missing_months_once(monkeypatch):
    monkeypatch.setattr(settings, "backfill_months", 3)
    april = [{"victim": "hl.co.uk", "group": "apt73", "discovered": "2026-04-27T16:48:27+00:00", "country": "GB"}]
    calls = []

    def handler(request):
        import httpx
        calls.append(request.url.path)
        if request.url.path.endswith("/recentvictims"):
            return httpx.Response(200, json=[])
        return httpx.Response(200, json=april)

    import httpx
    client = httpx.Client(transport=httpx.MockTransport(handler))
    src = RansomwareLive(client)
    src.run()
    month_calls = [c for c in calls if "/victims/" in c]
    assert len(month_calls) == 3
    assert db.one("SELECT * FROM incidents WHERE victim='hl.co.uk'")["grp"] == "apt73"
    calls.clear()
    src.run()  # past months done, current month read at most every 6 hours
    assert [c for c in calls if "/victims/" in c] == []
    monkeypatch.setattr(settings, "backfill_months", 5)  # raising the setting loads the extra months
    calls.clear()
    src.run()
    assert len([c for c in calls if "/victims/" in c]) == 2


def test_search_and_watchlist_find_alias_listing(api):
    with db.tx() as conn:
        conn.execute("""INSERT INTO incidents (victim, victim_key, country, grp, discovered, discovered_day,
                        source, source_url, status, created_at)
                        VALUES ('hl.co.uk','hl co uk','GB','apt73', ?, ?, 'ransomware.live',
                        'https://www.ransomware.live/', 'claimed', ?)""",
                     ("2026-04-27T16:48:27+00:00", "2026-04-27", db.utcnow()))
    r = api.get("/api/incidents", params={"q": "Hargreaves", "days": 3650}).json()
    assert r["total"] == 1 and r["items"][0]["victim"] == "hl.co.uk"
    w = [x for x in api.get("/api/watchlist").json() if x["value"] == "Hargreaves Lansdown"][0]
    assert w["matches_12m"] == 1 and w["last_match"].startswith("2026-04-27")
    upd = api.patch(f"/api/watchlist/{w['id']}", json={"aliases": "hl.co.uk, HL, hl.co.uk"}).json()
    assert [x for x in upd if x["id"] == w["id"]][0]["aliases"] == "hl.co.uk, HL"
