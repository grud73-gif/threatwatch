import json
from datetime import datetime, timedelta, timezone

from app import db
from app.sources import CisaKev, Ncsc, RansomwareLive
from app.sources.ransomware_live import normalise

from .conftest import fixture_bytes, mock_client, recent_victims


def test_ransomware_live_ingests_and_dedupes():
    client = mock_client({"recentvictims": (200, fixture_bytes("recentvictims.json"))})
    src = RansomwareLive(client)
    first = src.run()
    assert first["ok"] and len(first["new"]) == 5
    second = src.run()
    assert second["ok"] and second["new"] == []  # same victim+group+day is not stored twice
    row = db.one("SELECT * FROM incidents LIMIT 1")
    assert row["status"] == "claimed" and row["source"] == "ransomware.live"
    assert row["source_url"].startswith("https://")


def test_dedupe_keeps_earliest_sighting():
    item = recent_victims()[0]
    later = dict(item, discovered=item["discovered"][:10] + "T23:00:00+00:00")
    earlier = dict(item, discovered=item["discovered"][:10] + "T01:00:00+00:00")
    client = mock_client({"recentvictims": (200, json.dumps([later, earlier]).encode())})
    RansomwareLive(client).run()
    rows = db.rows("SELECT discovered FROM incidents")
    assert len(rows) == 1 and rows[0]["discovered"].endswith("T01:00:00+00:00")


def test_normalise_skips_incomplete_and_cleans_unknowns():
    assert normalise({"victim": "x", "group": ""}) is None
    n = normalise({"victim": "Acme Pty Ltd", "group": "Akira", "discovered": "2026-12-01 10:00:00",
                   "country": "au", "activity": "Not Found"})
    assert n["country"] == "AU" and n["sector"] is None and n["grp"] == "akira"
    assert n["victim_key"] == "acme"


def test_kev_adapter():
    client = mock_client({"known_exploited": (200, fixture_bytes("kev.json"))})
    r = CisaKev(client).run()
    assert r["ok"] and len(r["new"]) == 4
    assert CisaKev(client).run()["new"] == []


def test_rss_adapter_links_cves():
    client = mock_client({"ncsc": (200, fixture_bytes("ncsc.xml"))})
    r = Ncsc(client).run()
    assert r["ok"] and len(r["new"]) == 2
    a = db.one("SELECT * FROM alerts WHERE url LIKE '%example-net'")
    assert a["linked_cves"] == "CVE-2020-29583" and a["source"] == "NCSC"


def test_source_down_is_logged_not_raised():
    client = mock_client({})  # everything returns 503
    r = RansomwareLive(client).run()
    assert r["ok"] is False
    log = db.one("SELECT * FROM poll_log ORDER BY id DESC LIMIT 1")
    assert log["ok"] == 0 and "503" in log["error"]
