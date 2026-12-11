import json
import sqlite3
from datetime import datetime, timedelta, timezone

import httpx

from app import db
from app.sources import RansomwareLive, RansomwareLiveGroupProfiles

PROFILE = {
    "name": "akira",
    "locations": [{"fqdn": "secret-leak-site.onion"}],
    "ttps": [
        {"tactic_id": "TA0001", "tactic_name": "Initial Access", "techniques": [
            {"technique_id": "T1078", "technique_name": "Valid Accounts", "technique_details": "Compromised VPN credentials."},
            {"technique_id": "T1078.002", "technique_name": "Valid Accounts: Domain Accounts", "technique_details": "Domain accounts."},
            {"technique_id": "T1133", "technique_name": "External Remote Services", "technique_details": "Exploit CVE-2023-20269 on Cisco VPNs."},
        ]},
        {"tactic_id": "TA0010", "tactic_name": "Exfiltration", "techniques": [
            {"technique_id": "T1567", "technique_name": "Exfiltration Over Web Service", "technique_details": "RClone to MEGA."},
        ]},
    ],
    "tools": [{"Exfiltration": ["RClone", "MEGA"], "CredentialTheft": ["Mimikatz"]}],
}

VICTIM = {"victim": "Acme Wealth Ltd", "group": "akira", "country": "GB", "activity": "Financial Services",
          "description": "[AI generated] Acme Wealth is a UK wealth manager.", "data_size": "120 GB",
          "attackdate": "2026-12-08T10:00:00+00:00", "claim_url": "http://leak.onion/acme",
          "press": [{"title": "Acme confirms incident", "url": "https://news.example/acme"}]}


def client():
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")

    def handler(req: httpx.Request):
        if req.url.path.endswith("/recentvictims"):
            return httpx.Response(200, json=[dict(VICTIM, discovered=now)])
        if req.url.path.endswith("/group/akira"):
            return httpx.Response(200, json=[PROFILE])
        if "/group/" in req.url.path:
            return httpx.Response(404, json={"error": "not found"})
        return httpx.Response(200, json=[])
    return httpx.Client(transport=httpx.MockTransport(handler))


def load():
    c = client()
    RansomwareLive(c).run()
    RansomwareLiveGroupProfiles(c, pause=0).run()


def test_victim_details_stored_but_not_leak_site_links():
    load()
    i = db.one("SELECT * FROM incidents")
    assert i["data_size"] == "120 GB" and i["attack_date"].startswith("2026-12-08")
    assert json.loads(i["press"])[0]["url"] == "https://news.example/acme"
    assert "onion" not in json.dumps(i) and "leak" not in (i["source_url"] or "")


def test_group_profile_parsed_without_leak_site_addresses():
    load()
    g = db.one("SELECT * FROM groups WHERE name='akira'")
    assert g["cves"] == "CVE-2023-20269"
    assert "onion" not in json.dumps(g)
    assert json.loads(g["tools"])["Exfiltration"] == ["RClone", "MEGA"]


def test_incident_detail_and_methods(api):
    load()
    with db.tx() as conn:
        conn.execute("INSERT INTO vulnerabilities (cve_id, vendor, product, date_added, ransomware_use) VALUES ('CVE-2023-20269','Cisco','ASA','2023-09-13',1)")
    iid = db.one("SELECT id FROM incidents")["id"]
    d = api.get(f"/api/incidents/{iid}").json()
    assert d["ai_description"] and d["description"].startswith("Acme Wealth")
    assert [t["id"] for t in d["method"]["initial_access"]] == ["T1078", "T1078.002", "T1133"]
    assert d["method"]["cves"][0]["in_kev"] and d["method"]["cves"][0]["ransomware_use"] == 1
    m = api.get("/api/methods", params={"days": 30}).json()
    assert m["total"] == 1 and m["covered"] == 1 and m["with_data_size"] == 1
    assert [t["id"] for t in m["techniques"]] == ["T1078", "T1133"]  # sub-techniques fold into their parent
    assert m["sectors"][0]["name"] == "Financial Services"
    assert m["cves"][0]["in_kev"]
    g = api.get("/api/groups/akira").json()
    assert g["method"]["has_profile"] and "ttps" not in g


def test_group_without_profile(api):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with db.tx() as conn:
        conn.execute("""INSERT INTO incidents (victim, victim_key, grp, discovered, discovered_day, source, status, created_at)
                        VALUES ('hl.co.uk','hl co uk','apt73',?,?,'ransomware.live','claimed',?)""", (now, now[:10], now))
    RansomwareLiveGroupProfiles(client(), pause=0).run()
    iid = db.one("SELECT id FROM incidents")["id"]
    d = api.get(f"/api/incidents/{iid}").json()
    assert d["method"]["has_profile"] is False and d["method"]["checked"] is True
    m = api.get("/api/methods", params={"days": 30}).json()
    assert m["covered"] == 0 and m["unprofiled_groups"] == ["apt73"]


def test_upgrade_from_old_database(tmp_path):
    path = str(tmp_path / "old.db")
    old = sqlite3.connect(path)
    old.executescript("""
        CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, victim TEXT NOT NULL, victim_key TEXT NOT NULL,
          country TEXT, sector TEXT, grp TEXT NOT NULL, discovered TEXT NOT NULL, discovered_day TEXT NOT NULL,
          source TEXT NOT NULL, source_url TEXT, domain TEXT, status TEXT NOT NULL DEFAULT 'claimed', notes TEXT,
          created_at TEXT NOT NULL, UNIQUE (victim_key, grp, discovered_day));
        CREATE TABLE groups (name TEXT PRIMARY KEY, aliases TEXT, description TEXT, first_seen TEXT, last_seen TEXT,
          count_7d INTEGER DEFAULT 0, count_30d INTEGER DEFAULT 0, count_90d INTEGER DEFAULT 0);
        CREATE TABLE watchlist (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, value TEXT NOT NULL, UNIQUE (kind, value));
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO meta VALUES ('backfill:2026-05', 'x');
        INSERT INTO incidents (victim, victim_key, grp, discovered, discovered_day, source, created_at)
          VALUES ('Acme Wealth Ltd', 'acme wealth', 'akira', '2026-12-08T09:00:00+00:00', '2026-12-08', 'ransomware.live', 'x');
    """)
    old.commit(); old.close()
    db.init(path)
    cols = {r[1] for r in db.get().execute("PRAGMA table_info(incidents)")}
    assert {"description", "data_size", "attack_date", "press"} <= cols
    assert not db.rows("SELECT * FROM meta WHERE key LIKE 'backfill:%'")  # months re-read to fill details
    # The same victim seen again on the same day: details filled in, no duplicate row.
    seen_again = dict(VICTIM, discovered="2026-12-08T11:00:00+00:00")
    c = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(
        200, json=[seen_again] if r.url.path.endswith("/recentvictims") else [])))
    RansomwareLive(c).run()
    rows = db.rows("SELECT * FROM incidents")
    assert len(rows) == 1
    assert rows[0]["data_size"] == "120 GB" and rows[0]["discovered"] == "2026-12-08T09:00:00+00:00"
