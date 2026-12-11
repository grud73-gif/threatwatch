import json

import httpx
from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.sources import Ncsc, RansomwareLive
from app.sources.base import safe_domain, safe_url


def test_safe_url_accepts_only_web_links():
    assert safe_url("https://www.ransomware.live/id/abc") == "https://www.ransomware.live/id/abc"
    assert safe_url("http://news.example.co.uk/a?b=1") == "http://news.example.co.uk/a?b=1"
    for bad in ["javascript:alert(1)", "JaVaScRiPt:alert(1)", " javascript:alert(1)", "data:text/html,<script>",
                "vbscript:x", "https://abc123.onion/leak", "https://evil.com/\nx", "//evil.com", "https:///nohost",
                "https://a b.com", None, 42, ""]:
        assert safe_url(bad) is None, bad


def test_safe_domain():
    assert safe_domain("https://www.Acme.co.uk/contact") == "acme.co.uk"
    assert safe_domain("javascript:alert(1)") is None
    assert safe_domain("leaks.onion") is None


def test_malicious_feed_links_never_stored():
    victim = {"victim": "Evil Corp", "group": "x", "discovered": "2026-12-10T00:00:00Z",
              "url": "javascript:fetch('/api/users')", "domain": "javascript:alert(1)",
              "press": [{"url": "javascript:alert(2)", "title": "bad"}, {"url": "https://news.example.com/ok"}]}
    c = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(
        200, json=[victim] if r.url.path.endswith("/recentvictims") else [])))
    RansomwareLive(c).run()
    i = db.one("SELECT * FROM incidents")
    assert i["source_url"] == "https://www.ransomware.live/" and i["domain"] is None
    assert [p["url"] for p in json.loads(i["press"])] == ["https://news.example.com/ok"]

    rss = b"""<?xml version="1.0"?><rss version="2.0"><channel>
      <item><title>Bad</title><link>javascript:alert(3)</link><pubDate>Wed, 09 Dec 2026 12:00:00 +0000</pubDate></item>
      <item><title>Good</title><link>https://www.ncsc.gov.uk/news/ok</link><pubDate>Wed, 09 Dec 2026 12:00:00 +0000</pubDate></item>
    </channel></rss>"""
    Ncsc(httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=rss)))).run()
    assert [a["url"] for a in db.rows("SELECT url FROM alerts")] == ["https://www.ncsc.gov.uk/news/ok"]


def test_existing_bad_links_scrubbed_on_start():
    with db.tx() as conn:
        conn.execute("""INSERT INTO incidents (victim, victim_key, grp, discovered, discovered_day, source,
                        source_url, domain, status, created_at)
                        VALUES ('v','v','g','2026-12-10T00:00:00Z','2026-12-10','t','javascript:x','a b','claimed','x')""")
        conn.execute("INSERT INTO alerts (source, title, published, url) VALUES ('NCSC','t','2026-12-10','javascript:y')")
    db._migrate(db.get())
    assert db.one("SELECT source_url FROM incidents")["source_url"] == "https://www.ransomware.live/"
    assert db.one("SELECT domain FROM incidents")["domain"] is None
    assert db.rows("SELECT * FROM alerts") == []


def test_security_headers_on_every_response():
    with TestClient(app) as c:
        for path in ("/api/health", "/api/overview"):
            h = c.get(path).headers
            assert "script-src 'self'" in h["content-security-policy"]
            assert "frame-ancestors 'none'" in h["content-security-policy"]
            assert h["x-frame-options"] == "DENY" and h["x-content-type-options"] == "nosniff"
