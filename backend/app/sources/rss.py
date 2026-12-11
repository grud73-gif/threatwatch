"""RSS adapters: ACSC (cyber.gov.au), UK NCSC, and optional media outlets."""
import html
import re
from calendar import timegm
from datetime import datetime, timezone

import feedparser

from .. import db
from ..config import settings
from .base import CVE_RE, Source, safe_url

TAG_RE = re.compile(r"<[^>]+>")


def _text(s: str | None, limit: int = 600) -> str:
    s = html.unescape(TAG_RE.sub(" ", s or ""))
    return re.sub(r"\s+", " ", s).strip()[:limit]


def _published(entry) -> str:
    for key in ("published_parsed", "updated_parsed"):
        t = entry.get(key)
        if t:
            return datetime.fromtimestamp(timegm(t), tz=timezone.utc).isoformat(timespec="seconds")
    return db.utcnow()


class RssSource(Source):
    source_tag = "media"
    feeds: list[tuple[str, str]] = []  # (outlet, url)

    def fetch(self) -> list[dict]:
        out, errors = [], []
        for outlet, url in self.feeds:
            try:
                r = self.client.get(url, headers={"Accept": "application/rss+xml, application/xml"})
                r.raise_for_status()
            except Exception as exc:
                errors.append(f"{url}: {type(exc).__name__}")
                continue
            parsed = feedparser.parse(r.content)
            for e in parsed.entries:
                link = safe_url(e.get("link"))
                title = _text(e.get("title"), 300)
                if not (link and title):
                    continue
                summary = _text(e.get("summary") or e.get("description"))
                cves = sorted({c.upper() for c in CVE_RE.findall(f"{title} {summary}")})
                out.append({
                    "source": self.source_tag,
                    "outlet": outlet,
                    "title": title,
                    "summary": summary,
                    "published": _published(e),
                    "url": link,
                    "linked_cves": ",".join(cves),
                })
        if errors and not out:
            raise RuntimeError("; ".join(errors))
        return out

    def store(self, records: list[dict]) -> list[dict]:
        new = []
        with db.tx() as conn:
            for a in records:
                cur = conn.execute(
                    """INSERT OR IGNORE INTO alerts (source, outlet, title, summary, published, url, linked_cves)
                       VALUES (?,?,?,?,?,?,?)""",
                    (a["source"], a["outlet"], a["title"], a["summary"], a["published"],
                     a["url"], a["linked_cves"]),
                )
                if cur.rowcount:
                    new.append(a)
        return new


class Acsc(RssSource):
    name = "acsc"
    label = "ACSC (cyber.gov.au)"
    source_tag = "ACSC"

    def __init__(self, client=None):
        super().__init__(client)
        self.interval_min = settings.poll_acsc
        self.feeds = [("ACSC", u) for u in settings.acsc_feeds]


class Ncsc(RssSource):
    name = "ncsc"
    label = "UK NCSC"
    source_tag = "NCSC"

    def __init__(self, client=None):
        super().__init__(client)
        self.interval_min = settings.poll_ncsc
        self.feeds = [("NCSC", u) for u in settings.ncsc_feeds]


class Media(RssSource):
    name = "media"
    label = "Media feeds"
    source_tag = "media"

    def __init__(self, client=None):
        super().__init__(client)
        self.interval_min = settings.poll_media
        self.enabled = settings.enable_media
        feeds = []
        for item in settings.media_feeds:
            outlet, _, url = item.partition("|")
            feeds.append((outlet.strip(), url.strip()) if url else (item, item))
        self.feeds = feeds
