"""Common adapter interface. Each source fetches, normalises and stores its own records.

To add a source: subclass Source, set name and interval_min, implement fetch() and store(),
then add an instance to SOURCES in sources/__init__.py. Nothing else needs to change.
"""
import logging
import re
from abc import ABC, abstractmethod

import httpx

from .. import db

log = logging.getLogger("threatwatch.sources")

USER_AGENT = "ThreatWatch/1.0 (situational-awareness dashboard; metadata only)"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$")


def safe_url(value) -> str | None:
    """A link from a feed, only if it's an ordinary http(s) web address.

    Feed data partly originates from criminal leak sites, so anything else (javascript:,
    data:, odd characters, Tor .onion addresses) is dropped rather than stored or shown."""
    from urllib.parse import urlsplit
    if not value or not isinstance(value, str):
        return None
    url = value.strip()
    if len(url) > 2000 or any(c.isspace() or ord(c) < 32 for c in url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if parts.scheme.lower() not in ("http", "https") or not HOST_RE.match(host) or host.endswith(".onion"):
        return None
    return url


def safe_domain(value) -> str | None:
    """A bare hostname such as example.co.uk, or None."""
    if not value or not isinstance(value, str):
        return None
    host = value.strip().lower()
    for prefix in ("https://", "http://"):
        if host.startswith(prefix):
            host = host[len(prefix):]
    host = host.split("/")[0].removeprefix("www.")
    return host if HOST_RE.match(host) and not host.endswith(".onion") else None


class Source(ABC):
    name: str = "base"
    label: str = "Base"
    interval_min: int = 60
    enabled: bool = True

    def __init__(self, client: httpx.Client | None = None):
        self._client = client

    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(
                timeout=httpx.Timeout(30.0, connect=15.0),
                headers={"User-Agent": USER_AGENT},
                follow_redirects=True,
            )
        return self._client

    @abstractmethod
    def fetch(self) -> list[dict]:
        """Return normalised records. Raise on failure."""

    @abstractmethod
    def store(self, records: list[dict]) -> list[dict]:
        """Write records, return the ones that were new."""

    def run(self) -> dict:
        """Poll once, log the poll, never raise. Returns a summary including new records."""
        with db.tx() as conn:
            cur = conn.execute(
                "INSERT INTO poll_log (source, started) VALUES (?, ?)", (self.name, db.utcnow())
            )
            poll_id = cur.lastrowid
        try:
            records = self.fetch()
            new = self.store(records)
            with db.tx() as conn:
                conn.execute(
                    "UPDATE poll_log SET finished=?, ok=1, fetched=?, added=? WHERE id=?",
                    (db.utcnow(), len(records), len(new), poll_id),
                )
            log.info("%s: fetched %d, new %d", self.name, len(records), len(new))
            return {"source": self.name, "ok": True, "fetched": len(records), "new": new}
        except Exception as exc:  # one bad source must never take the app down
            msg = f"{type(exc).__name__}: {exc}"[:500]
            with db.tx() as conn:
                conn.execute(
                    "UPDATE poll_log SET finished=?, ok=0, error=? WHERE id=?",
                    (db.utcnow(), msg, poll_id),
                )
            log.warning("%s failed: %s", self.name, msg)
            return {"source": self.name, "ok": False, "error": msg, "new": []}
