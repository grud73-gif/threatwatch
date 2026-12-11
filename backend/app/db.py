"""SQLite storage. Metadata only: no leaked data is ever downloaded or stored."""
import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    victim        TEXT NOT NULL,
    victim_key    TEXT NOT NULL,
    country       TEXT,
    sector        TEXT,
    grp           TEXT NOT NULL,
    discovered    TEXT NOT NULL,          -- ISO 8601 UTC
    discovered_day TEXT NOT NULL,         -- YYYY-MM-DD, part of the de-dup key
    source        TEXT NOT NULL,
    source_url    TEXT,
    domain        TEXT,
    status        TEXT NOT NULL DEFAULT 'claimed',  -- claimed | company_confirmed | officially_confirmed
    notes         TEXT,
    created_at    TEXT NOT NULL,
    UNIQUE (victim_key, grp, discovered_day)
);
CREATE INDEX IF NOT EXISTS ix_inc_disc ON incidents(discovered);
CREATE INDEX IF NOT EXISTS ix_inc_country ON incidents(country);
CREATE INDEX IF NOT EXISTS ix_inc_grp ON incidents(grp);

CREATE TABLE IF NOT EXISTS groups (
    name        TEXT PRIMARY KEY,
    aliases     TEXT,
    description TEXT,
    first_seen  TEXT,
    last_seen   TEXT,
    count_7d    INTEGER DEFAULT 0,
    count_30d   INTEGER DEFAULT 0,
    count_90d   INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id        TEXT PRIMARY KEY,
    vendor        TEXT,
    product       TEXT,
    name          TEXT,
    description   TEXT,
    cvss          REAL,
    cvss_severity TEXT,
    date_added    TEXT,
    due_date      TEXT,
    ransomware_use INTEGER DEFAULT 0,
    nvd_checked   INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_vuln_added ON vulnerabilities(date_added);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    source      TEXT NOT NULL,      -- ACSC | NCSC | media
    outlet      TEXT,               -- feed name, e.g. The Record
    title       TEXT NOT NULL,
    summary     TEXT,
    published   TEXT NOT NULL,
    url         TEXT NOT NULL UNIQUE,
    linked_cves TEXT                -- comma-separated CVE ids found in title/summary
);
CREATE INDEX IF NOT EXISTS ix_alert_pub ON alerts(published);

CREATE TABLE IF NOT EXISTS poll_log (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    source    TEXT NOT NULL,
    started   TEXT NOT NULL,
    finished  TEXT,
    ok        INTEGER,
    fetched   INTEGER DEFAULT 0,
    added     INTEGER DEFAULT 0,
    error     TEXT
);
CREATE INDEX IF NOT EXISTS ix_poll_src ON poll_log(source, started);

CREATE TABLE IF NOT EXISTS watchlist (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    kind    TEXT NOT NULL,     -- organisation | sector | country
    value   TEXT NOT NULL,
    aliases TEXT NOT NULL DEFAULT '',  -- other names and domains, comma-separated (organisations)
    UNIQUE (kind, value)
);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,      -- lower-case; an email address works well
    display_name  TEXT,
    role          TEXT NOT NULL DEFAULT 'member',  -- admin | member
    password_hash TEXT NOT NULL,             -- salted scrypt, never the password itself
    created       TEXT NOT NULL,
    created_by    TEXT,
    last_login    TEXT
);

CREATE TABLE IF NOT EXISTS notifications (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    kind      TEXT NOT NULL,       -- watchlist | spike | test
    key       TEXT NOT NULL UNIQUE,-- stops the same event being sent twice
    message   TEXT NOT NULL,
    created   TEXT NOT NULL,
    delivered TEXT                 -- channels it went to, or 'none configured'
);
"""

_lock = threading.Lock()


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalise_victim(name: str) -> str:
    """Key used to de-duplicate the same victim spelled slightly differently."""
    n = name.lower().strip()
    n = re.sub(r"^https?://", "", n)
    n = re.sub(r"^www\.", "", n)
    n = re.sub(r"[^a-z0-9]+", " ", n)
    n = re.sub(r"\b(ltd|limited|inc|llc|plc|pty|gmbh|co|corp|corporation|company)\b", "", n)
    return re.sub(r"\s+", " ", n).strip()


def connect(path: str | None = None) -> sqlite3.Connection:
    path = path or settings.db_path
    if path != ":memory:":
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


_conn: sqlite3.Connection | None = None


# UK wealth managers and investment platforms, watched out of the box (edit or remove in the UI).
DEFAULT_WATCHES = [
    ("Hargreaves Lansdown", "hl.co.uk, hargreaveslansdown.co.uk, Hargreaves Lansdown"),
    ("AJ Bell", "ajbell.co.uk, youinvest.co.uk, AJ Bell"),
    ("Quilter", "quilter.com, Quilter"),
    ("St. James's Place", "sjp.co.uk, St James's Place, St James Place, St. James Place"),
    ("Transact", "transact-online.co.uk, integrafin.co.uk, IntegraFin"),
    ("abrdn", "abrdn.com, aberdeengroup.com, abrdn, Aberdeen Group"),
]


# Columns added after the first release; created on start-up if missing.
NEW_COLUMNS = {
    "watchlist": [("aliases", "TEXT NOT NULL DEFAULT ''"), ("created_by", "TEXT")],
    "incidents": [("description", "TEXT"), ("data_size", "TEXT"), ("attack_date", "TEXT"), ("press", "TEXT"),
                  ("updated_by", "TEXT"), ("updated_at", "TEXT")],
    "groups": [("ttps", "TEXT"), ("tools", "TEXT"), ("cves", "TEXT"), ("profile_url", "TEXT"),
               ("profile_checked", "TEXT")],
}


def _add_columns(conn: sqlite3.Connection) -> set[str]:
    added = set()
    for table, cols in NEW_COLUMNS.items():
        have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for name, decl in cols:
            if name not in have:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
                added.add(f"{table}.{name}")
    if "incidents.description" in added:
        # Re-read past months once so listings loaded earlier get their victim details.
        conn.execute("DELETE FROM meta WHERE key LIKE 'backfill:%'")
    return added


def _scrub_links(conn: sqlite3.Connection):
    """Remove any non-web links stored before link checking existed."""
    conn.execute("""UPDATE incidents SET source_url='https://www.ransomware.live/'
                    WHERE source_url IS NULL OR (lower(source_url) NOT LIKE 'http://%'
                    AND lower(source_url) NOT LIKE 'https://%') OR lower(source_url) LIKE '%.onion%'""")
    conn.execute("""UPDATE incidents SET domain=NULL WHERE domain LIKE '%:%' OR domain LIKE '% %'
                    OR domain LIKE '%/%' OR lower(domain) LIKE '%.onion'""")
    conn.execute("""DELETE FROM alerts WHERE (lower(url) NOT LIKE 'http://%' AND lower(url) NOT LIKE 'https://%')
                    OR lower(url) LIKE '%.onion%'""")


def _migrate(conn: sqlite3.Connection):
    _add_columns(conn)
    _scrub_links(conn)
    if not conn.execute("SELECT 1 FROM meta WHERE key='watchlist_seeded'").fetchone():
        for value, aliases in DEFAULT_WATCHES:
            conn.execute(
                "INSERT OR IGNORE INTO watchlist (kind, value, aliases) VALUES ('organisation', ?, ?)",
                (value, aliases),
            )
        conn.execute("INSERT INTO meta (key, value) VALUES ('watchlist_seeded', ?)", (utcnow(),))


def init(path: str | None = None, seed: bool = True) -> sqlite3.Connection:
    global _conn
    _conn = connect(path)
    _conn.executescript(SCHEMA)
    if seed:
        _migrate(_conn)
    else:
        _add_columns(_conn)
    _conn.commit()
    return _conn


def get() -> sqlite3.Connection:
    if _conn is None:
        return init()
    return _conn


@contextmanager
def tx():
    """Serialise writes; SQLite allows one writer at a time."""
    conn = get()
    with _lock:
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise


def rows(sql: str, params=()) -> list[dict]:
    return [dict(r) for r in get().execute(sql, params).fetchall()]


def one(sql: str, params=()) -> dict | None:
    r = get().execute(sql, params).fetchone()
    return dict(r) if r else None
