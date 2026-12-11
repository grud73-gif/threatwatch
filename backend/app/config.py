"""Settings, read from environment variables (see .env.example). No secrets in code."""
import os
from dataclasses import dataclass, field

from pathlib import Path

from dotenv import load_dotenv

# .env lives at the repo root; real environment variables (e.g. from Docker) win.
load_dotenv(Path(__file__).resolve().parents[2] / ".env")
load_dotenv()


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


def _list(name: str, default: str = "") -> list[str]:
    return [x.strip() for x in os.getenv(name, default).split(",") if x.strip()]


@dataclass
class Settings:
    db_path: str = os.getenv("DB_PATH", "data/threatwatch.db")

    # Polling intervals, in minutes
    poll_ransomware_live: int = _int("POLL_RANSOMWARE_LIVE_MIN", 15)
    poll_kev: int = _int("POLL_KEV_MIN", 360)
    poll_acsc: int = _int("POLL_ACSC_MIN", 60)
    poll_ncsc: int = _int("POLL_NCSC_MIN", 60)
    poll_media: int = _int("POLL_MEDIA_MIN", 60)
    poll_nvd: int = _int("POLL_NVD_MIN", 360)

    # Sources
    ransomware_live_base: str = os.getenv("RANSOMWARE_LIVE_BASE", "https://api.ransomware.live/v2")
    ransomware_live_api_key: str = os.getenv("RANSOMWARE_LIVE_API_KEY", "")
    backfill_months: int = _int("BACKFILL_MONTHS", 12)
    kev_url: str = os.getenv(
        "KEV_URL",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    )
    acsc_feeds: list[str] = field(
        default_factory=lambda: _list(
            "ACSC_FEEDS",
            "https://www.cyber.gov.au/rss/alerts,https://www.cyber.gov.au/rss/advisories",
        )
    )
    ncsc_feeds: list[str] = field(
        default_factory=lambda: _list(
            "NCSC_FEEDS", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"
        )
    )
    enable_media: bool = os.getenv("ENABLE_MEDIA_FEEDS", "true").lower() == "true"
    media_feeds: list[str] = field(
        default_factory=lambda: _list(
            "MEDIA_FEEDS",
            "The Record|https://therecord.media/feed,"
            "BleepingComputer|https://www.bleepingcomputer.com/feed/",
        )
    )
    enable_nvd: bool = os.getenv("ENABLE_NVD", "true").lower() == "true"
    nvd_api_key: str = os.getenv("NVD_API_KEY", "")

    # Watch rules
    spike_multiplier: float = float(os.getenv("SPIKE_MULTIPLIER", "3"))
    spike_min_listings: int = _int("SPIKE_MIN_LISTINGS", 3)
    highlight_vendors: list[str] = field(
        default_factory=lambda: _list("KEV_HIGHLIGHT", "Microsoft,.NET,IIS")
    )

    # Notifications
    slack_webhook: str = os.getenv("SLACK_WEBHOOK_URL", "")
    teams_webhook: str = os.getenv("TEAMS_WEBHOOK_URL", "")
    smtp_host: str = os.getenv("SMTP_HOST", "")
    smtp_port: int = _int("SMTP_PORT", 587)
    smtp_user: str = os.getenv("SMTP_USER", "")
    smtp_password: str = os.getenv("SMTP_PASSWORD", "")
    smtp_from: str = os.getenv("SMTP_FROM", "")
    alert_email_to: list[str] = field(default_factory=lambda: _list("ALERT_EMAIL_TO"))

    # Login
    admin_user: str = os.getenv("ADMIN_USERNAME", "admin")
    admin_password: str = os.getenv("ADMIN_PASSWORD", "")
    session_secret: str = os.getenv("SESSION_SECRET", "")
    session_hours: int = _int("SESSION_HOURS", 12)

    # Scheduler can be switched off for tests
    run_scheduler: bool = os.getenv("RUN_SCHEDULER", "true").lower() == "true"


settings = Settings()
