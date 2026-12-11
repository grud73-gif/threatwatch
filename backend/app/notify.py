"""Notifications by email, Slack webhook or Teams webhook (set in .env)."""
import logging
import smtplib
from email.message import EmailMessage

import httpx

from . import db
from .config import settings

log = logging.getLogger("threatwatch.notify")


def channels() -> list[str]:
    out = []
    if settings.slack_webhook:
        out.append("slack")
    if settings.teams_webhook:
        out.append("teams")
    if settings.smtp_host and settings.alert_email_to:
        out.append("email")
    return out


def _send_slack(text: str):
    httpx.post(settings.slack_webhook, json={"text": text}, timeout=15).raise_for_status()


def _send_teams(title: str, text: str):
    httpx.post(
        settings.teams_webhook,
        json={"title": title, "text": text.replace("\n", "<br>")},
        timeout=15,
    ).raise_for_status()


def _send_email(subject: str, text: str):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.smtp_from or settings.smtp_user
    msg["To"] = ", ".join(settings.alert_email_to)
    msg.set_content(text)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as s:
        s.starttls()
        if settings.smtp_user:
            s.login(settings.smtp_user, settings.smtp_password)
        s.send_message(msg)


SENDERS = {
    "slack": lambda title, text: _send_slack(f"*{title}*\n{text}"),
    "teams": _send_teams,
    "email": lambda title, text: _send_email(f"[ThreatWatch] {title}", text),
}


def notify(kind: str, key: str, title: str, text: str) -> bool:
    """Send once per key. Returns True if this was a new notification."""
    with db.tx() as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO notifications (kind, key, message, created) VALUES (?,?,?,?)",
            (kind, key, f"{title}\n{text}", db.utcnow()),
        )
        if not cur.rowcount:
            return False
        nid = cur.lastrowid
    delivered = []
    for ch in channels():
        try:
            SENDERS[ch](title, text)
            delivered.append(ch)
        except Exception as exc:
            log.warning("notify via %s failed: %s", ch, exc)
            delivered.append(f"{ch} failed")
    with db.tx() as conn:
        conn.execute(
            "UPDATE notifications SET delivered=? WHERE id=?",
            (", ".join(delivered) or "none configured (shown in dashboard only)", nid),
        )
    return True
