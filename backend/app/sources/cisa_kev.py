"""CISA Known Exploited Vulnerabilities catalogue (JSON feed)."""
from .. import db
from ..config import settings
from .base import Source


class CisaKev(Source):
    name = "cisa_kev"
    label = "CISA KEV"

    def __init__(self, client=None):
        super().__init__(client)
        self.interval_min = settings.poll_kev

    def fetch(self) -> list[dict]:
        r = self.client.get(settings.kev_url)
        r.raise_for_status()
        out = []
        for v in r.json().get("vulnerabilities", []):
            cve = (v.get("cveID") or "").upper().strip()
            if not cve:
                continue
            out.append({
                "cve_id": cve,
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "name": v.get("vulnerabilityName"),
                "description": v.get("shortDescription"),
                "date_added": v.get("dateAdded"),
                "due_date": v.get("dueDate"),
                "ransomware_use": 1 if (v.get("knownRansomwareCampaignUse") or "").lower() == "known" else 0,
            })
        return out

    def store(self, records: list[dict]) -> list[dict]:
        new = []
        with db.tx() as conn:
            for v in records:
                exists = conn.execute(
                    "SELECT 1 FROM vulnerabilities WHERE cve_id=?", (v["cve_id"],)
                ).fetchone()
                conn.execute(
                    """INSERT INTO vulnerabilities (cve_id, vendor, product, name, description,
                       date_added, due_date, ransomware_use) VALUES (?,?,?,?,?,?,?,?)
                       ON CONFLICT(cve_id) DO UPDATE SET vendor=excluded.vendor,
                       product=excluded.product, name=excluded.name,
                       description=excluded.description, due_date=excluded.due_date,
                       ransomware_use=excluded.ransomware_use""",
                    (v["cve_id"], v["vendor"], v["product"], v["name"], v["description"],
                     v["date_added"], v["due_date"], v["ransomware_use"]),
                )
                if not exists:
                    new.append(v)
        return new
