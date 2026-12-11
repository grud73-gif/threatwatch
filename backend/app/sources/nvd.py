"""Optional NVD enrichment: CVSS score and severity for KEV entries.

Without an API key NVD allows about 5 requests per 30 seconds, so we enrich a small batch
per run, newest KEV entries first, and pause between calls.
"""
import time

from .. import db
from ..config import settings
from .base import Source

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _cvss(cve: dict):
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []):
            data = m.get("cvssData", {})
            score = data.get("baseScore")
            if score is not None:
                return score, data.get("baseSeverity") or m.get("baseSeverity")
    return None, None


class Nvd(Source):
    name = "nvd"
    label = "NVD enrichment"

    def __init__(self, client=None, pause: float | None = None):
        super().__init__(client)
        self.interval_min = settings.poll_nvd
        self.enabled = settings.enable_nvd
        self.batch = 40 if settings.nvd_api_key else 15
        self.pause = pause if pause is not None else (0.7 if settings.nvd_api_key else 6.5)

    def fetch(self) -> list[dict]:
        todo = db.rows(
            "SELECT cve_id FROM vulnerabilities WHERE nvd_checked=0 ORDER BY date_added DESC LIMIT ?",
            (self.batch,),
        )
        headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
        out = []
        for i, row in enumerate(todo):
            if i:
                time.sleep(self.pause)
            r = self.client.get(NVD_URL, params={"cveId": row["cve_id"]}, headers=headers)
            if r.status_code in (403, 429):
                break  # rate limited; carry on next run
            r.raise_for_status()
            vulns = r.json().get("vulnerabilities", [])
            score, sev = _cvss(vulns[0]["cve"]) if vulns else (None, None)
            out.append({"cve_id": row["cve_id"], "cvss": score, "cvss_severity": sev})
        return out

    def store(self, records: list[dict]) -> list[dict]:
        with db.tx() as conn:
            for v in records:
                conn.execute(
                    "UPDATE vulnerabilities SET cvss=?, cvss_severity=?, nvd_checked=1 WHERE cve_id=?",
                    (v["cvss"], v["cvss_severity"], v["cve_id"]),
                )
        return []
