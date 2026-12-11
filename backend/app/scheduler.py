"""Polls each source on its own interval and runs the watch rules after new incidents."""
import logging
import threading

from apscheduler.schedulers.background import BackgroundScheduler

from . import analytics
from .sources import build_sources

log = logging.getLogger("threatwatch.scheduler")

SOURCES = [s for s in build_sources() if s.enabled]
_scheduler: BackgroundScheduler | None = None


def run_source(source) -> dict:
    result = source.run()
    if source.name == "ransomware_live":
        analytics.refresh_group_counts()
        if result["ok"]:
            analytics.check_watchlist(result["new"])
            analytics.check_spikes()
    if source.name == "ransomware_live_groups":
        analytics.refresh_group_counts()
    return result


def run_all_once():
    """First poll: each source in its own thread so a slow or dead feed holds up no other.
    NVD enrichment waits for the KEV catalogue, and group playbooks wait for the listings
    that say which groups are active."""
    after = {"cisa_kev": [s for s in SOURCES if s.name == "nvd"],
             "ransomware_live": [s for s in SOURCES if s.name == "ransomware_live_profiles"]}
    chained = {x.name for xs in after.values() for x in xs}
    threads = []
    for s in SOURCES:
        if s.name in chained:
            continue
        chain = [s] + after.get(s.name, [])
        t = threading.Thread(target=lambda c=chain: [run_source(x) for x in c], daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()


def start():
    global _scheduler
    _scheduler = BackgroundScheduler(timezone="UTC", job_defaults={"coalesce": True, "max_instances": 1})
    for s in SOURCES:
        _scheduler.add_job(run_source, "interval", minutes=s.interval_min, args=[s], id=s.name)
    _scheduler.start()
    # First poll straight away, in the background, so the API comes up immediately.
    threading.Thread(target=run_all_once, daemon=True).start()
    log.info("scheduler started with %d sources", len(SOURCES))


def stop():
    if _scheduler:
        _scheduler.shutdown(wait=False)
