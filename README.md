# ThreatWatch

A self-refreshing dashboard for ransomware and extortion activity, actively exploited
vulnerabilities and government alerts, with a focus on Australia and the UK. It is an
intelligence tool for situational awareness, not a response platform.

Every item shows its source, and every leak-site listing is marked **Claimed** until you
record company or official confirmation.

## Run it on your own computer (no Docker)

You need Python 3.10 or newer. On Windows, if you don't have it, install "Python 3.12"
from the Microsoft Store (no admin rights needed).

- **Windows:** double-click `start.bat`.
- **Mac / Linux:** run `./start.sh` in a terminal.

The first run takes a minute to set up and asks you to choose a password (the username
is `admin`). Your browser then opens http://localhost:8080. Leave the window open while
you use ThreatWatch; close it to stop. Next time, double-click `start.bat` again.

Settings (webhooks, intervals, port) are in `.env` next to `start.bat`. It only listens
on your own machine, so nobody else on the network can reach it.

## Host it on a server (AWS Lightsail, about $7 a month)

On a fresh Ubuntu server with ports 22, 80 and 443 open:

```bash
git clone https://github.com/grud73-gif/threatwatch.git && sudo bash threatwatch/deploy/setup.sh
```

`deploy/setup.sh` installs Docker, asks for a password (12+ characters), picks a free HTTPS
address (`<server-ip>.sslip.io`, or set `DOMAIN` in `.env` for your own) and starts ThreatWatch
behind [Caddy](https://caddyserver.com), which gets and renews the certificate itself.
Update with `sudo bash threatwatch/deploy/update.sh`. Over HTTPS the dashboard can be
installed as an app on desktop and phone.

It also turns on automatic security updates, with a reboot at 04:00 UTC only when an
update needs one (ThreatWatch restarts by itself). Re-running `setup.sh` is safe.

The production stack is `Dockerfile` (API + pre-built dashboard in one image) and
`docker-compose.prod.yml` (ThreatWatch + Caddy). On a server the login cookie is HTTPS-only
and five wrong passwords lock an address out for 15 minutes.

If you change the dashboard code, rebuild it with `cd frontend && npm install && npm run build`
and commit `frontend/dist`, which the server uses as-is.

The older two-container `docker-compose.yml` (nginx + API) still works for local Docker use:
`cp .env.example .env`, set `ADMIN_PASSWORD` and `SESSION_SECRET`, then `docker compose up -d --build`.

## What it shows

| View | What it answers |
| --- | --- |
| Overview | Listings in the last 24 hours, 7 and 30 days against the previous period; new KEV entries; ACSC and NCSC items; Australia and UK counts (click to focus) |
| World map | Victims by country, sized by count. Amber dashed = claimed, red = confirmed. Click a bubble to filter |
| Timeline | New listings per day, stacked by the top groups, with ACSC (A) and NCSC (N) items marked |
| Group leaderboard | Most active groups in the window, change against the previous window, spike flag. Click for a drill-down of victims, sectors and countries |
| Method and impact | How the groups behind the listings are known to get in (plain English, mapped to MITRE ATT&CK), which sectors are hit, and the CVEs in their playbooks checked against CISA KEV |
| Latest listings | Every listing with its source link. Click a victim for what's impacted (profile, sector, claimed data size, attack date, press) and how that group operates. Click a status badge to record confirmation and evidence |
| Exploited vulnerabilities | Newest CISA KEV entries, Microsoft / .NET / IIS highlighted, ransomware use flagged, CVSS from NVD, linked to any alert that mentions the CVE |
| Alerts feed | ACSC, NCSC and media items in one stream, labelled by source |
| Watchlist | Organisations, sectors or countries to watch; new matching listings are flagged and notified |

The filter bar (window, country, group, sector, claimed/confirmed, search) applies to the
overview counts, map, timeline, leaderboard and listings. The page refreshes every minute.
Source health pills in the header turn amber when a source is stale; click one to poll it now.

## Sources

| Source | What | Default poll |
| --- | --- | --- |
| [ransomware.live API](https://www.ransomware.live/apidocs) | Leak-site victim listings, group names and aliases, and group playbooks (techniques, tools, CVEs) | 15 min (groups daily, playbooks weekly) |
| [CISA KEV JSON](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Actively exploited CVEs | 6 h |
| [ACSC](https://www.cyber.gov.au) RSS | Australian alerts and advisories | 1 h |
| [UK NCSC](https://www.ncsc.gov.uk) RSS | UK news, alerts and guidance | 1 h |
| The Record, BleepingComputer RSS | Media, tagged as such | 1 h |
| [NVD API](https://nvd.nist.gov/developers) | CVSS scores for KEV entries | 6 h, small batches |

Only aggregator APIs and official or media feeds are used. The app never connects to
criminal leak sites and stores metadata only. Check each source's terms before
commercial use; ransomware.live offers a PRO API key (`RANSOMWARE_LIVE_API_KEY`).

Cyber Daily (cyberdaily.au) has no working RSS feed at the time of writing; add any feed
with `MEDIA_FEEDS=Name|URL,...`.

## Method: what it can and can't tell you

A group's playbook is how that group is known to operate, from published threat reporting
collected by ransomware.live. It is not a confirmed account of how any one victim was
breached; that only comes from the victim or an official investigation. About half of
listings come from groups with no published playbook (often newer or self-styled groups).
Victim profiles marked as AI-written come from ransomware.live and should be checked.
Leak-site addresses in the source data are never stored or linked.

## Alerts

- **Watchlist**: add an organisation, a sector, or a country code. An organisation can
  carry other names and websites (leak sites often list a victim only by its domain, e.g.
  Hargreaves Lansdown as `hl.co.uk`). Six UK wealth and platform firms are watched out of
  the box. New listings from the last 7 days that match are notified once each; older
  history shows in the dashboard only. Click a watch to see its listings for the year.
- **Spike rule**: a group's listings in the last 24 hours exceed 3x its daily average over
  the 30 days before that, and number at least 3 (`SPIKE_MULTIPLIER`, `SPIKE_MIN_LISTINGS`).
  One notification per group per day.
- **Channels**: Slack webhook, Teams webhook and/or SMTP email, set in `.env`. With none
  set, notifications still show in the dashboard. **Send test spike** sends a labelled test
  through every configured channel.

## Login and users

- **Owner**: `ADMIN_USERNAME` / `ADMIN_PASSWORD` from `.env`. Always an admin, can't be removed
  from the dashboard, and is how you get back in if locked out. Logins are refused if
  `ADMIN_PASSWORD` is empty or the example value.
- **Everyone else**: an admin adds them from the account menu (top right) → **Users**. A strong
  password is generated and shown once to pass on; only a salted scrypt hash is stored.
  People change their own password from the same menu.
- **Roles**: admins manage users; members can do everything else. Removing someone or
  resetting their password signs them out everywhere immediately.
- Status changes and watchlist entries record who made them.

Sessions last 12 hours (`SESSION_HOURS`).

For SSO, put the app behind an identity-aware proxy (oauth2-proxy with Entra ID or
Google, Cloudflare Access, Azure App Proxy), set `AUTH_DISABLED=true`, and make sure
the proxy is the only route to the app.

## Add a new source

1. Create `backend/app/sources/my_source.py` with a class that subclasses `Source`
   (see `sources/base.py`). Set `name`, `label` and `interval_min`, and implement:
   - `fetch()` returns a list of normalised dicts and raises on failure;
   - `store(records)` writes them and returns the new ones.
   RSS feeds can subclass `RssSource` and only set `feeds`.
2. Add an instance to `build_sources()` in `sources/__init__.py`.

Polling, logging, error handling and the stale indicator come from the base class.
A failing source is logged and marked stale; the others keep running.

## Development

```bash
# backend
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest -q
ADMIN_PASSWORD=dev .venv/bin/uvicorn app.main:app --reload --port 8000

# frontend (proxies /api to :8000)
cd frontend
npm install && npm run dev
```

Tests run offline against recorded samples and cover the adapters, de-duplication,
spike and watchlist rules, login, the API and stale-source handling.

## API

All under `/api`, all need a session except `/api/health` and `/api/login`.

`GET overview, incidents, map, timeline, groups, groups/{name}, vulnerabilities, alerts,
filters, sources, poll-log, watchlist, notifications` ·
`PATCH incidents/{id}` (status, notes) · `POST sources/{name}/poll, watchlist,
notifications/test-spike, login, logout` · `DELETE watchlist/{id}`.

Most incident endpoints take `days`, `country` (ISO codes, comma-separated), `group`,
`sector`, `status` (`claimed`, `confirmed`, or a specific status) and `q`.

## Data model

- **incidents**: victim, country, sector, group, discovered date, source, source URL,
  status (claimed, company confirmed, officially confirmed), notes. De-duplicated on
  victim + group + day, keeping the earliest sighting.
- **groups**: name, aliases, first and last seen, listing counts over 7, 30 and 90 days.
- **vulnerabilities**: CVE, vendor, product, description, CVSS, date added to KEV,
  known ransomware use.
- **alerts**: source (ACSC, NCSC, media), title, summary, published, URL, linked CVEs.
- **poll_log**: every poll with timestamp, result, counts and error, for audit.
