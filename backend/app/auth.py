"""Simple username/password login with a signed, expiring session cookie.

For SSO, put the app behind an identity-aware proxy (e.g. oauth2-proxy, Cloudflare Access,
Azure App Proxy) and set AUTH_DISABLED=true so the proxy is the only gate.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time

from fastapi import HTTPException, Request

from .config import settings

COOKIE = "tw_session"
AUTH_DISABLED = os.getenv("AUTH_DISABLED", "false").lower() == "true"
# Set by docker-compose.prod.yml: the session cookie is only ever sent over HTTPS.
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"

# Login throttling: at most MAX_FAILS wrong passwords per IP address per window.
MAX_FAILS = 5
FAIL_WINDOW = 15 * 60
_fails: dict[str, list[float]] = {}


def too_many_attempts(ip: str) -> bool:
    now = time.time()
    recent = [t for t in _fails.get(ip, []) if now - t < FAIL_WINDOW]
    _fails[ip] = recent
    return len(recent) >= MAX_FAILS


def record_failure(ip: str):
    _fails.setdefault(ip, []).append(time.time())


def clear_failures(ip: str):
    _fails.pop(ip, None)
_secret = (settings.session_secret or secrets.token_hex(32)).encode()


def _sign(payload: bytes) -> str:
    return hmac.new(_secret, payload, hashlib.sha256).hexdigest()


def make_token(user: str) -> str:
    payload = base64.urlsafe_b64encode(
        json.dumps({"u": user, "exp": int(time.time()) + settings.session_hours * 3600}).encode()
    )
    return f"{payload.decode()}.{_sign(payload)}"


def read_token(token: str | None) -> str | None:
    if not token or "." not in token:
        return None
    payload, sig = token.rsplit(".", 1)
    if not hmac.compare_digest(sig, _sign(payload.encode())):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return None
    return data["u"] if data.get("exp", 0) > time.time() else None


WEAK = {"", "change-me", "password", "admin"}


def check_credentials(user: str, password: str) -> bool:
    if settings.admin_password in WEAK:
        return False  # refuse to run open, or with the example password, by accident
    return hmac.compare_digest(user, settings.admin_user) and hmac.compare_digest(
        password, settings.admin_password
    )


def require_user(request: Request) -> str:
    if AUTH_DISABLED:
        return "sso"
    user = read_token(request.cookies.get(COOKIE))
    if not user:
        raise HTTPException(status_code=401, detail="Not signed in")
    return user
