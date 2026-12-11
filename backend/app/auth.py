"""Sign-in: individual user accounts with a signed, expiring session cookie.

* The owner account comes from ADMIN_USERNAME / ADMIN_PASSWORD in .env. It is always an
  admin, can't be removed from the dashboard, and is how you get back in if locked out.
* Everyone else is added from the dashboard's Users panel by an admin, and stored in the
  database with a salted scrypt hash, never the password itself.
* Roles: "admin" can manage users; "member" can use everything else.
* Removing a user, or resetting their password, signs them out everywhere at once.

For SSO, put the app behind an identity-aware proxy (e.g. oauth2-proxy, Cloudflare Access,
Azure App Proxy) and set AUTH_DISABLED=true so the proxy is the only gate.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time

from fastapi import Depends, HTTPException, Request

from . import db
from .config import settings

COOKIE = "tw_session"
AUTH_DISABLED = os.getenv("AUTH_DISABLED", "false").lower() == "true"
# Set by docker-compose.prod.yml: the session cookie is only ever sent over HTTPS.
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"

MIN_PASSWORD = 12
ROLES = ("admin", "member")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._@+-]{1,63}$")
WEAK = {"", "change-me", "password", "admin"}

# ---------- login throttling: at most MAX_FAILS wrong passwords per IP per window ----------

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


# ---------- password hashing (stdlib scrypt) ----------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt, digest = stored.split("$")
        check = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(check.hex(), digest)
    except (ValueError, TypeError):
        return False


def generate_password() -> str:
    """A 16-character password that's easy to read out: no 0/O or 1/l/I."""
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(16))


def password_problem(password: str) -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"Passwords need at least {MIN_PASSWORD} characters."
    if password.lower() in WEAK:
        return "That password is too easy to guess."
    return None


def clean_username(name: str) -> str:
    return (name or "").strip().lower()


# ---------- accounts ----------

def owner_name() -> str:
    return clean_username(settings.admin_user)


def _owner_stamp() -> str:
    # Changes when the owner's password in .env changes, so old sessions stop working.
    return hashlib.sha256(f"{settings.admin_password}|{_secret.hex()}".encode()).hexdigest()[:12]


def get_account(username: str) -> dict | None:
    """The account behind a username: {username, role, stamp, owner}."""
    username = clean_username(username)
    if not username:
        return None
    if username == owner_name() and settings.admin_password not in WEAK:
        return {"username": username, "role": "admin", "stamp": _owner_stamp(), "owner": True}
    row = db.one("SELECT username, role, password_hash FROM users WHERE username=?", (username,))
    if not row:
        return None
    return {"username": row["username"], "role": row["role"], "stamp": row["password_hash"][-12:], "owner": False}


def check_credentials(user: str, password: str) -> dict | None:
    """The account if the username and password match, otherwise None."""
    username = clean_username(user)
    if username == owner_name():
        if settings.admin_password in WEAK:
            return None  # refuse to run open, or with the example password, by accident
        return get_account(username) if hmac.compare_digest(password, settings.admin_password) else None
    row = db.one("SELECT password_hash FROM users WHERE username=?", (username,))
    if not row:
        hash_password(password)  # same work either way, so timing doesn't reveal which usernames exist
        return None
    if not verify_password(password, row["password_hash"]):
        return None
    with db.tx() as conn:
        conn.execute("UPDATE users SET last_login=? WHERE username=?", (db.utcnow(), username))
    return get_account(username)


# ---------- sessions ----------

_secret = (settings.session_secret or secrets.token_hex(32)).encode()


def _sign(payload: bytes) -> str:
    return hmac.new(_secret, payload, hashlib.sha256).hexdigest()


def make_token(account: dict | str) -> str:
    if isinstance(account, str):
        account = get_account(account) or {"username": account, "stamp": ""}
    payload = base64.urlsafe_b64encode(json.dumps({
        "u": account["username"], "s": account.get("stamp", ""),
        "exp": int(time.time()) + settings.session_hours * 3600,
    }).encode())
    return f"{payload.decode()}.{_sign(payload)}"


def read_token(token: str | None) -> dict | None:
    """The signed-in account, or None if the token is bad, expired, or the account was
    removed or had its password reset since the token was issued."""
    if not token or "." not in token:
        return None
    payload, sig = token.rsplit(".", 1)
    if not hmac.compare_digest(sig, _sign(payload.encode())):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return None
    if data.get("exp", 0) <= time.time():
        return None
    account = get_account(data.get("u", ""))
    if not account or not hmac.compare_digest(account["stamp"], data.get("s", "")):
        return None
    return account


def current_account(request: Request) -> dict:
    if AUTH_DISABLED:
        return {"username": "sso", "role": "admin", "stamp": "", "owner": True}
    account = read_token(request.cookies.get(COOKIE))
    if not account:
        raise HTTPException(status_code=401, detail="Not signed in")
    return account


def require_user(request: Request) -> str:
    """Dependency for every signed-in endpoint: the username."""
    return current_account(request)["username"]


def require_admin(account: dict = Depends(current_account)) -> dict:
    if account["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can do that")
    return account
