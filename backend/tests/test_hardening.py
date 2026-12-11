from fastapi.testclient import TestClient

from app import auth
from app.main import app


def test_login_is_throttled_after_repeated_failures():
    auth._fails.clear()
    with TestClient(app) as c:
        for _ in range(auth.MAX_FAILS):
            assert c.post("/api/login", json={"username": "admin", "password": "wrong"}).status_code == 401
        # even the right password is refused while throttled
        r = c.post("/api/login", json={"username": "admin", "password": "test-password"})
        assert r.status_code == 429
    auth._fails.clear()


def test_weak_example_password_never_works(monkeypatch):
    monkeypatch.setattr(auth.settings, "admin_password", "change-me")
    assert not auth.check_credentials("admin", "change-me")


def test_secure_cookie_when_enabled(monkeypatch):
    auth._fails.clear()
    monkeypatch.setattr(auth, "COOKIE_SECURE", True)
    with TestClient(app) as c:
        r = c.post("/api/login", json={"username": "admin", "password": "test-password"})
        cookie = r.headers["set-cookie"].lower()
        assert "secure" in cookie and "httponly" in cookie and "samesite=strict" in cookie


def test_api_docs_hidden_by_default():
    with TestClient(app) as c:
        assert c.get("/api/openapi.json").status_code == 404
