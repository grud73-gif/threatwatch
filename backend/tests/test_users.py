from fastapi.testclient import TestClient

from app import auth, db
from app.main import app


def login(c, username, password):
    return c.post("/api/login", json={"username": username, "password": password})


def test_password_hashing():
    h = auth.hash_password("a long enough password")
    assert h.startswith("scrypt$") and "a long enough password" not in h
    assert auth.verify_password("a long enough password", h)
    assert not auth.verify_password("wrong", h)
    assert len(auth.generate_password()) == 16


def test_admin_adds_member_who_can_sign_in_but_not_manage_users(api):
    auth._fails.clear()
    r = api.post("/api/users", json={"username": "Dana@intelliflo.com", "display_name": "Dana", "role": "member"}).json()
    assert r["username"] == "dana@intelliflo.com" and len(r["password"]) == 16
    stored = db.one("SELECT password_hash FROM users WHERE username='dana@intelliflo.com'")["password_hash"]
    assert r["password"] not in stored  # only the hash is kept

    with TestClient(app) as dana:
        assert login(dana, "dana@intelliflo.com", r["password"]).json()["role"] == "member"
        assert dana.get("/api/me").json()["user"] == "dana@intelliflo.com"
        assert dana.get("/api/overview").status_code == 200
        assert dana.get("/api/users").status_code == 403
        assert dana.post("/api/users", json={"username": "x1"}).status_code == 403
        assert db.one("SELECT last_login FROM users WHERE username='dana@intelliflo.com'")["last_login"]


def test_reset_and_remove_sign_the_user_out(api):
    auth._fails.clear()
    new = api.post("/api/users", json={"username": "sam", "role": "member"}).json()
    uid = [u for u in new["users"] if u["username"] == "sam"][0]["id"]
    with TestClient(app) as sam:
        login(sam, "sam", new["password"])
        assert sam.get("/api/me").status_code == 200
        reset = api.post(f"/api/users/{uid}/reset-password").json()
        assert sam.get("/api/me").status_code == 401          # old session ended
        assert login(sam, "sam", new["password"]).status_code == 401
        assert login(sam, "sam", reset["password"]).status_code == 200
        api.delete(f"/api/users/{uid}")
        assert sam.get("/api/me").status_code == 401          # removed: signed out


def test_member_changes_own_password_and_owner_is_protected(api):
    auth._fails.clear()
    new = api.post("/api/users", json={"username": "lee", "role": "admin"}).json()
    with TestClient(app) as lee:
        login(lee, "lee", new["password"])
        assert lee.post("/api/me/password", json={"current": "nope", "new": "x" * 20}).status_code == 400
        assert lee.post("/api/me/password", json={"current": new["password"], "new": "short"}).status_code == 400
        assert lee.post("/api/me/password", json={"current": new["password"], "new": "a brand new passphrase"}).status_code == 200
        assert lee.get("/api/me").status_code == 200            # this browser stays signed in
        assert lee.get("/api/users").status_code == 200         # admins can manage users
        uid = [u for u in lee.get("/api/users").json() if u["username"] == "lee"][0]["id"]
        assert lee.delete(f"/api/users/{uid}").status_code == 400  # can't remove yourself
    assert api.post("/api/me/password", json={"current": "test-password", "new": "x" * 20}).status_code == 400
    owner = api.get("/api/users").json()[0]
    assert owner["owner"] and owner["username"] == "admin"
    assert api.post("/api/users", json={"username": "admin"}).status_code == 400
    assert api.post("/api/users", json={"username": "bad name!"}).status_code == 400


def test_changes_record_who_made_them(api):
    with db.tx() as conn:
        conn.execute("""INSERT INTO incidents (victim, victim_key, grp, discovered, discovered_day, source, status, created_at)
                        VALUES ('Acme','acme','akira','2026-12-10T00:00:00+00:00','2026-12-10','test','claimed','x')""")
    iid = db.one("SELECT id FROM incidents")["id"]
    api.patch(f"/api/incidents/{iid}", json={"status": "company_confirmed", "notes": "Press release"})
    d = api.get(f"/api/incidents/{iid}").json()
    assert d["updated_by"] == "admin" and d["updated_at"]
    api.post("/api/watchlist", json={"kind": "organisation", "value": "Acme"})
    assert db.one("SELECT created_by FROM watchlist WHERE value='Acme'")["created_by"] == "admin"
