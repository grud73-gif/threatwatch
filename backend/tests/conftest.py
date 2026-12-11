import json
import os
import pathlib

os.environ["RUN_SCHEDULER"] = "false"
os.environ["ADMIN_PASSWORD"] = "test-password"
os.environ["SESSION_SECRET"] = "test-secret"
os.environ["BACKFILL_MONTHS"] = "0"
for k in ("SLACK_WEBHOOK_URL", "TEAMS_WEBHOOK_URL", "SMTP_HOST"):
    os.environ.pop(k, None)

import httpx  # noqa: E402
import pytest  # noqa: E402

FIX = pathlib.Path(__file__).parent / "fixtures"


def fixture_bytes(name: str) -> bytes:
    return (FIX / name).read_bytes()


def mock_client(routes: dict[str, tuple[int, bytes]]) -> httpx.Client:
    """httpx client that answers by URL substring; anything unmatched returns 503."""
    def handler(request: httpx.Request):
        for needle, (status, body) in routes.items():
            if needle in str(request.url):
                return httpx.Response(status, content=body)
        return httpx.Response(503, content=b"down")
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture(autouse=True)
def fresh_db(tmp_path):
    from app import db
    db.init(str(tmp_path / "test.db"))
    yield db


@pytest.fixture
def api():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        r = c.post("/api/login", json={"username": "admin", "password": "test-password"})
        assert r.status_code == 200
        yield c


def recent_victims():
    return json.loads(fixture_bytes("recentvictims.json"))
