import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.security import hash_password
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.user import User, UserRole

SQLALCHEMY_TEST_URL = "sqlite://"
engine = create_engine(
    SQLALCHEMY_TEST_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture(autouse=True)
def setup_db():
    Base.metadata.create_all(bind=engine)
    app.dependency_overrides[get_db] = override_get_db
    db = TestingSessionLocal()
    db.add(User(email="admin@test.local", hashed_password=hash_password("AdminPass123!"), role=UserRole.ADMIN))
    db.add(User(email="viewer@test.local", hashed_password=hash_password("ViewerPass123!"), role=UserRole.VIEWER))
    db.commit()
    db.close()
    yield
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)


client = TestClient(app)


def _get_token(email: str, password: str) -> str:
    res = client.post("/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    return res.json()["access_token"]


def test_ingest_requires_auth():
    res = client.post(
        "/logs/ingest",
        json={"source_ip": "192.168.1.10", "method": "GET", "path": "/api/test", "status_code": 200},
    )
    assert res.status_code == 401


def test_ingest_valid_and_invalid_ip():
    token = _get_token("admin@test.local", "AdminPass123!")
    headers = {"Authorization": f"Bearer {token}"}

    bad = client.post(
        "/logs/ingest",
        headers=headers,
        json={"source_ip": "not-an-ip", "method": "GET", "path": "/api/test", "status_code": 200},
    )
    assert bad.status_code == 422

    ok = client.post(
        "/logs/ingest",
        headers=headers,
        json={"source_ip": "192.168.1.10", "method": "get", "path": "/api/test", "status_code": 200},
    )
    assert ok.status_code == 201
    assert ok.json()["method"] == "GET"
    assert ok.json()["is_synthetic"] is False


def test_simulator_creates_synthetic_events():
    token = _get_token("viewer@test.local", "ViewerPass123!")
    headers = {"Authorization": f"Bearer {token}"}

    res = client.post("/simulator/run", headers=headers, json={"scenario": "sql_injection", "count": 3})
    assert res.status_code == 201
    data = res.json()
    assert data["scenario"] == "sql_injection"
    assert data["created_count"] == 3
    assert len(data["event_ids"]) == 3

    logs = client.get("/logs?limit=10", headers=headers)
    assert logs.status_code == 200
    assert len(logs.json()) == 3
    assert all(ev["is_synthetic"] is True for ev in logs.json())


def test_public_tracker_and_ingest():
    js_res = client.get("/tracker.js")
    assert js_res.status_code == 200
    assert "application/javascript" in js_res.headers["content-type"]
    assert js_res.headers["access-control-allow-origin"] == "*"

    bad_res = client.post(
        "/logs/ingest/public",
        headers={"X-Tracker-Key": "wrong-key"},
        json={"source_ip": "127.0.0.1", "method": "GET", "path": "/home", "status_code": 200},
    )
    assert bad_res.status_code == 401

    ok_res = client.post(
        "/logs/ingest/public",
        headers={"X-Tracker-Key": "tr_public_dev_key_123"},
        json={
            "source_ip": "127.0.0.1",
            "method": "GET",
            "path": "/pricing",
            "status_code": 200,
            "event_type": "pageview",
        },
    )
    assert ok_res.status_code == 201
    assert ok_res.json()["path"] == "/pricing"
    assert ok_res.headers["access-control-allow-origin"] == "*"
