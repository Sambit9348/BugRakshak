import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.security import hash_password, require_admin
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


def test_health():
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}


def test_login_and_me():
    res = client.post("/auth/login", json={"email": "admin@test.local", "password": "AdminPass123!"})
    assert res.status_code == 200
    data = res.json()
    assert "access_token" in data
    assert "refresh_token" in data

    me = client.get("/auth/me", headers={"Authorization": f"Bearer {data['access_token']}"})
    assert me.status_code == 200
    assert me.json()["email"] == "admin@test.local"
    assert me.json()["role"] == "admin"


def test_refresh_token_rotation_and_logout():
    login_res = client.post("/auth/login", json={"email": "viewer@test.local", "password": "ViewerPass123!"})
    tokens = login_res.json()

    refresh_res = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refresh_res.status_code == 200
    new_tokens = refresh_res.json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]

    # Old refresh token must now be rejected
    reuse_res = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert reuse_res.status_code == 401

    # Logout revokes the new refresh token
    logout_res = client.post("/auth/logout", json={"refresh_token": new_tokens["refresh_token"]})
    assert logout_res.status_code == 204

    after_logout = client.post("/auth/refresh", json={"refresh_token": new_tokens["refresh_token"]})
    assert after_logout.status_code == 401
