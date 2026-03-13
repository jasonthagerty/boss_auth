"""Integration tests for boss_auth routes using FastAPI TestClient."""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient

from boss_auth import AuthConfig, AuthManager


@pytest.fixture
async def auth_manager(tmp_path):
    key = Fernet.generate_key().decode()
    db_url = f"sqlite+aiosqlite:///{tmp_path}/test.db"
    config = AuthConfig(
        secret_key=key,
        db_url=db_url,
        default_admin_password="adminpass123",
    )
    manager = AuthManager(config)
    await manager.init()
    return manager


@pytest.fixture
def app(auth_manager):
    app = FastAPI()
    app.include_router(auth_manager.router, prefix="/auth")
    return app


@pytest.fixture
def client(app):
    return TestClient(app, follow_redirects=False)


def _login(client: TestClient) -> str:
    """Login and return the session cookie value."""
    response = client.post(
        "/auth/login",
        data={"username": "admin", "password": "adminpass123", "next": "/"},
    )
    assert response.status_code == 302
    return response.cookies["boss_session"]


def test_login_success(client):
    response = client.post(
        "/auth/login",
        data={"username": "admin", "password": "adminpass123", "next": "/"},
    )
    assert response.status_code == 302
    assert "boss_session" in response.cookies


def test_login_failure(client):
    response = client.post(
        "/auth/login",
        data={"username": "admin", "password": "wrong", "next": "/"},
    )
    assert response.status_code == 401


def test_login_page(client):
    response = client.get("/auth/login")
    assert response.status_code == 200
    assert "Sign In" in response.text


def test_open_redirect_blocked(client):
    response = client.post(
        "/auth/login",
        data={
            "username": "admin",
            "password": "adminpass123",
            "next": "http://evil.com",
        },
    )
    assert response.status_code == 302
    assert response.headers["location"] == "/"


def test_me_unauthenticated(client):
    response = client.get("/auth/me")
    assert response.status_code == 401


def test_me_authenticated(client):
    cookie = _login(client)
    client.cookies.set("boss_session", cookie)
    response = client.get("/auth/me")
    assert response.status_code == 200
    data = response.json()
    assert data["username"] == "admin"
    assert "admin" in data["roles"]


def test_create_api_key(client):
    cookie = _login(client)
    client.cookies.set("boss_session", cookie)
    response = client.post("/auth/api-keys", json={"name": "test-key"})
    assert response.status_code == 200
    data = response.json()
    assert data["key"].startswith("boss")
    assert "." in data["key"]


def test_api_key_auth(client):
    cookie = _login(client)
    client.cookies.set("boss_session", cookie)
    key_resp = client.post("/auth/api-keys", json={"name": "ci-key"})
    api_key = key_resp.json()["key"]

    # Clear session cookie to test API key auth alone
    client.cookies.clear()
    response = client.get("/auth/me", headers={"X-API-Key": api_key})
    assert response.status_code == 200


def test_brute_force_lockout(client):
    for _ in range(5):
        client.post(
            "/auth/login",
            data={"username": "admin", "password": "wrong", "next": "/"},
        )
    # Now even correct password should be locked
    response = client.post(
        "/auth/login",
        data={"username": "admin", "password": "adminpass123", "next": "/"},
    )
    assert response.status_code == 401
