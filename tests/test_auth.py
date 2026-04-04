# tests/test_auth.py
"""
Tests for JWT authentication routes.
"""

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from unittest.mock import patch
import os


# ── Helpers ───────────────────────────────────────────────────────────────────

@pytest_asyncio.fixture
async def client():
    with patch.dict(os.environ, {"DEBUG": "True", "SECRET_KEY": "test-secret-key-32-chars-minimum!!"}):
        from backend.api.main import app
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test"
        ) as c:
            yield c


# ── Registration Tests ────────────────────────────────────────────────────────

class TestRegistration:

    @pytest.mark.asyncio
    async def test_register_returns_tokens(self, client):
        r = await client.post("/v1/auth/register", json={
            "email": "test@university.ac.uk",
            "password": "securepassword123",
            "name": "Test User",
        })
        assert r.status_code == 201
        data = r.json()
        assert "access_token"  in data
        assert "refresh_token" in data
        assert data["token_type"] == "bearer"

    @pytest.mark.asyncio
    async def test_register_short_password_rejected(self, client):
        r = await client.post("/v1/auth/register", json={
            "email": "test@test.com",
            "password": "short",   # < 8 chars
        })
        assert r.status_code == 422   # Pydantic validation error

    @pytest.mark.asyncio
    async def test_register_invalid_email_rejected(self, client):
        r = await client.post("/v1/auth/register", json={
            "email": "not-an-email",
            "password": "securepassword123",
        })
        assert r.status_code == 422


# ── Login Tests ───────────────────────────────────────────────────────────────

class TestLogin:

    @pytest.mark.asyncio
    async def test_login_debug_mode_accepts_any(self, client):
        """In DEBUG mode, any credentials should be accepted."""
        r = await client.post("/v1/auth/login",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            content="username=user@test.com&password=anypassword")
        assert r.status_code == 200
        data = r.json()
        assert "access_token"  in data
        assert "refresh_token" in data

    @pytest.mark.asyncio
    async def test_login_returns_bearer_type(self, client):
        r = await client.post("/v1/auth/login",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            content="username=u@t.com&password=pass")
        assert r.json()["token_type"] == "bearer"

    @pytest.mark.asyncio
    async def test_login_token_has_expiry(self, client):
        r = await client.post("/v1/auth/login",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            content="username=u@t.com&password=pass")
        assert r.json()["expires_in"] > 0


# ── Token Tests ───────────────────────────────────────────────────────────────

class TestTokens:

    @pytest_asyncio.fixture
    async def tokens(self, client):
        r = await client.post("/v1/auth/login",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            content="username=user@test.com&password=pass")
        return r.json()

    @pytest.mark.asyncio
    async def test_access_token_works_on_protected_route(self, client, tokens):
        r = await client.get("/v1/auth/me",
            headers={"Authorization": f"Bearer {tokens['access_token']}"})
        assert r.status_code == 200
        data = r.json()
        assert "email" in data
        assert "id"    in data

    @pytest.mark.asyncio
    async def test_invalid_token_rejected(self, client):
        r = await client.get("/v1/auth/me",
            headers={"Authorization": "Bearer invalid.token.here"})
        assert r.status_code == 401

    @pytest.mark.asyncio
    async def test_missing_token_rejected(self, client):
        r = await client.get("/v1/auth/me")
        assert r.status_code == 401

    @pytest.mark.asyncio
    async def test_refresh_returns_new_access_token(self, client, tokens):
        r = await client.post("/v1/auth/refresh", json={
            "refresh_token": tokens["refresh_token"]
        })
        assert r.status_code == 200
        new_data = r.json()
        assert "access_token" in new_data
        # New access token should be different from old one (new iat)
        # (may be same within same second in tests — just check it exists)

    @pytest.mark.asyncio
    async def test_invalid_refresh_token_rejected(self, client):
        r = await client.post("/v1/auth/refresh", json={
            "refresh_token": "completely.invalid.token"
        })
        assert r.status_code == 401

    @pytest.mark.asyncio
    async def test_logout_succeeds(self, client, tokens):
        r = await client.post("/v1/auth/logout",
            headers={"Authorization": f"Bearer {tokens['access_token']}"})
        assert r.status_code == 200
        assert r.json()["message"] == "Logged out successfully"


# ── Token Payload Tests ───────────────────────────────────────────────────────

class TestTokenPayload:
    """Validate JWT token structure and claims."""

    def test_token_has_valid_jwt_structure(self):
        """JWT must have 3 dot-separated base64 segments."""
        with patch.dict(os.environ, {"DEBUG": "True", "SECRET_KEY": "test-secret-32-chars-minimumXXXX"}):
            from backend.api.routes.auth import create_access_token
            from datetime import timedelta
            token = create_access_token("test_user_id", "test@test.com")
            parts = token.split(".")
            assert len(parts) == 3, "JWT must have header.payload.signature"

    def test_token_is_decodable(self):
        """Token should decode without error using the same secret."""
        with patch.dict(os.environ, {"SECRET_KEY": "test-secret-32-chars-minimumXXXX"}):
            from backend.api.routes.auth import create_access_token
            from jose import jwt
            token = create_access_token("uid_123", "user@test.com")
            payload = jwt.decode(token, "test-secret-32-chars-minimumXXXX", algorithms=["HS256"])
            assert payload["sub"]   == "uid_123"
            assert payload["email"] == "user@test.com"
            assert payload["type"]  == "access"

    def test_refresh_token_type_is_refresh(self):
        with patch.dict(os.environ, {"SECRET_KEY": "test-secret-32-chars-minimumXXXX"}):
            from backend.api.routes.auth import create_refresh_token
            from jose import jwt
            token   = create_refresh_token("uid_123")
            payload = jwt.decode(token, "test-secret-32-chars-minimumXXXX", algorithms=["HS256"])
            assert payload["type"] == "refresh"
