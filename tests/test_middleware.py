# tests/test_middleware.py
"""
Tests for FastAPI middleware (rate limiting, security headers, timing).
"""

import pytest
import pytest_asyncio
import asyncio
import json
import time
from unittest.mock import AsyncMock, MagicMock, patch
from starlette.testclient import TestClient
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from backend.api.middleware import (
    TimingMiddleware,
    SecurityHeadersMiddleware,
    RateLimitMiddleware,
    RequestLoggingMiddleware,
)


# ── Simple test app ───────────────────────────────────────────────────────────

async def homepage(request: Request):
    return JSONResponse({"ok": True})

async def health(request: Request):
    return JSONResponse({"status": "ok"})

def make_app(*middleware_classes, **kwargs):
    app = Starlette(routes=[
        Route("/",         homepage),
        Route("/v1/health", health),
        Route("/v1/scan",  homepage),
    ])
    for mw_cls in reversed(middleware_classes):
        app.add_middleware(mw_cls, **{
            k: v for k, v in kwargs.items()
            if k in mw_cls.__init__.__code__.co_varnames
        })
    return app


# ── Timing Middleware ─────────────────────────────────────────────────────────

class TestTimingMiddleware:

    def test_adds_process_time_header(self):
        app    = make_app(TimingMiddleware)
        client = TestClient(app)
        res    = client.get("/")
        assert "X-Process-Time" in res.headers

    def test_process_time_ends_with_ms(self):
        app    = make_app(TimingMiddleware)
        client = TestClient(app)
        res    = client.get("/")
        assert res.headers["X-Process-Time"].endswith("ms")

    def test_process_time_is_positive(self):
        app    = make_app(TimingMiddleware)
        client = TestClient(app)
        res    = client.get("/")
        val = float(res.headers["X-Process-Time"].replace("ms", ""))
        assert val >= 0.0

    def test_multiple_requests_have_header(self):
        app    = make_app(TimingMiddleware)
        client = TestClient(app)
        for _ in range(5):
            res = client.get("/")
            assert "X-Process-Time" in res.headers


# ── Security Headers Middleware ───────────────────────────────────────────────

class TestSecurityHeadersMiddleware:

    @pytest.fixture
    def client(self):
        with patch.dict("os.environ", {"DEBUG": "True"}):
            app = make_app(SecurityHeadersMiddleware)
            return TestClient(app)

    def test_xss_protection_header(self, client):
        res = client.get("/")
        assert res.headers.get("X-XSS-Protection") == "1; mode=block"

    def test_content_type_nosniff(self, client):
        res = client.get("/")
        assert res.headers.get("X-Content-Type-Options") == "nosniff"

    def test_frame_options_deny(self, client):
        res = client.get("/")
        assert res.headers.get("X-Frame-Options") == "DENY"

    def test_referrer_policy(self, client):
        res = client.get("/")
        assert "strict-origin" in res.headers.get("Referrer-Policy", "")

    def test_no_hsts_in_debug(self, client):
        res = client.get("/")
        assert "Strict-Transport-Security" not in res.headers

    def test_hsts_in_production(self):
        with patch.dict("os.environ", {"DEBUG": "False"}):
            app    = make_app(SecurityHeadersMiddleware)
            client = TestClient(app)
            res    = client.get("/")
            assert "Strict-Transport-Security" in res.headers


# ── Rate Limit Middleware ─────────────────────────────────────────────────────

class TestRateLimitMiddleware:

    def test_rate_limit_config_scan(self):
        mw = RateLimitMiddleware(app=MagicMock(), redis_client=None)
        limit, window = mw._get_limit("/v1/scan")
        assert limit  == 60
        assert window == 60

    def test_rate_limit_config_batch(self):
        mw = RateLimitMiddleware(app=MagicMock(), redis_client=None)
        limit, window = mw._get_limit("/v1/scan/batch")
        assert limit  == 10
        assert window == 60

    def test_rate_limit_config_explain(self):
        mw = RateLimitMiddleware(app=MagicMock(), redis_client=None)
        limit, window = mw._get_limit("/v1/explain")
        assert limit  == 20
        assert window == 60

    def test_rate_limit_config_default(self):
        mw = RateLimitMiddleware(app=MagicMock(), redis_client=None)
        limit, window = mw._get_limit("/v1/health")
        assert limit  == 200
        assert window == 60

    def test_no_rate_limit_without_redis(self):
        """Without Redis, middleware should pass all requests through."""
        app    = make_app(RateLimitMiddleware)
        client = TestClient(app)
        for _ in range(5):
            res = client.get("/")
            assert res.status_code == 200   # not rate limited

    @pytest.mark.asyncio
    async def test_rate_limit_exceeded_with_redis(self):
        """With mock Redis, exceeding limit should return 429."""
        mock_redis = AsyncMock()
        mock_redis.incr.return_value = 61      # over the 60 req/min limit
        mock_redis.expire = AsyncMock()

        from starlette.testclient import TestClient
        app = Starlette(routes=[Route("/v1/scan", homepage)])
        app.add_middleware(RateLimitMiddleware, redis_client=mock_redis)

        client = TestClient(app, raise_server_exceptions=False)
        res = client.post("/v1/scan")
        assert res.status_code == 429
        assert "Rate limit exceeded" in res.json().get("detail", "")

    @pytest.mark.asyncio
    async def test_rate_limit_headers(self):
        """Response should include RateLimit headers."""
        mock_redis = AsyncMock()
        mock_redis.incr.return_value = 5
        mock_redis.expire = AsyncMock()

        app = Starlette(routes=[Route("/v1/scan", homepage)])
        app.add_middleware(RateLimitMiddleware, redis_client=mock_redis)
        client = TestClient(app)
        res = client.post("/v1/scan")

        assert "X-RateLimit-Limit"     in res.headers
        assert "X-RateLimit-Remaining" in res.headers
        assert res.headers["X-RateLimit-Limit"] == "60"


# ── Request Logging Middleware ────────────────────────────────────────────────

class TestRequestLoggingMiddleware:

    def test_skips_health_endpoint(self):
        """Health endpoint should not be logged (no noise)."""
        app    = make_app(RequestLoggingMiddleware)
        client = TestClient(app)
        import logging
        with patch.object(logging.getLogger("neuralguard.requests"), "info") as mock_log:
            client.get("/v1/health")
            mock_log.assert_not_called()

    def test_logs_scan_endpoint(self):
        """Scan endpoint should be logged."""
        app    = make_app(RequestLoggingMiddleware)
        client = TestClient(app)
        import logging
        with patch.object(logging.getLogger("neuralguard.requests"), "info") as mock_log:
            client.post("/v1/scan")
            mock_log.assert_called_once()

    def test_log_includes_method(self):
        """Log entry should include HTTP method."""
        logged_entries = []
        app = make_app(RequestLoggingMiddleware)
        client = TestClient(app)
        import logging
        with patch.object(logging.getLogger("neuralguard.requests"), "info",
                          side_effect=lambda msg: logged_entries.append(json.loads(msg))):
            client.post("/v1/scan")

        if logged_entries:
            assert logged_entries[0]["method"] == "POST"
            assert logged_entries[0]["path"] == "/v1/scan"
            assert "latency_ms" in logged_entries[0]
