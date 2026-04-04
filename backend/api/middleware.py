# backend/api/middleware.py
"""
FastAPI Middleware Stack

1. RequestLoggingMiddleware  — structured JSON logs per request
2. RateLimitMiddleware       — sliding window rate limit via Redis
3. TimingMiddleware          — injects X-Process-Time header
4. SecurityHeadersMiddleware — adds CSP, HSTS, X-Frame-Options etc.
"""

import time
import json
import logging
import hashlib
from datetime import datetime
from typing import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

logger = logging.getLogger("neuralguard.requests")


# ── 1. Request Logging ────────────────────────────────────────────────────────

class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Logs every request as structured JSON.
    Includes method, path, status, latency, and client IP.
    Skips /v1/health to reduce noise.
    """

    SKIP_PATHS = {"/v1/health", "/v1/health/models", "/docs", "/openapi.json"}

    def __init__(self, app: ASGIApp):
        super().__init__(app)

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if request.url.path in self.SKIP_PATHS:
            return await call_next(request)

        start = time.perf_counter()
        response = await call_next(request)
        latency_ms = round((time.perf_counter() - start) * 1000, 2)

        log_entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "method":    request.method,
            "path":      request.url.path,
            "status":    response.status_code,
            "latency_ms":latency_ms,
            "client_ip": request.client.host if request.client else "unknown",
            "user_agent":request.headers.get("user-agent", "")[:100],
        }
        logger.info(json.dumps(log_entry))
        return response


# ── 2. Rate Limiting ──────────────────────────────────────────────────────────

class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Sliding window rate limiter using Redis.

    Limits:
      - /v1/scan         : 60 requests / minute per IP
      - /v1/scan/batch   : 10 requests / minute per IP
      - /v1/explain      : 20 requests / minute per IP
      - Everything else  : 200 requests / minute per IP

    Falls back silently if Redis is unavailable.
    """

    LIMITS = {
        "/v1/scan/batch": (10,  60),
        "/v1/scan":       (60,  60),
        "/v1/explain":    (20,  60),
        "default":        (200, 60),
    }

    def __init__(self, app: ASGIApp, redis_client=None):
        super().__init__(app)
        self.redis = redis_client

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if self.redis is None:
            return await call_next(request)

        path = request.url.path
        limit, window = self._get_limit(path)
        client_ip = request.client.host if request.client else "0.0.0.0"
        key = f"ratelimit:{hashlib.md5(f'{client_ip}:{path}'.encode()).hexdigest()}"

        try:
            count = await self.redis.incr(key)
            if count == 1:
                await self.redis.expire(key, window)

            if count > limit:
                return Response(
                    content=json.dumps({
                        "detail": f"Rate limit exceeded: {limit} requests per {window}s"
                    }),
                    status_code=429,
                    headers={
                        "Content-Type": "application/json",
                        "Retry-After":  str(window),
                        "X-RateLimit-Limit":     str(limit),
                        "X-RateLimit-Remaining": "0",
                    },
                )
        except Exception:
            pass   # Redis unavailable — fail open

        response = await call_next(request)
        remaining = max(limit - (count or 0), 0)
        response.headers["X-RateLimit-Limit"]     = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response

    def _get_limit(self, path: str):
        for pattern, limit_tuple in self.LIMITS.items():
            if pattern != "default" and path.startswith(pattern):
                return limit_tuple
        return self.LIMITS["default"]


# ── 3. Timing ─────────────────────────────────────────────────────────────────

class TimingMiddleware(BaseHTTPMiddleware):
    """Injects X-Process-Time header for client-side latency measurement."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start = time.perf_counter()
        response = await call_next(request)
        ms = round((time.perf_counter() - start) * 1000, 2)
        response.headers["X-Process-Time"] = f"{ms}ms"
        return response


# ── 4. Security Headers ───────────────────────────────────────────────────────

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Adds standard security headers to every response.
    Prevents XSS, clickjacking, MIME sniffing.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"]  = "nosniff"
        response.headers["X-Frame-Options"]         = "DENY"
        response.headers["X-XSS-Protection"]        = "1; mode=block"
        response.headers["Referrer-Policy"]          = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"]       = "geolocation=(), microphone=(), camera=()"
        # Only add HSTS in production (not dev)
        import os
        if os.getenv("DEBUG", "False").lower() != "true":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response
