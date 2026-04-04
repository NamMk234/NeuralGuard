# tests/conftest.py
"""
Shared pytest fixtures for NeuralGuard test suite.
"""

import pytest
import pytest_asyncio
import asyncio
import os

# ── Event loop for async tests ────────────────────────────────────────────────
@pytest.fixture(scope="session")
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


# ── Environment setup ─────────────────────────────────────────────────────────
@pytest.fixture(autouse=True)
def set_test_env(monkeypatch):
    """Force test environment vars so no real DB/API is called."""
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setenv("MLFLOW_TRACKING_URI", "sqlite:///test_mlflow.db")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test_key")
    monkeypatch.setenv("DEBUG", "True")


# ── Sample emails ─────────────────────────────────────────────────────────────
@pytest.fixture
def phishing_email_raw():
    return """From: security@paypa1-verify.net
To: victim@example.com
Subject: URGENT: Your PayPal account is suspended
MIME-Version: 1.0
Content-Type: text/plain

Dear Customer,

We detected suspicious activity. Verify IMMEDIATELY:
http://paypal.secure-login.xyz/restore

You have 24 HOURS.

PayPal Security Team
"""

@pytest.fixture
def legitimate_email_raw():
    return """From: newsletters@medium.com
To: reader@example.com
Subject: Your weekly reading list
MIME-Version: 1.0
Content-Type: text/plain

Hi there,

Here are your top stories this week:
1. Understanding Transformers
2. Python best practices 2025

Unsubscribe: https://medium.com/unsubscribe
Medium, 548 Market St, San Francisco, CA
"""

@pytest.fixture
def phishing_features():
    """Pre-parsed EmailFeatures for a phishing email."""
    from backend.features.email_parser import EmailParser
    parser = EmailParser()
    return parser.parse(
        subject="URGENT: Verify your account NOW",
        sender="no-reply@paypa1-notify.xyz",
        body="Your account is suspended. Click: http://fake-paypal.xyz/verify",
        urls=["http://fake-paypal.xyz/verify"],
    )

@pytest.fixture
def legitimate_features():
    """Pre-parsed EmailFeatures for a legitimate email."""
    from backend.features.email_parser import EmailParser
    parser = EmailParser()
    return parser.parse(
        subject="Your GitHub pull request was merged",
        sender="noreply@github.com",
        body="Your PR #42 was merged into main. View it at https://github.com/org/repo/pull/42",
        urls=["https://github.com/org/repo/pull/42"],
    )
