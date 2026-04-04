# tests/test_api_routes.py
"""
NeuralGuard — API Route Tests
Tests FastAPI endpoints using httpx async client.
Run with: pytest tests/test_api_routes.py -v
"""

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from unittest.mock import AsyncMock, MagicMock, patch
import json


# ── Mock Pipeline ─────────────────────────────────────────────────────────────

def make_mock_pipeline():
    """Returns a fully mocked NeuralGuardPipeline for route testing."""
    from dataclasses import dataclass

    @dataclass
    class MockResult:
        score: float = 0.95
        confidence: float = 0.97
        latency_ms: float = 12.3

    pipeline = MagicMock()
    pipeline.version = "2.3.1"

    # Async modality mocks
    async def mock_text(*a, **kw):    return MockResult(score=0.95)
    async def mock_visual(*a, **kw):  return MockResult(score=0.90)
    async def mock_url(*a, **kw):     return MockResult(score=0.93)
    async def mock_dom(*a, **kw):     return MockResult(score=0.85)

    pipeline.text_model.predict_async   = mock_text
    pipeline.visual_model.predict_async = mock_visual
    pipeline.url_model.predict_async    = mock_url
    pipeline.dom_model.predict_async    = mock_dom

    pipeline.ensemble.fuse.return_value = 0.93
    pipeline.explainer.get_top_flags.return_value = [
        "Typosquatting: paypa1.com mimics paypal",
        "Urgency language detected",
        "Domain age: 3 days",
    ]

    async def mock_log(*a, **kw): pass
    pipeline.monitor.log_prediction = mock_log

    return pipeline


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def mock_pipeline():
    return make_mock_pipeline()


@pytest_asyncio.fixture
async def client(mock_pipeline):
    """Async HTTP test client with mocked pipeline injected."""
    from backend.api.main import app
    from backend.api.database import create_tables

    app.state.pipeline = mock_pipeline
    await create_tables()

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test"
    ) as c:
        yield c


# ── Health Tests ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_health_ok(client):
    r = await client.get("/v1/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["version"] == "2.3.1"


@pytest.mark.asyncio
async def test_health_models(client):
    r = await client.get("/v1/health/models")
    assert r.status_code == 200
    data = r.json()
    assert "roberta" in data
    assert "clip" in data


# ── Scan Tests ────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_scan_phishing_email(client):
    payload = {
        "subject": "URGENT: Your account is suspended",
        "sender":  "support@paypa1-verify.net",
        "body":    "Click immediately: http://paypal.fake-login.xyz",
        "urls":    ["http://paypal.fake-login.xyz"],
    }
    r = await client.post("/v1/scan", json=payload)
    assert r.status_code == 200
    data = r.json()

    assert "phishing_probability" in data
    assert "risk_level"           in data
    assert "verdict"              in data
    assert "modalities"           in data
    assert "top_flags"            in data
    assert "latency_ms"           in data
    assert data["phishing_probability"] >= 0.0
    assert data["phishing_probability"] <= 1.0
    assert data["risk_level"] in ["low", "medium", "high", "critical"]
    assert data["verdict"] in ["PHISHING", "LEGITIMATE"]


@pytest.mark.asyncio
async def test_scan_empty_email(client):
    """Empty email should still return a valid response."""
    r = await client.post("/v1/scan", json={})
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_scan_simple_response_shape(client):
    payload = {
        "subject": "URGENT verify your account",
        "sender": "alerts@paypa1-security.net",
        "body": "Your account is suspended. Click now.",
        "urls": ["http://paypal.verify-login.xyz/account"],
    }
    r = await client.post("/v1/scan/simple", json=payload)
    assert r.status_code == 200
    data = r.json()
    assert data["prediction"] in ["phishing", "legitimate"]
    assert isinstance(data["confidence"], float)
    assert 0.0 <= data["confidence"] <= 1.0
    assert isinstance(data["reasons"], list)
    assert len(data["reasons"]) >= 1


@pytest.mark.asyncio
async def test_scan_simple_requires_input(client):
    r = await client.post(
        "/v1/scan/simple",
        json={"subject": "", "sender": "", "body": "", "urls": []},
    )
    assert r.status_code == 400
    assert "Provide at least one" in r.json()["detail"]


@pytest.mark.asyncio
async def test_scan_batch_limit(client):
    """Batch endpoint rejects more than 50 emails."""
    emails = [{"subject": f"Email {i}", "body": "test"} for i in range(51)]
    r = await client.post("/v1/scan/batch", json=emails)
    assert r.status_code == 400
    assert "50" in r.json()["detail"]


@pytest.mark.asyncio
async def test_scan_batch_valid(client):
    emails = [{"subject": f"Email {i}", "body": "test"} for i in range(5)]
    r = await client.post("/v1/scan/batch", json=emails)
    assert r.status_code == 200
    data = r.json()
    assert data["total"] == 5
    assert len(data["results"]) == 5


# ── Feedback Tests ────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_feedback_valid(client):
    r = await client.post("/v1/feedback", json={
        "feedback_type": "false_positive",
        "original_score": 0.87,
        "user_note": "This is a legitimate company newsletter",
    })
    assert r.status_code == 200
    data = r.json()
    assert data["accepted"] is True
    assert "feedback_id" in data


@pytest.mark.asyncio
async def test_feedback_invalid_type(client):
    r = await client.post("/v1/feedback", json={
        "feedback_type": "invalid_type",
    })
    assert r.status_code == 400


@pytest.mark.asyncio
async def test_feedback_all_types(client):
    for fb_type in ["false_positive", "false_negative", "correct"]:
        r = await client.post("/v1/feedback", json={"feedback_type": fb_type})
        assert r.status_code == 200, f"Expected 200 for type: {fb_type}"


# ── Response Schema Tests ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_scan_response_schema(client):
    """Verify all required fields are present with correct types."""
    r = await client.post("/v1/scan", json={"body": "Test email body"})
    assert r.status_code == 200
    data = r.json()

    assert isinstance(data["phishing_probability"], float)
    assert isinstance(data["risk_level"],           str)
    assert isinstance(data["verdict"],              str)
    assert isinstance(data["top_flags"],            list)
    assert isinstance(data["latency_ms"],           float)
    assert isinstance(data["model_version"],        str)
    assert isinstance(data["modalities"],           dict)

    for mod_name, mod_data in data["modalities"].items():
        assert "score"      in mod_data
        assert "latency_ms" in mod_data
        assert "confidence" in mod_data
        assert 0.0 <= mod_data["score"] <= 1.0


# ── Edge Cases ────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_scan_unicode_email(client):
    """Handle international characters and emoji in email."""
    r = await client.post("/v1/scan", json={
        "subject": "您的账户已被暂停 ⚠️",
        "body":    "请立即验证您的身份: http://bank.fake.xyz/verify",
        "sender":  "noreply@банк.рф",
    })
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_scan_very_long_body(client):
    """Handle very long email bodies without crashing."""
    long_body = "This is a test. " * 1000   # 16,000 chars
    r = await client.post("/v1/scan", json={"body": long_body})
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_scan_many_urls(client):
    """Handle emails with many URLs."""
    urls = [f"http://suspicious-{i}.xyz/login" for i in range(20)]
    r = await client.post("/v1/scan", json={
        "body": "Click one of these links",
        "urls": urls,
    })
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_mpesa_stk_push_and_list(client, monkeypatch):
    monkeypatch.setenv("MPESA_CONSUMER_KEY", "key")
    monkeypatch.setenv("MPESA_CONSUMER_SECRET", "secret")
    monkeypatch.setenv("MPESA_SHORTCODE", "174379")
    monkeypatch.setenv("MPESA_PASSKEY", "pass")
    monkeypatch.setenv("MPESA_CALLBACK_URL", "https://example.com/callback")

    class MockRes:
        def __init__(self, status_code, payload):
            self.status_code = status_code
            self._payload = payload
            self.content = b"1"
        def json(self):
            return self._payload

    def fake_get(*args, **kwargs):
        return MockRes(200, {"access_token": "token123"})

    def fake_post(*args, **kwargs):
        return MockRes(
            200,
            {
                "MerchantRequestID": "m_1",
                "CheckoutRequestID": "ws_CO_123",
                "CustomerMessage": "Success. Request accepted.",
            },
        )

    monkeypatch.setattr("backend.api.routes.payments.requests.get", fake_get)
    monkeypatch.setattr("backend.api.routes.payments.requests.post", fake_post)

    r = await client.post("/v1/payments/mpesa/stk-push", json={
        "phone_number": "0712345678",
        "amount": 6900,
        "account_reference": "NG-PRO-TEAM01",
    })
    assert r.status_code == 200
    data = r.json()
    assert data["success"] is True
    assert data["checkout_request_id"] == "ws_CO_123"

    history = await client.get("/v1/payments/mpesa/transactions?limit=5")
    assert history.status_code == 200
    rows = history.json()
    assert isinstance(rows, list)
    assert len(rows) >= 1
    assert rows[0]["checkout_request_id"] == "ws_CO_123"
