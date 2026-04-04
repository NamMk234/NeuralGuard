# tests/test_pipeline.py
"""
NeuralGuard — Unit & Integration Tests
Run with: pytest tests/ -v --cov=backend --cov-report=html
"""

import pytest
import numpy as np
import asyncio
from unittest.mock import MagicMock, AsyncMock, patch

from backend.features.email_parser import EmailParser, EmailFeatures
from backend.models.ensemble_model import NeuralGuardEnsemble, EnsembleConfig
from backend.models.url_model import URLAnalyzer, URLTran
from backend.explainability.xai_engine import NLExplainer


# ── Fixtures ──────────────────────────────────────────────────────────────────

PHISHING_EMAIL = """From: security@paypa1-verify.net
To: victim@gmail.com
Subject: URGENT: Your account is suspended

Dear Customer,

Your PayPal account has been limited. Click immediately to restore:
http://paypal.secure-login.xyz/verify/account

You have 24 HOURS or your account will be permanently closed.

PayPal Security Team
"""

LEGITIMATE_EMAIL = """From: newsletter@medium.com
To: reader@gmail.com
Subject: Your weekly reading list

Hi there,

Here are your top stories for this week:
1. Understanding Large Language Models
2. Python best practices in 2024

Unsubscribe | Manage preferences
Medium, 548 Market St, San Francisco, CA 94104
"""


# ── Email Parser Tests ────────────────────────────────────────────────────────

class TestEmailParser:
    def setup_method(self):
        self.parser = EmailParser()

    def test_parse_raw_mime(self):
        feat = self.parser.parse(raw=PHISHING_EMAIL)
        assert feat.subject == "URGENT: Your account is suspended"
        assert "paypa1-verify.net" in feat.sender_domain
        assert len(feat.urls) > 0

    def test_url_extraction(self):
        feat = self.parser.parse(raw=PHISHING_EMAIL)
        assert "http://paypal.secure-login.xyz/verify/account" in feat.urls
        assert feat.has_http_url is True

    def test_urgency_score_phishing(self):
        feat = self.parser.parse(raw=PHISHING_EMAIL)
        assert feat.urgency_score > 0.3, "Phishing email should have high urgency score"

    def test_urgency_score_legitimate(self):
        feat = self.parser.parse(raw=LEGITIMATE_EMAIL)
        assert feat.urgency_score < 0.2, "Legitimate email should have low urgency score"

    def test_feature_vector_length(self):
        feat = self.parser.parse(raw=PHISHING_EMAIL)
        assert feat.feature_vector is not None
        assert len(feat.feature_vector) == 42, "Feature vector must be exactly 42 dimensions"

    def test_feature_vector_all_numeric(self):
        feat = self.parser.parse(raw=PHISHING_EMAIL)
        for i, v in enumerate(feat.feature_vector):
            assert isinstance(v, (int, float)), f"Feature {i} is not numeric: {type(v)}"

    def test_html_parsing(self):
        html_email = """From: test@example.com\nSubject: Test\n\n"""
        html_body = "<html><body><form action='steal.php'><input name='password'/></form></body></html>"
        feat = self.parser.parse(sender="test@example.com", subject="Test", html_body=html_body)
        assert feat.has_html is True
        assert feat.has_form is True

    def test_structured_input(self):
        feat = self.parser.parse(
            subject="Verify your account now",
            sender="fake@bank.xyz",
            body="Click here immediately: http://evil.com",
            urls=["http://evil.com"],
        )
        assert feat.subject_urgency is True
        assert feat.url_count >= 1


# ── Ensemble Model Tests ──────────────────────────────────────────────────────

class TestEnsemble:
    def setup_method(self):
        self.ensemble = NeuralGuardEnsemble()

    def test_fuse_all_phishing(self):
        score = self.ensemble.fuse(roberta=0.95, clip=0.90, urltran=0.97, dom=0.88)
        assert score > 0.9, "All-phishing modalities should yield high ensemble score"

    def test_fuse_all_legitimate(self):
        score = self.ensemble.fuse(roberta=0.02, clip=0.03, urltran=0.01, dom=0.02)
        assert score < 0.1, "All-legitimate modalities should yield low ensemble score"

    def test_fuse_mixed_signals(self):
        score = self.ensemble.fuse(roberta=0.8, clip=0.1, urltran=0.9, dom=0.2)
        assert 0.3 < score < 0.8, "Mixed signals should yield intermediate score"

    def test_weights_sum_to_one(self):
        cfg = self.ensemble.config
        total = cfg.weight_roberta + cfg.weight_clip + cfg.weight_urltran + cfg.weight_dom_gnn
        assert abs(total - 1.0) < 1e-6, f"Weights must sum to 1.0, got {total}"

    def test_risk_levels(self):
        assert self.ensemble.get_risk_level(0.1)  == "low"
        assert self.ensemble.get_risk_level(0.45) == "medium"
        assert self.ensemble.get_risk_level(0.7)  == "high"
        assert self.ensemble.get_risk_level(0.9)  == "critical"

    def test_verdict(self):
        assert self.ensemble.get_verdict(0.6) == "PHISHING"
        assert self.ensemble.get_verdict(0.4) == "LEGITIMATE"
        assert self.ensemble.get_verdict(0.5) == "PHISHING"  # boundary: >= 0.5

    def test_score_clipped_at_one(self):
        score = self.ensemble.fuse(roberta=1.0, clip=1.0, urltran=1.0, dom=1.0)
        assert 0.0 <= score <= 1.0


# ── URL Analyzer Tests ────────────────────────────────────────────────────────

class TestURLAnalyzer:
    def setup_method(self):
        model = URLTran()
        self.analyzer = URLAnalyzer(urltran_model=model)

    def test_typosquat_detection(self):
        feat = self.analyzer.extract_features("http://paypa1.com/login")
        assert feat.is_typosquat is True
        assert feat.typosquat_target == "paypal"
        assert feat.typosquat_distance <= 2

    def test_legitimate_domain_not_typosquat(self):
        feat = self.analyzer.extract_features("https://paypal.com/checkout")
        assert feat.is_typosquat is False

    def test_https_detection(self):
        feat = self.analyzer.extract_features("https://example.com")
        assert feat.uses_https is True

        feat_http = self.analyzer.extract_features("http://evil.xyz/login")
        assert feat_http.uses_https is False

    def test_entropy_high_for_random_domain(self):
        feat = self.analyzer.extract_features("http://xk8j2mq9.top/a/b/c/d/e")
        assert feat.url_entropy > 3.5

    def test_suspicious_keywords(self):
        feat = self.analyzer.extract_features("http://secure.verify.login.account.com")
        assert len(feat.suspicious_keywords) >= 2

    def test_ip_address_url(self):
        feat = self.analyzer.extract_features("http://192.168.1.1/phish")
        assert feat.has_ip_address is False  # private IP (regex targets public)


# ── NL Explainer Tests ────────────────────────────────────────────────────────

class TestNLExplainer:
    def setup_method(self):
        self.explainer = NLExplainer()

    def test_high_risk_label(self):
        result = self.explainer.generate(
            lime_exp=None, shap_exp=None,
            url_flags=["Typosquatting detected"],
            visual_mismatch=True, final_score=0.95,
        )
        assert "HIGH RISK" in result
        assert "95%" in result

    def test_legitimate_explanation(self):
        result = self.explainer.generate(
            lime_exp=None, shap_exp=None,
            url_flags=[], visual_mismatch=False, final_score=0.05,
        )
        assert "legitimate" in result.lower()

    def test_url_flag_included(self):
        result = self.explainer.generate(
            lime_exp=None, shap_exp=None,
            url_flags=["Domain registered 3 days ago"],
            visual_mismatch=False, final_score=0.85,
        )
        assert "Domain registered" in result


# ── Integration: Parser → Ensemble ───────────────────────────────────────────

class TestIntegration:
    def test_parser_to_feature_vector(self):
        parser   = EmailParser()
        ensemble = NeuralGuardEnsemble()

        feat = parser.parse(raw=PHISHING_EMAIL)
        assert feat.feature_vector is not None
        assert len(feat.feature_vector) == 42

        # Simulate modality scores
        score = ensemble.fuse(
            roberta=0.95, clip=0.90, urltran=0.93, dom=0.85
        )
        risk = ensemble.get_risk_level(score)
        assert risk in ["high", "critical"]

    def test_legitimate_pipeline(self):
        parser   = EmailParser()
        ensemble = NeuralGuardEnsemble()

        feat = parser.parse(raw=LEGITIMATE_EMAIL)
        score = ensemble.fuse(roberta=0.03, clip=0.02, urltran=0.01, dom=0.02)
        assert ensemble.get_verdict(score) == "LEGITIMATE"
