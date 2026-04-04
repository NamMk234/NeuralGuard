# tests/test_xai.py
"""
Tests for the XAI (Explainability) engine.
"""

import pytest
import numpy as np
from unittest.mock import MagicMock, patch

from backend.explainability.xai_engine import (
    NLExplainer, LIMEExplanation, SHAPExplanation, FullExplanation
)
from backend.features.feature_engineering import FeatureEngineer, FEATURE_NAMES


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def nl_explainer():
    return NLExplainer()

@pytest.fixture
def feature_engineer():
    return FeatureEngineer()

@pytest.fixture
def mock_lime_exp():
    return LIMEExplanation(
        word_weights=[("urgent", 0.45), ("immediately", 0.38), ("suspended", 0.30),
                      ("account", 0.12), ("legitimate", -0.20)],
        positive_words=["urgent", "immediately", "suspended", "account"],
        negative_words=["legitimate"],
        intercept=0.1,
    )

@pytest.fixture
def mock_shap_exp():
    names = FEATURE_NAMES[:10]
    vals  = [0.12, 0.08, 0.05, -0.02, 0.15, 0.09, 0.03, -0.01, 0.07, 0.04]
    return SHAPExplanation(
        feature_names=names,
        shap_values=vals,
        base_value=0.3,
        top_positive=list(zip(names, vals))[:5],
        top_negative=[(names[3], vals[3])],
    )


# ── NLExplainer Tests ─────────────────────────────────────────────────────────

class TestNLExplainer:

    def test_high_risk_contains_percentage(self, nl_explainer):
        result = nl_explainer.generate(
            lime_exp=None, shap_exp=None,
            url_flags=[], visual_mismatch=False, final_score=0.95
        )
        assert "95%" in result or "HIGH RISK" in result

    def test_urgency_words_detected(self, nl_explainer, mock_lime_exp):
        result = nl_explainer.generate(
            lime_exp=mock_lime_exp, shap_exp=None,
            url_flags=[], visual_mismatch=False, final_score=0.9
        )
        assert any(w in result.lower() for w in ["urgent", "immediately", "pressure"])

    def test_url_flag_included(self, nl_explainer):
        result = nl_explainer.generate(
            lime_exp=None, shap_exp=None,
            url_flags=["Typosquatting: paypa1.com mimics paypal"],
            visual_mismatch=False, final_score=0.85,
        )
        assert "Typosquatting" in result or "paypal" in result.lower() or "URL" in result

    def test_visual_mismatch_flag(self, nl_explainer):
        result = nl_explainer.generate(
            lime_exp=None, shap_exp=None,
            url_flags=[], visual_mismatch=True, final_score=0.8
        )
        assert "visual" in result.lower() or "brand" in result.lower()

    def test_legitimate_email_result(self, nl_explainer):
        result = nl_explainer.generate(
            lime_exp=None, shap_exp=None,
            url_flags=[], visual_mismatch=False, final_score=0.03
        )
        assert "legitimate" in result.lower()

    def test_moderate_risk_label(self, nl_explainer):
        result = nl_explainer.generate(
            lime_exp=None, shap_exp=None,
            url_flags=["suspicious domain"],
            visual_mismatch=False, final_score=0.65,
        )
        assert "RISK" in result or "%" in result

    def test_output_is_string(self, nl_explainer):
        result = nl_explainer.generate(
            lime_exp=None, shap_exp=None,
            url_flags=[], visual_mismatch=False, final_score=0.5
        )
        assert isinstance(result, str)
        assert len(result) > 10


# ── FeatureEngineer Tests ─────────────────────────────────────────────────────

class TestFeatureEngineer:

    def test_output_shape(self, feature_engineer):
        feats = feature_engineer.extract(
            subject="Test", sender="test@example.com", body="Hello world"
        )
        assert feats.shape == (42,), f"Expected (42,), got {feats.shape}"

    def test_output_dtype(self, feature_engineer):
        feats = feature_engineer.extract(body="Test email")
        assert feats.dtype == np.float32

    def test_all_values_in_range(self, feature_engineer):
        feats = feature_engineer.extract(
            subject="URGENT verify your account NOW",
            sender="fake@paypa1.xyz",
            body="Click here immediately http://evil.xyz/login",
            urls=["http://evil.xyz/login"],
        )
        assert np.all(feats >= 0.0), f"Negative feature values: {feats[feats < 0]}"
        assert np.all(feats <= 1.0), f"Feature values > 1: {feats[feats > 1]}"

    def test_urgency_features_high_for_phishing(self, feature_engineer):
        feats = feature_engineer.extract(
            body="Your account will be closed within 24 hours. Act NOW. URGENT!"
        )
        urgency_score = feats[0]  # urgency_level_3
        assert urgency_score > 0.1, f"Expected urgency > 0.1, got {urgency_score}"

    def test_urgency_features_low_for_legit(self, feature_engineer):
        feats = feature_engineer.extract(
            body="Hi, here is your weekly newsletter. Unsubscribe below."
        )
        urgency_score = feats[0]
        assert urgency_score == 0.0, f"Expected urgency=0 for legit, got {urgency_score}"

    def test_no_dkim_flag(self, feature_engineer):
        feats_no_dkim   = feature_engineer.extract(has_dkim=False)
        feats_with_dkim = feature_engineer.extract(has_dkim=True)
        assert feats_no_dkim[9]   == 1.0, "no_dkim feature should be 1 when DKIM absent"
        assert feats_with_dkim[9] == 0.0, "no_dkim feature should be 0 when DKIM present"

    def test_reply_to_mismatch(self, feature_engineer):
        feats = feature_engineer.extract(
            sender="paypal@paypal.com",
            reply_to="harvest@evil.xyz",
        )
        assert feats[11] == 1.0, "reply_to_mismatch should be 1 when domains differ"

    def test_has_form_feature(self, feature_engineer):
        feats = feature_engineer.extract(has_form=True)
        assert feats[27] == 1.0, "has_form feature should be 1"

    def test_url_features_empty_urls(self, feature_engineer):
        feats = feature_engineer.extract(urls=[])
        # no_urls feature should be 1
        assert feats[19] == 1.0, "no_urls should be 1 when no URLs"

    def test_feature_names_count(self):
        assert len(FEATURE_NAMES) == 42

    def test_feature_names_unique(self):
        assert len(set(FEATURE_NAMES)) == len(FEATURE_NAMES), "Duplicate feature names!"

    def test_short_body_flag(self, feature_engineer):
        feats_short = feature_engineer.extract(body="Click here")   # < 100 chars
        feats_long  = feature_engineer.extract(body="A " * 200)
        assert feats_short[36] == 1.0, "short_body should be 1"
        assert feats_long[36]  == 0.0, "short_body should be 0 for long email"

    def test_suspicious_tld(self, feature_engineer):
        feats = feature_engineer.extract(sender="noreply@phish.xyz")
        assert feats[12] == 1.0, "suspicious_tld_sender should be 1 for .xyz"

    def test_typosquat_url(self, feature_engineer):
        try:
            feats = feature_engineer.extract(urls=["http://paypa1.com/login"])
            # typosquat_url is index 28
            assert feats[28] == 1.0, "typosquat_url should be 1 for paypa1.com"
        except ImportError:
            pytest.skip("Levenshtein not installed")

    def test_deterministic_output(self, feature_engineer):
        """Same input always produces same feature vector."""
        args = dict(subject="Test", sender="a@b.com", body="Hello phishing test")
        f1 = feature_engineer.extract(**args)
        f2 = feature_engineer.extract(**args)
        np.testing.assert_array_equal(f1, f2)
