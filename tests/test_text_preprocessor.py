# tests/test_text_preprocessor.py
"""Tests for the text preprocessing pipeline."""

import pytest
from backend.features.text_preprocessor import TextPreprocessor, ProcessedText


@pytest.fixture
def preprocessor():
    return TextPreprocessor()


class TestHTMLStripping:
    def test_strips_html_tags(self, preprocessor):
        html = "<html><body><p>Hello <b>world</b></p></body></html>"
        result = preprocessor.preprocess("", html_body=html)
        assert "<" not in result.cleaned
        assert "Hello" in result.cleaned
        assert "world" in result.cleaned

    def test_removes_script_tags(self, preprocessor):
        html = "<html><body>Safe text<script>alert('xss')</script></body></html>"
        result = preprocessor.preprocess("", html_body=html)
        assert "alert" not in result.cleaned
        assert "Safe text" in result.cleaned

    def test_has_html_flag(self, preprocessor):
        result = preprocessor.preprocess("", html_body="<p>Test</p>")
        assert result.has_html is True

    def test_no_html_flag_for_plain(self, preprocessor):
        result = preprocessor.preprocess("Just plain text")
        assert result.has_html is False


class TestHomoglyphCorrection:
    def test_cyrillic_a_replaced(self, preprocessor):
        result = preprocessor.preprocess("pаypal account")  # Cyrillic а
        assert result.has_unicode is True

    def test_ascii_unchanged(self, preprocessor):
        result = preprocessor.preprocess("paypal account")
        assert result.has_unicode is False
        assert "paypal" in result.cleaned


class TestURLExtraction:
    def test_extracts_http_urls(self, preprocessor):
        result = preprocessor.preprocess("Click: http://evil.xyz/login now")
        assert "http://evil.xyz/login" in result.urls

    def test_extracts_https_urls(self, preprocessor):
        result = preprocessor.preprocess("Visit https://example.com for info")
        assert "https://example.com" in result.urls

    def test_masks_urls_in_cleaned(self, preprocessor):
        result = preprocessor.preprocess("Go to http://evil.xyz/phish")
        assert "http://evil.xyz/phish" not in result.cleaned
        assert "[URL]" in result.cleaned

    def test_url_count(self, preprocessor):
        text = "url1: http://a.com url2: https://b.com url3: http://c.xyz"
        result = preprocessor.preprocess(text)
        assert result.url_count == 3


class TestEmailExtraction:
    def test_extracts_email_addresses(self, preprocessor):
        result = preprocessor.preprocess("Contact fake@phish.xyz or real@gmail.com")
        assert len(result.emails) == 2

    def test_masks_emails_in_cleaned(self, preprocessor):
        result = preprocessor.preprocess("Send to fake@phish.xyz immediately")
        assert "fake@phish.xyz" not in result.cleaned
        assert "[EMAIL]" in result.cleaned


class TestStats:
    def test_word_count(self, preprocessor):
        result = preprocessor.preprocess("one two three four five")
        assert result.word_count == 5

    def test_char_count(self, preprocessor):
        result = preprocessor.preprocess("hello")
        assert result.char_count > 0

    def test_caps_ratio_high_for_shouting(self, preprocessor):
        result = preprocessor.preprocess("URGENT ACTION REQUIRED NOW IMMEDIATELY")
        assert result.caps_ratio > 0.5

    def test_caps_ratio_low_for_normal(self, preprocessor):
        result = preprocessor.preprocess("This is a normal email about nothing special.")
        assert result.caps_ratio < 0.2


class TestRoBERTaPreparation:
    def test_prepare_for_roberta_combines_subject_and_body(self, preprocessor):
        result = preprocessor.prepare_for_roberta(
            subject="URGENT: Account suspended",
            body="Click now to restore access"
        )
        assert "URGENT" in result
        assert "Click now" in result
        assert result.startswith("Subject:")

    def test_prepare_respects_length_limit(self, preprocessor):
        long_body = "word " * 10000
        result = preprocessor.prepare_for_roberta("Short subject", long_body)
        assert len(result) <= 5000


class TestObfuscationDetection:
    def test_detects_html_comment_obfuscation(self, preprocessor):
        text = "ver<!-- -->ify your account now"
        findings = preprocessor.detect_obfuscation(text)
        assert "html_comment_obfuscation" in findings

    def test_detects_url_encoding(self, preprocessor):
        text = "visit %68%74%74%70://evil.xyz to get your prize"
        findings = preprocessor.detect_obfuscation(text)
        assert "url_encoding" in findings

    def test_clean_text_no_obfuscation(self, preprocessor):
        text = "Hello, please find your invoice attached."
        findings = preprocessor.detect_obfuscation(text)
        assert len(findings) == 0


# ── Test: feature_engineering.py dedicated tests ──────────────────────────────

class TestFeatureEngineeringDedicated:
    """Dedicated tests for feature_engineering.py"""

    @pytest.fixture
    def fe(self):
        from backend.features.feature_engineering import FeatureEngineer
        return FeatureEngineer()

    def test_42_features_output(self, fe):
        feats = fe.extract(body="Test email")
        assert len(feats) == 42

    def test_all_float32(self, fe):
        import numpy as np
        feats = fe.extract(body="Test")
        assert feats.dtype == np.float32

    def test_all_in_unit_range(self, fe):
        feats = fe.extract(
            subject="URGENT", sender="fake@evil.xyz",
            body="Verify NOW: http://evil.xyz", urls=["http://evil.xyz"],
        )
        assert (feats >= 0.0).all() and (feats <= 1.0).all()

    def test_phishing_features_higher_than_legit(self, fe):
        phish = fe.extract(
            subject="URGENT: Account suspended",
            sender="paypal@paypa1-notify.xyz",
            body="Click IMMEDIATELY: http://paypa1.xyz/login/verify/account",
            urls=["http://paypa1.xyz/login"],
        )
        legit = fe.extract(
            subject="Your GitHub PR was merged",
            sender="notifications@github.com",
            body="Your pull request was merged. View at https://github.com/org/repo/pull/42",
            urls=["https://github.com/org/repo/pull/42"],
            has_dkim=True, has_spf=True,
        )
        # Average urgency score should be higher for phishing
        assert phish[0] > legit[0], "Phishing should have higher urgency_level_3"

    def test_dkim_reduces_suspicion(self, fe):
        with_dkim    = fe.extract(has_dkim=True)
        without_dkim = fe.extract(has_dkim=False)
        # no_dkim feature (index 9) should be 1 without DKIM, 0 with
        assert without_dkim[9] == 1.0
        assert with_dkim[9]    == 0.0

    def test_feature_names_match_vector_length(self):
        from backend.features.feature_engineering import FEATURE_NAMES
        assert len(FEATURE_NAMES) == 42

    def test_deterministic(self, fe):
        import numpy as np
        args = dict(subject="Test", sender="a@b.com", body="Hello test")
        np.testing.assert_array_equal(fe.extract(**args), fe.extract(**args))
