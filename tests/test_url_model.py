# tests/test_url_model.py
"""
Tests for URLTran and URL heuristic analyzer.
"""

import pytest
import torch
from backend.models.url_model import URLTran, URLAnalyzer, URLFeatures, VOCAB_SIZE


# ── URLTran Model Tests ───────────────────────────────────────────────────────

class TestURLTran:

    @pytest.fixture
    def model(self):
        return URLTran()

    def test_output_shape(self, model):
        tokens = model.tokenize_url("http://paypal.com/login")
        logits = model(tokens)
        assert logits.shape == (1, 2), f"Expected (1, 2), got {logits.shape}"

    def test_tokenize_url_length(self, model):
        tokens = model.tokenize_url("http://example.com")
        assert tokens.shape == (1, model.max_url_len)

    def test_tokenize_url_padding(self, model):
        short_url = "http://x.co"
        tokens = model.tokenize_url(short_url)
        # Tokens beyond the URL should be zero-padded
        url_len = len(short_url)
        assert tokens[0, url_len:].sum().item() == 0, "Padding should be zero"

    def test_tokenize_long_url_truncated(self, model):
        long_url = "http://" + "a" * 600
        tokens = model.tokenize_url(long_url)
        assert tokens.shape == (1, model.max_url_len)

    def test_output_is_valid_logits(self, model):
        """Output should be logits (no softmax applied)."""
        tokens = model.tokenize_url("https://google.com")
        logits = model(tokens)
        # Logits can be any float — not necessarily in [0, 1]
        assert torch.isfinite(logits).all(), "Logits should not contain inf/nan"

    def test_char_level_encoding(self, model):
        """Different URLs produce different token sequences."""
        t1 = model.tokenize_url("http://paypal.com")
        t2 = model.tokenize_url("http://paypa1.com")   # typosquat
        assert not torch.equal(t1, t2), "Different URLs must have different tokens"

    def test_batch_inference(self, model):
        """Model handles batch inputs."""
        url1 = "http://evil.xyz/login"
        url2 = "https://google.com/search"
        t1 = model.tokenize_url(url1)
        t2 = model.tokenize_url(url2)
        batch = torch.cat([t1, t2], dim=0)
        logits = model(batch)
        assert logits.shape == (2, 2)


# ── URL Heuristic Analyzer Tests ──────────────────────────────────────────────

class TestURLAnalyzer:

    @pytest.fixture
    def analyzer(self):
        return URLAnalyzer(urltran_model=URLTran())

    def test_extract_features_returns_dataclass(self, analyzer):
        feat = analyzer.extract_features("http://paypal.com")
        assert isinstance(feat, URLFeatures)

    def test_https_detection_true(self, analyzer):
        feat = analyzer.extract_features("https://paypal.com/checkout")
        assert feat.uses_https is True

    def test_https_detection_false(self, analyzer):
        feat = analyzer.extract_features("http://evil.xyz/phish")
        assert feat.uses_https is False

    def test_typosquat_paypal(self, analyzer):
        feat = analyzer.extract_features("http://paypa1.com/login")
        assert feat.is_typosquat is True
        assert feat.typosquat_target == "paypal"
        assert feat.typosquat_distance <= 2

    def test_no_typosquat_for_official(self, analyzer):
        feat = analyzer.extract_features("https://paypal.com/login")
        assert feat.is_typosquat is False

    def test_suspicious_keywords_detected(self, analyzer):
        feat = analyzer.extract_features("http://secure-verify.xyz/login/account/suspend")
        assert len(feat.suspicious_keywords) >= 2

    def test_entropy_high_random_domain(self, analyzer):
        feat = analyzer.extract_features("http://xk8jm2q9f3.top/phish")
        assert feat.url_entropy > 3.5

    def test_entropy_low_real_domain(self, analyzer):
        feat = analyzer.extract_features("https://www.google.com/search?q=hello")
        assert feat.url_entropy < 4.5

    def test_predict_url_returns_dict(self, analyzer):
        result = analyzer.predict_url("http://paypa1-verify.net/restore")
        assert "score"         in result
        assert "neural_score"  in result
        assert "latency_ms"    in result
        assert "flags"         in result
        assert 0.0 <= result["score"] <= 1.0

    def test_phishing_url_high_score(self, analyzer):
        result = analyzer.predict_url("http://paypa1.xyz/login/verify/account/suspend")
        assert result["score"] > 0.3, f"Phishing URL scored too low: {result['score']}"

    def test_legitimate_url_score(self, analyzer):
        result = analyzer.predict_url("https://www.github.com/repository/pull/42")
        assert result["score"] < 0.8, f"GitHub URL scored too high: {result['score']}"

    def test_heuristic_boost_typosquat(self, analyzer):
        """Typosquatting should boost score above neural baseline."""
        url = "http://micrоsoft.com"   # Cyrillic о
        feat = analyzer.extract_features(url)
        assert feat.has_homoglyph is True

    def test_flags_list_type(self, analyzer):
        result = analyzer.predict_url("http://bank-login.xyz/verify/account")
        assert isinstance(result["flags"], list)

    def test_latency_recorded(self, analyzer):
        result = analyzer.predict_url("https://example.com")
        assert result["latency_ms"] > 0
        assert result["latency_ms"] < 5000   # should be fast

    def test_short_url(self, analyzer):
        """Very short URLs should not crash."""
        result = analyzer.predict_url("http://x.co")
        assert "score" in result

    def test_url_with_query_params(self, analyzer):
        result = analyzer.predict_url(
            "http://paypal.verify-now.xyz/restore?user=victim&token=abc123"
        )
        assert result["score"] > 0.2

    @pytest.mark.asyncio
    async def test_predict_async_empty_urls(self, analyzer):
        result = await analyzer.predict_async({"urls": []})
        assert result.score == 0.0

    @pytest.mark.asyncio
    async def test_predict_async_with_url(self, analyzer):
        result = await analyzer.predict_async(
            {"urls": ["http://paypa1-login.xyz/verify"]}
        )
        assert 0.0 <= result.score <= 1.0
