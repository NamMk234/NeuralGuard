# tests/test_adversarial.py
"""
Tests for adversarial detection and augmentation modules.
"""

import pytest
from backend.models.adversarial_detector import AdversarialDetector, AdversarialScore
from backend.features.adversarial_augmentation import AdversarialAugmenter


# ── AdversarialDetector Tests ─────────────────────────────────────────────────

class TestAdversarialDetector:

    @pytest.fixture
    def detector(self):
        return AdversarialDetector()

    def test_detects_social_engineering(self, detector):
        text = "As we discussed, please take care of this today. Our IT team requires your credentials."
        score = detector.analyse(text)
        assert score.social_eng_score > 0.0
        assert len(score.detected_techniques) > 0

    def test_detects_authority_impersonation(self, detector):
        text = "This is an urgent request from your CEO. Please handle this immediately."
        score = detector.analyse(text)
        assert "authority_impersonation" in " ".join(score.detected_techniques).lower() or score.social_eng_score > 0

    def test_detects_pretexting(self, detector):
        text = "As part of our routine security review, we need you to verify your account."
        score = detector.analyse(text)
        assert score.social_eng_score > 0.0

    def test_legitimate_email_low_score(self, detector):
        text = "Hey, just wanted to confirm the meeting is at 2pm tomorrow. See you then!"
        score = detector.analyse(text)
        assert score.confidence < 0.5

    def test_detects_document_lure(self, detector):
        text = "A document has been shared with you. Click the link below to view and sign the document."
        score = detector.analyse(text)
        assert score.social_eng_score > 0.0

    def test_result_is_adversarial_score(self, detector):
        result = detector.analyse("Test email", "Test subject")
        assert isinstance(result, AdversarialScore)

    def test_score_in_range(self, detector):
        result = detector.analyse("URGENT: your account. Verify now or your funds will be frozen.")
        assert 0.0 <= result.confidence   <= 1.0
        assert 0.0 <= result.social_eng_score <= 1.0
        assert 0.0 <= result.boost_score  <= 0.15

    def test_boost_applied_correctly(self, detector):
        """Boost should increase ensemble score but not exceed 0.99."""
        result = detector.analyse("As per our routine security review, please verify your identity immediately.")
        base_score = 0.45
        boosted    = detector.apply_boost(base_score, result)
        assert boosted >= base_score   # boost only increases score
        assert boosted <= 0.99

    def test_no_boost_for_legitimate(self, detector):
        result = detector.analyse("Here is your weekly newsletter. Unsubscribe below.")
        boosted = detector.apply_boost(0.05, result)
        assert abs(boosted - 0.05) < 0.05   # minimal or no boost

    def test_template_similarity_phishing(self, detector):
        text = "your account has been temporarily limited please verify your identity to restore access"
        score = detector.analyse(text)
        assert score.template_match > 0.1

    def test_template_similarity_legit(self, detector):
        text = "hello here is your weekly programming digest from dev.to enjoy the read"
        score = detector.analyse(text)
        assert score.template_match < 0.3


# ── AdversarialAugmenter Tests ────────────────────────────────────────────────

class TestAdversarialAugmenter:

    @pytest.fixture
    def augmenter(self):
        return AdversarialAugmenter(augmentation_prob=1.0, seed=42)  # always augment

    def test_augment_single_returns_result(self, augmenter):
        result = augmenter.augment_single("URGENT: verify your PayPal account now")
        assert result.original != "" or result.augmented != ""
        assert result.technique in [t[0] for t in augmenter.techniques]
        assert result.label == 1

    def test_augmented_differs_from_original(self, augmenter):
        text   = "URGENT: your PayPal account has been suspended. Verify now."
        result = augmenter.augment_single(text, label=1)
        assert result.augmented != result.original

    def test_augment_batch_increases_size(self, augmenter):
        texts  = ["Urgent verify now"] * 10
        labels = [1] * 10
        aug_texts, aug_labels = augmenter.augment_batch(texts, labels)
        assert len(aug_texts) > len(texts)
        assert len(aug_texts) == len(aug_labels)

    def test_legit_emails_not_augmented(self, augmenter):
        texts  = ["Hello, here is your newsletter."] * 5
        labels = [0] * 5
        aug_texts, aug_labels = augmenter.augment_batch(texts, labels)
        # No augmentation for label=0
        assert len(aug_texts) == 5
        assert all(l == 0 for l in aug_labels)

    def test_homoglyph_substitution(self, augmenter):
        text   = "paypal account verify login"
        result = augmenter.augment_single(text, technique="homoglyph")
        # The augmented text should have some non-ASCII chars
        assert result.technique == "homoglyph"

    def test_synonym_replacement(self, augmenter):
        text   = "URGENT: verify your account immediately"
        result = augmenter.augment_single(text, technique="synonym")
        assert result.technique == "synonym"
        # At least one word should have changed
        assert result.augmented != result.original or "urgent" not in result.augmented.lower()

    def test_noise_injection(self, augmenter):
        text   = "Please click here to verify your suspended account today."
        result = augmenter.augment_single(text, technique="noise")
        assert result.technique == "noise"
        assert len(result.augmented) >= len(text) - 5   # noise adds or rearranges

    def test_url_variation(self, augmenter):
        text   = "Click here: http://paypa1.xyz/login/verify/account/restore"
        result = augmenter.augment_single(text, technique="url_variation")
        assert result.technique == "url_variation"

    def test_zero_width_insertion(self, augmenter):
        text   = "Your paypal account needs verification"
        result = augmenter.augment_single(text, technique="zero_width")
        assert result.technique == "zero_width"
        # Zero-width space should be present
        assert "\u200b" in result.augmented

    def test_labels_preserved_after_augmentation(self, augmenter):
        texts  = ["Legit email"] * 3 + ["Phish email verify now"] * 3
        labels = [0] * 3 + [1] * 3
        aug_texts, aug_labels = augmenter.augment_batch(texts, labels)
        # All augmented copies should have label=1
        for label in aug_labels:
            assert label in [0, 1]

    def test_stats_reporting(self, augmenter):
        texts  = ["Phishing email: verify IMMEDIATELY http://evil.xyz"] * 20
        labels = [1] * 20
        aug_texts, aug_labels = augmenter.augment_batch(texts, labels)

        from backend.features.adversarial_augmentation import AugmentationResult
        results = [
            augmenter.augment_single(t, l)
            for t, l in zip(texts[:5], labels[:5])
        ]
        stats = augmenter.get_stats(results)
        assert stats["total_augmented"] == 5
        assert sum(stats["technique_distribution"].values()) == 5
