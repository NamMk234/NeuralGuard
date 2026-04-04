# backend/models/adversarial_detector.py
"""
Adversarial Robustness Module — Detects AI-Generated Phishing.

Modern phishing increasingly uses LLMs (GPT-4, Claude) to craft highly
convincing emails that evade traditional text classifiers by:
  - Using grammatically perfect, professional language
  - Avoiding obvious urgency words ("Please review at your convenience")
  - Mimicking legitimate email styles (calendar invites, document sharing)
  - Personalising with scraped victim data

This module adds adversarial-specific detection signals on top of the
main ensemble, boosting confidence for AI-generated phishing patterns.

Three sub-detectors:
  1. LLM-fluency detector — unusually high perplexity uniformity (GPT text)
  2. Social engineering pattern classifier — conversation hijacking, pretexts
  3. Semantic similarity scorer — compares to known phishing templates
"""

import re
import math
import logging
import numpy as np
from dataclasses import dataclass
from typing import Optional
from collections import Counter

logger = logging.getLogger(__name__)


@dataclass
class AdversarialScore:
    """Result from adversarial detection analysis."""
    is_adversarial:     bool
    confidence:         float      # [0, 1] how confident we are it's AI-generated phishing
    ai_generated_prob:  float      # probability text is AI-generated
    social_eng_score:   float      # social engineering technique score
    template_match:     float      # similarity to known phishing templates
    detected_techniques: list[str]  # human-readable list of detected tactics
    boost_score:        float      # how much to boost the main ensemble score


# ── Social Engineering Patterns ───────────────────────────────────────────────

SOCIAL_ENG_PATTERNS = {
    "conversation_hijacking": [
        r"as (we|i) discussed",
        r"following up on (our|your)",
        r"per (our|your) (last|recent|previous)",
        r"re:\s*(your|our)\s+\w+",
    ],
    "authority_impersonation": [
        r"(ceo|cfo|cto|hr|it department|management) (has )?request",
        r"this is (urgent|time.sensitive) from (your )?(ceo|manager|boss)",
        r"direct (request|instruction) from",
        r"on behalf of (our )?executive",
    ],
    "false_urgency_subtle": [
        r"please (take care of this|handle this) (today|by end of day|eod)",
        r"need (this|your) (response|attention) (today|asap|immediately)",
        r"time.sensitive (matter|request|issue)",
        r"(brief|short) window (of time )?to (act|respond|verify)",
    ],
    "pretexting": [
        r"(your )?account (has been|was) (flagged|reviewed|audited)",
        r"(routine|standard|regular) (security |account )?(check|review|verification)",
        r"as part of (our|a) (security|compliance|routine) (update|review|audit)",
        r"we (noticed|detected|identified) (unusual|suspicious|unexpected) activity",
    ],
    "quid_pro_quo": [
        r"in (exchange|return) (for|we will)",
        r"(we|i) will (release|send|provide).+(once|after) you",
        r"your (package|parcel|order|document) is (ready|waiting|pending)",
    ],
    "document_lure": [
        r"(shared|sent) (a |this )?(document|file|spreadsheet|presentation|invoice) with you",
        r"(click|follow|use) (the )?(link|button) (below )?to (view|access|download|open)",
        r"(your )?document (is )?ready (for )?(review|signature|download)",
        r"(please|kindly) (review|sign|approve) (the )?(attached|following|enclosed)",
    ],
}


# ── Phishing Template Fragments ───────────────────────────────────────────────

PHISHING_TEMPLATES = [
    "your account has been temporarily limited",
    "please verify your identity to restore access",
    "click the link below to secure your account",
    "we have detected unusual sign-in activity",
    "your payment information needs to be updated",
    "your account will be closed unless you verify",
    "we need to confirm your account information",
    "your recent transaction requires verification",
]


class AdversarialDetector:
    """
    Detects sophisticated, AI-generated phishing that evades standard classifiers.
    Designed to complement the main ensemble — adds a score boost, not a binary gate.
    """

    BOOST_THRESHOLD   = 0.3    # min social_eng_score to trigger any boost
    MAX_BOOST         = 0.15   # maximum boost added to ensemble score

    def __init__(self):
        # Compile regex patterns
        self._compiled = {
            category: [re.compile(p, re.I) for p in patterns]
            for category, patterns in SOCIAL_ENG_PATTERNS.items()
        }
        logger.info("AdversarialDetector initialised")

    def analyse(self, text: str, subject: str = "") -> AdversarialScore:
        """
        Run all adversarial detectors on an email.

        Args:
            text:    Email body (cleaned plain text)
            subject: Email subject line

        Returns:
            AdversarialScore with detailed breakdown
        """
        full_text = f"{subject} {text}".lower()

        # ── 1. Social engineering pattern detection ───────────────────────────
        social_score, detected_techniques = self._detect_social_engineering(full_text)

        # ── 2. AI-generation signal (vocabulary uniformity) ───────────────────
        ai_score = self._estimate_ai_generation(text)

        # ── 3. Template similarity ────────────────────────────────────────────
        template_score = self._template_similarity(full_text)

        # ── 4. Composite adversarial confidence ───────────────────────────────
        # Weighted combination
        confidence = (
            0.45 * social_score   +
            0.30 * ai_score       +
            0.25 * template_score
        )

        # ── 5. Score boost for main ensemble ─────────────────────────────────
        if social_score >= self.BOOST_THRESHOLD or template_score >= 0.4:
            boost = min(confidence * self.MAX_BOOST, self.MAX_BOOST)
        else:
            boost = 0.0

        is_adversarial = confidence >= 0.5 and bool(detected_techniques)

        return AdversarialScore(
            is_adversarial=is_adversarial,
            confidence=round(confidence, 4),
            ai_generated_prob=round(ai_score, 4),
            social_eng_score=round(social_score, 4),
            template_match=round(template_score, 4),
            detected_techniques=detected_techniques[:5],
            boost_score=round(boost, 4),
        )

    def _detect_social_engineering(self, text: str) -> tuple[float, list[str]]:
        """
        Scan for social engineering pattern matches.
        Returns (score [0,1], list of detected technique names).
        """
        technique_scores = {}

        for category, patterns in self._compiled.items():
            matches = sum(1 for p in patterns if p.search(text))
            if matches > 0:
                technique_scores[category] = min(matches / len(patterns) * 2, 1.0)

        if not technique_scores:
            return 0.0, []

        # Describe detected techniques in human-readable form
        human_labels = {
            "conversation_hijacking":  "Conversation hijacking (pretends to follow up)",
            "authority_impersonation": "Authority impersonation (fake CEO/IT dept.)",
            "false_urgency_subtle":    "Subtle urgency pressure",
            "pretexting":              "Pretexting (fake security review)",
            "quid_pro_quo":            "Quid-pro-quo lure",
            "document_lure":           "Document/file lure",
        }
        detected = [human_labels[cat] for cat in technique_scores]
        score    = min(sum(technique_scores.values()) / 2, 1.0)
        return score, detected

    def _estimate_ai_generation(self, text: str) -> float:
        """
        Heuristic AI-generation detector based on:
        - Type-token ratio (AI text has lower vocabulary diversity per length)
        - Sentence length uniformity (AI tends toward uniform length)
        - Absence of common human errors (repeated words, informal contractions)
        - Unusual politeness markers

        Note: A proper detector would use a language model perplexity score.
        This is a fast heuristic for production use without a model call.
        """
        words = text.lower().split()
        if len(words) < 20:
            return 0.0

        # Type-token ratio (lower = more repetitive = more AI-like in phishing context)
        ttr = len(set(words)) / len(words)

        # Sentence length variance (AI text tends to be more uniform)
        sentences = re.split(r"[.!?]", text)
        sentences = [s.strip() for s in sentences if len(s.strip()) > 5]
        if len(sentences) >= 3:
            lengths = [len(s.split()) for s in sentences]
            mean_len = sum(lengths) / len(lengths)
            variance = sum((l - mean_len) ** 2 for l in lengths) / len(lengths)
            uniformity = 1.0 / (1.0 + variance / 10)
        else:
            uniformity = 0.5

        # Politeness markers (AI phishing is often overly polite)
        politeness_words = ["kindly", "please be advised", "we appreciate", "thank you for"]
        politeness_score = min(
            sum(1 for w in politeness_words if w in text.lower()) / 2,
            1.0
        )

        # Combined
        return round((uniformity * 0.4 + politeness_score * 0.4 + (1 - ttr) * 0.2), 4)

    def _template_similarity(self, text: str) -> float:
        """
        Measure semantic similarity to known phishing templates using
        character n-gram overlap (fast, no model required).
        """
        max_sim = 0.0
        for template in PHISHING_TEMPLATES:
            sim = self._ngram_similarity(text, template, n=3)
            if sim > max_sim:
                max_sim = sim
        return round(max_sim, 4)

    @staticmethod
    def _ngram_similarity(text: str, template: str, n: int = 3) -> float:
        """Jaccard similarity of character n-grams."""
        def ngrams(s):
            return set(s[i:i+n] for i in range(len(s) - n + 1))

        t_grams = ngrams(text[:500])
        p_grams = ngrams(template)
        if not t_grams or not p_grams:
            return 0.0
        intersection = t_grams & p_grams
        union        = t_grams | p_grams
        return len(intersection) / len(union)

    def apply_boost(self, ensemble_score: float, adv_score: AdversarialScore) -> float:
        """
        Apply adversarial boost to the main ensemble phishing score.
        Boost is capped to avoid overwhelming the ensemble.

        Example: ensemble=0.45 (medium), adv_boost=0.12 → final=0.57 (high)
        """
        boosted = ensemble_score + adv_score.boost_score * (1 - ensemble_score)
        return round(min(boosted, 0.99), 4)
