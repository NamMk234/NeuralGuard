# backend/features/feature_engineering.py
"""
Advanced NLP Feature Engineering — 42 handcrafted features for the classic ensemble.

Features are grouped into 6 categories:
  A. Urgency & Threat Language   (features 0–8)
  B. Sender & Header Anomalies   (features 9–16)
  C. URL & Link Patterns         (features 17–26)
  D. HTML & Structure            (features 27–31)
  E. Linguistic Style            (features 32–37)
  F. Metadata                    (features 38–41)

These 42 features feed Random Forest + XGBoost (the "classic ensemble").
RoBERTa uses raw text and does NOT use this feature vector.
"""

import re
import math
import string
from collections import Counter
from typing import Optional
import numpy as np

# ── Lexicons ──────────────────────────────────────────────────────────────────

URGENCY_LEVEL_3 = {   # Strongest urgency signals
    "act immediately", "account will be closed", "permanent suspension",
    "funds will be frozen", "last warning", "final notice",
    "within 24 hours", "within 48 hours", "expires today",
}
URGENCY_LEVEL_2 = {   # Moderate urgency
    "urgent", "immediately", "asap", "right away", "limited time",
    "act now", "do not delay", "time sensitive", "expires soon",
}
URGENCY_LEVEL_1 = {   # Mild urgency
    "important", "required", "necessary", "action needed", "response needed",
}

THREAT_WORDS = {
    "suspended", "blocked", "restricted", "terminated", "deactivated",
    "compromised", "unauthorized", "locked", "disabled", "expired",
}

FINANCIAL_WORDS = {
    "bank account", "credit card", "debit card", "wire transfer",
    "payment", "invoice", "refund", "transaction", "balance",
    "funds", "bitcoin", "cryptocurrency", "paypal", "stripe",
}

IMPERSONATION_BRANDS = {
    "paypal", "microsoft", "google", "apple", "amazon", "facebook",
    "instagram", "netflix", "barclays", "hsbc", "chase", "wellsfargo",
    "lloyds", "natwest", "santander", "halifax", "dhl", "fedex", "ups",
    "irs", "hmrc", "gov.uk", "nhs",
}

CREDENTIAL_WORDS = {
    "password", "username", "login", "sign in", "verify identity",
    "confirm identity", "two-factor", "2fa", "otp", "pin number",
    "social security", "national insurance",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".online", ".site", ".info", ".tk",
    ".ml", ".ga", ".cf", ".gq", ".ru", ".cn", ".pw",
}

ANOMALOUS_GREETINGS = {
    "dear customer", "dear user", "dear account holder", "dear member",
    "dear valued customer", "hello user", "attention customer",
    "dear sir/madam", "to whom it may concern",
}


# ── Feature Extractor ─────────────────────────────────────────────────────────

class FeatureEngineer:
    """
    Extracts 42 numeric features from parsed email content.
    All values are normalised to roughly [0, 1] range.
    """

    URL_RE    = re.compile(r"https?://[^\s\"'<>]+", re.I)
    IP_URL_RE = re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")

    # ── Public API ────────────────────────────────────────────────────────────

    def extract(
        self,
        subject:    str = "",
        sender:     str = "",
        reply_to:   str = "",
        body_text:  str = "",
        body_html:  str = "",
        urls:       list = None,
        has_dkim:   bool = False,
        has_spf:    bool = False,
        has_form:   bool = False,
        has_hidden: bool = False,
        has_attach: bool = False,
        image_count:int = 0,
    ) -> np.ndarray:
        """
        Returns a 42-dimensional float32 feature vector.
        Feature names and descriptions in FEATURE_NAMES / FEATURE_DESCRIPTIONS.
        """
        urls = urls or []
        body_lower   = body_text.lower()
        subject_lower = subject.lower()
        all_text     = f"{subject} {body_text}".lower()
        all_urls_str = " ".join(urls).lower()

        feats = []

        # ── A. Urgency & Threat (0–8) ─────────────────────────────────────────
        feats.append(self._keyword_density(body_lower, URGENCY_LEVEL_3, scale=5))
        feats.append(self._keyword_density(body_lower, URGENCY_LEVEL_2, scale=3))
        feats.append(self._keyword_density(body_lower, URGENCY_LEVEL_1, scale=2))
        feats.append(self._keyword_density(all_text,   THREAT_WORDS))
        feats.append(self._keyword_density(all_text,   FINANCIAL_WORDS))
        feats.append(self._keyword_density(all_text,   IMPERSONATION_BRANDS))
        feats.append(self._keyword_density(all_text,   CREDENTIAL_WORDS))
        feats.append(float(any(g in body_lower for g in ANOMALOUS_GREETINGS)))
        feats.append(min(body_text.count("!") / max(len(body_text.split()), 1), 1.0))

        # ── B. Sender & Header Anomalies (9–16) ──────────────────────────────
        sender_domain = self._extract_domain(sender)
        reply_domain  = self._extract_domain(reply_to)
        feats.append(float(not has_dkim))
        feats.append(float(not has_spf))
        feats.append(float(bool(reply_domain and reply_domain != sender_domain)))
        feats.append(float(any(sender_domain.endswith(tld) for tld in SUSPICIOUS_TLDS)))
        feats.append(float(bool(re.search(r"\d{3,}", sender_domain))))
        feats.append(min(self._domain_entropy(sender_domain), 1.0))
        feats.append(float(any(brand in sender_domain for brand in IMPERSONATION_BRANDS)
                           and not self._is_official_domain(sender_domain)))
        feats.append(float(any(g in subject_lower for g in
                               ["urgent", "warning", "suspended", "verify", "action required",
                                "important", "security alert", "unusual activity"])))

        # ── C. URL & Link Patterns (17–26) ────────────────────────────────────
        feats.append(min(len(urls) / 10, 1.0))
        feats.append(float(len(urls) == 0))
        unique_domains = len({self._extract_domain(u) for u in urls})
        feats.append(min(unique_domains / 5, 1.0))
        feats.append(float(any(not u.startswith("https://") for u in urls)))
        feats.append(float(bool(self.IP_URL_RE.search(all_urls_str))))
        feats.append(float(any(
            any(tld in self._extract_domain(u) for tld in SUSPICIOUS_TLDS) for u in urls
        )))
        path_keywords = ["login", "verify", "secure", "account", "suspend", "update", "confirm"]
        feats.append(float(any(kw in all_urls_str for kw in path_keywords)))
        feats.append(min(
            sum(1 for u in urls if self._url_entropy(u) > 4.5) / max(len(urls), 1), 1.0
        ))
        feats.append(float(any(self._is_typosquat(u) for u in urls)))
        feats.append(float(any(len(u) > 200 for u in urls)))   # excessively long URL

        # ── D. HTML & Structure (27–31) ───────────────────────────────────────
        feats.append(float(has_form))
        feats.append(float(has_hidden))
        feats.append(float(has_attach))
        feats.append(min(image_count / 10, 1.0))
        feats.append(float(bool(body_html) and len(body_text.strip()) < 20))  # HTML-only, no text

        # ── E. Linguistic Style (32–37) ───────────────────────────────────────
        words = body_text.split()
        feats.append(min(
            sum(1 for c in body_text if c.isupper()) / max(len(body_text), 1) * 3, 1.0
        ))
        feats.append(min(sum(len(w) for w in words) / max(len(words), 1) / 10, 1.0))
        feats.append(min(self._entropy(body_text) / 5.0, 1.0))
        feats.append(min(body_text.count("?") / max(len(words), 1) * 20, 1.0))
        feats.append(float(len(body_text) < 100))   # suspiciously short
        feats.append(float(len(body_text) > 5000))  # unusually long

        # ── F. Metadata (38–41) ───────────────────────────────────────────────
        feats.append(float(bool(re.search(r"[^\x00-\x7F]", subject))))  # non-ASCII subject
        feats.append(min(len(subject) / 100, 1.0))
        feats.append(min(len(body_text) / 2000, 1.0))
        feats.append(float(bool(re.search(r"[^\x00-\x7F]", sender))))   # non-ASCII sender

        assert len(feats) == 42, f"Expected 42 features, got {len(feats)}"
        return np.array(feats, dtype=np.float32)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _keyword_density(self, text: str, keywords: set, scale: float = 1.0) -> float:
        """Fraction of keyword matches, scaled and clamped to [0,1]."""
        matches = sum(1 for kw in keywords if kw in text)
        return min(matches / max(len(keywords), 1) * scale, 1.0)

    def _extract_domain(self, email_or_url: str) -> str:
        """Extract the domain portion from an email address or URL."""
        m = re.search(r"@([\w.\-]+)", email_or_url)
        if m:
            return m.group(1).lower()
        m = re.search(r"https?://([^/]+)", email_or_url)
        if m:
            return m.group(1).lower()
        return email_or_url.lower()

    def _domain_entropy(self, domain: str) -> float:
        """High entropy domains (e.g. a8f3k2x.xyz) are suspicious."""
        if not domain:
            return 0.0
        name = domain.split(".")[0] if "." in domain else domain
        return self._entropy(name) / 5.0   # normalise to ~[0,1]

    def _entropy(self, text: str) -> float:
        if not text:
            return 0.0
        c = Counter(text)
        n = len(text)
        return -sum((v/n) * math.log2(v/n) for v in c.values())

    def _url_entropy(self, url: str) -> float:
        path = re.sub(r"https?://[^/]+", "", url)
        return self._entropy(path)

    def _is_typosquat(self, url: str) -> bool:
        """Check if domain is within edit distance 2 of a known brand."""
        try:
            import Levenshtein
            domain = self._extract_domain(url).split(".")[0]
            for brand in IMPERSONATION_BRANDS:
                brand_name = brand.split(".")[0]
                if 0 < Levenshtein.distance(domain, brand_name) <= 2:
                    return True
        except ImportError:
            pass
        return False

    def _is_official_domain(self, domain: str) -> bool:
        """Returns True if domain is the genuine brand domain (not impersonation)."""
        official = {
            "paypal.com", "microsoft.com", "google.com", "apple.com",
            "amazon.com", "facebook.com", "instagram.com", "netflix.com",
        }
        return any(domain.endswith(od) for od in official)


# ── Feature Metadata ──────────────────────────────────────────────────────────

FEATURE_NAMES = [
    # A. Urgency & Threat
    "urgency_level_3",    "urgency_level_2",    "urgency_level_1",
    "threat_words",       "financial_words",    "impersonation_brands",
    "credential_words",   "anomalous_greeting", "exclamation_density",
    # B. Sender & Header
    "no_dkim",            "no_spf",             "reply_to_mismatch",
    "suspicious_tld_sender","numeric_sender",   "sender_domain_entropy",
    "brand_sender_spoof", "subject_urgency",
    # C. URL & Link
    "url_count_norm",     "no_urls",            "unique_domains_norm",
    "has_http_url",       "ip_url",             "suspicious_tld_url",
    "path_keywords",      "high_url_entropy",   "typosquat_url",
    "long_url",
    # D. HTML & Structure
    "has_form",           "has_hidden_text",    "has_attachment",
    "image_count_norm",   "html_only",
    # E. Linguistic
    "caps_ratio",         "avg_word_len_norm",  "body_entropy_norm",
    "question_density",   "short_body",         "long_body",
    # F. Metadata
    "nonascii_subject",   "subject_len_norm",   "body_len_norm",
    "nonascii_sender",
]

FEATURE_DESCRIPTIONS = {
    "urgency_level_3":    "Contains strongest urgency phrases ('within 24 hours', 'account closed')",
    "impersonation_brands": "Contains references to known trusted brands",
    "typosquat_url":      "URL domain within edit-distance 2 of known brand",
    "reply_to_mismatch":  "Reply-To domain differs from From domain",
    "brand_sender_spoof": "Sender mentions brand but is not official domain",
    "no_dkim":            "Email lacks DKIM digital signature",
    "html_only":          "HTML body present but no plain text (hides content)",
}

assert len(FEATURE_NAMES) == 42, f"Expected 42 feature names, got {len(FEATURE_NAMES)}"
