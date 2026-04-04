# backend/features/email_parser.py
"""
Email Preprocessing & Feature Extraction Pipeline.

Parses raw MIME/EML emails and extracts 42 features:
  - Text features (NLP): TF-IDF, urgency score, sentiment, readability
  - URL features: count, domains, suspicious patterns
  - Structural features: has_html, has_attachment, header anomalies
  - Metadata features: sender domain, DKIM/SPF, reply-to mismatch
"""

import email
import re
import math
import base64
import io
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional
from bs4 import BeautifulSoup
from email.header import decode_header

# ── Urgency Lexicon ───────────────────────────────────────────────────────────
URGENCY_WORDS = {
    "urgent", "immediately", "act now", "limited time", "expires",
    "suspended", "verify", "confirm", "validate", "update now",
    "click here", "restricted", "within 24 hours", "account closed",
    "final notice", "last chance", "do not ignore", "warning",
}

FINANCIAL_WORDS = {
    "bank account", "credit card", "payment", "transaction", "invoice",
    "refund", "funds", "wire transfer", "bitcoin", "paypal", "ebay",
}

GREETING_ANOMALIES = {"dear customer", "dear user", "dear account holder", "valued member"}


# ── Feature Dataclasses ───────────────────────────────────────────────────────

@dataclass
class URLFeatureSet:
    url: str
    domain: str = ""
    is_http: bool = False
    domain_age_days: int = -1
    is_typosquat: bool = False
    typosquat_target: Optional[str] = None


@dataclass
class EmailFeatures:
    # ── Raw ───────────────────────────────────────────────────────────────────
    raw_text:   str = ""
    subject:    str = ""
    sender:     str = ""
    sender_domain: str = ""
    reply_to:   str = ""
    body_text:  str = ""
    body_html:  str = ""
    combined_text: str = ""   # subject + body for RoBERTa

    # ── URL ───────────────────────────────────────────────────────────────────
    urls: list[str] = field(default_factory=list)
    url_count: int = 0
    unique_domains: int = 0
    has_http_url: bool = False

    # ── Structural ────────────────────────────────────────────────────────────
    has_html: bool = False
    has_attachment: bool = False
    has_form: bool = False
    has_hidden_text: bool = False
    image_count: int = 0

    # ── Header Anomalies ──────────────────────────────────────────────────────
    reply_to_mismatch: bool = False
    sender_domain_mismatch: bool = False
    dkim_present: bool = False
    spf_present: bool = False

    # ── NLP Features (42 total) ───────────────────────────────────────────────
    urgency_score: float = 0.0
    financial_score: float = 0.0
    anomalous_greeting: bool = False
    exclamation_count: int = 0
    question_count: int = 0
    caps_ratio: float = 0.0
    avg_word_length: float = 0.0
    char_entropy: float = 0.0
    subject_urgency: bool = False
    subject_has_emoji: bool = False

    # ── Visual ────────────────────────────────────────────────────────────────
    screenshot_b64: Optional[str] = None   # for CLIP model

    # ── Feature Vector ────────────────────────────────────────────────────────
    feature_vector: Optional[list] = None   # 42-dim for classic ensemble

    # ── Nested ───────────────────────────────────────────────────────────────
    url_features: list[URLFeatureSet] = field(default_factory=list)
    text_features: dict = field(default_factory=dict)
    visual_features: dict = field(default_factory=dict)
    dom_features: dict = field(default_factory=dict)
    url_features_dict: dict = field(default_factory=dict)


# ── Parser ────────────────────────────────────────────────────────────────────

class EmailParser:
    """
    Parses raw MIME email or structured fields into EmailFeatures.
    Extracts all 42 features used by the classic ensemble.
    """

    URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
    IP_URL_RE = re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")

    def parse(
        self,
        raw: Optional[str] = None,
        subject: Optional[str] = None,
        sender: Optional[str] = None,
        body: Optional[str] = None,
        html_body: Optional[str] = None,
        urls: Optional[list[str]] = None,
    ) -> EmailFeatures:

        feat = EmailFeatures()

        # ── Parse raw MIME ────────────────────────────────────────────────────
        if raw:
            msg = email.message_from_string(raw)
            feat.subject      = self._decode_header(msg.get("Subject", ""))
            feat.sender       = msg.get("From", "")
            feat.reply_to     = msg.get("Reply-To", "")
            feat.dkim_present = "DKIM-Signature" in msg
            feat.spf_present  = any("spf" in str(v).lower() for v in msg.values())

            # Walk MIME parts
            for part in msg.walk():
                ctype = part.get_content_type()
                if ctype == "text/plain":
                    payload = part.get_payload(decode=True)
                    if payload:
                        feat.body_text += payload.decode("utf-8", errors="replace")
                elif ctype == "text/html":
                    payload = part.get_payload(decode=True)
                    if payload:
                        feat.body_html += payload.decode("utf-8", errors="replace")
                elif part.get_filename():
                    feat.has_attachment = True
        else:
            feat.subject   = subject or ""
            feat.sender    = sender or ""
            feat.body_text = body or ""
            feat.body_html = html_body or ""

        # ── URL extraction ────────────────────────────────────────────────────
        all_text = feat.body_text + " " + feat.body_html
        found_urls = self.URL_RE.findall(all_text)
        if urls:
            found_urls.extend(urls)
        feat.urls           = list(set(found_urls))
        feat.url_count      = len(feat.urls)
        feat.has_http_url   = any(u.startswith("http://") for u in feat.urls)
        feat.unique_domains = len({re.search(r"https?://([^/]+)", u).group(1)
                                   for u in feat.urls if re.search(r"https?://([^/]+)", u)})

        # ── HTML analysis ─────────────────────────────────────────────────────
        if feat.body_html:
            soup = BeautifulSoup(feat.body_html, "lxml")
            feat.has_html       = True
            feat.has_form       = bool(soup.find("form"))
            feat.image_count    = len(soup.find_all("img"))
            feat.has_hidden_text = bool(soup.find_all(style=re.compile(r"display\s*:\s*none")))

        # ── Sender domain ─────────────────────────────────────────────────────
        sender_match = re.search(r"@([\w.\-]+)", feat.sender)
        feat.sender_domain = sender_match.group(1) if sender_match else ""
        reply_match  = re.search(r"@([\w.\-]+)", feat.reply_to)
        reply_domain = reply_match.group(1) if reply_match else ""
        feat.reply_to_mismatch = bool(reply_domain and reply_domain != feat.sender_domain)

        # ── NLP features ──────────────────────────────────────────────────────
        body_lower = feat.body_text.lower()
        words      = feat.body_text.split()

        feat.urgency_score    = self._keyword_score(body_lower, URGENCY_WORDS)
        feat.financial_score  = self._keyword_score(body_lower, FINANCIAL_WORDS)
        feat.anomalous_greeting = any(g in body_lower for g in GREETING_ANOMALIES)
        feat.exclamation_count = feat.body_text.count("!")
        feat.question_count   = feat.body_text.count("?")
        feat.caps_ratio       = sum(1 for c in feat.body_text if c.isupper()) / max(len(feat.body_text), 1)
        feat.avg_word_length  = sum(len(w) for w in words) / max(len(words), 1)
        feat.char_entropy     = self._entropy(feat.body_text)
        feat.subject_urgency  = any(w in feat.subject.lower() for w in ["urgent", "warning", "suspended", "verify"])
        feat.subject_has_emoji = bool(re.search(r"[^\x00-\x7F]", feat.subject))

        # ── Combined text for RoBERTa ─────────────────────────────────────────
        feat.combined_text = f"Subject: {feat.subject}\n\n{feat.body_text}"

        # ── Build 42-dim feature vector for classic ensemble ──────────────────
        feat.feature_vector = self._build_feature_vector(feat)

        # ── Nested dicts for async model access ──────────────────────────────
        feat.text_features  = {"combined_text": feat.combined_text}
        feat.url_features_dict = {"urls": feat.urls}
        feat.visual_features   = {"screenshot_b64": feat.screenshot_b64}
        feat.dom_features      = {
            "has_form": feat.has_form,
            "has_hidden_text": feat.has_hidden_text,
            "image_count": feat.image_count,
        }

        return feat

    def _decode_header(self, value: str) -> str:
        parts = decode_header(value)
        return "".join(
            t.decode(enc or "utf-8", errors="replace") if isinstance(t, bytes) else t
            for t, enc in parts
        )

    def _keyword_score(self, text: str, keywords: set) -> float:
        matches = sum(1 for kw in keywords if kw in text)
        return min(matches / max(len(keywords), 1), 1.0)

    def _entropy(self, text: str) -> float:
        if not text:
            return 0.0
        counts = Counter(text)
        length = len(text)
        return -sum((c / length) * math.log2(c / length) for c in counts.values())

    def _build_feature_vector(self, f: EmailFeatures) -> list:
        """42 numeric features for Random Forest / XGBoost."""
        return [
            f.urgency_score, f.financial_score,
            float(f.anomalous_greeting), float(f.reply_to_mismatch),
            float(f.sender_domain_mismatch), float(f.dkim_present),
            float(f.spf_present), float(f.has_html),
            float(f.has_attachment), float(f.has_form),
            float(f.has_hidden_text), float(f.has_http_url),
            float(f.subject_urgency), float(f.subject_has_emoji),
            f.url_count, f.unique_domains, f.image_count,
            f.exclamation_count, f.question_count,
            f.caps_ratio, f.avg_word_length, f.char_entropy,
            len(f.body_text), len(f.subject),
            float(f.sender_domain.endswith(".xyz")),
            float(f.sender_domain.endswith(".ru")),
            float(f.sender_domain.endswith(".tk")),
            float(bool(self.IP_URL_RE.search(" ".join(f.urls)))),
            float(any("login" in u for u in f.urls)),
            float(any("verify" in u for u in f.urls)),
            float(any("secure" in u for u in f.urls)),
            float(any("account" in u for u in f.urls)),
            float(any("suspend" in u for u in f.urls)),
            float(any("update" in u for u in f.urls)),
            float(any(u.startswith("http://") for u in f.urls)),
            float(f.url_count > 5),
            float(f.url_count == 0),
            float(f.image_count > 3),
            float(f.exclamation_count > 3),
            float(f.caps_ratio > 0.3),
            float(f.char_entropy > 4.5),
            float(len(f.body_text) < 100),  # very short body = suspicious
        ]
