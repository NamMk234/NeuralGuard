# backend/features/text_preprocessor.py
"""
Text Preprocessing Pipeline for NeuralGuard NLP models.

Handles all text cleaning and normalisation before feature extraction:
  1. HTML stripping (BeautifulSoup)
  2. URL masking (replace with [URL] token)
  3. Email address normalisation
  4. Unicode normalisation (handles homoglyphs)
  5. Whitespace and punctuation normalisation
  6. Phishing-specific pattern detection
  7. Language detection (multilingual support)

Two modes:
  - "roberta" mode: preserves structure for transformer tokenisation
  - "features" mode: aggressive cleaning for classic ML feature extraction
"""

import re
import unicodedata
import html as html_lib
from typing import Optional
from dataclasses import dataclass, field
from bs4 import BeautifulSoup


# ── Regex Patterns ────────────────────────────────────────────────────────────
URL_RE      = re.compile(r"https?://[^\s\"'<>]+", re.I)
EMAIL_RE    = re.compile(r"\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b", re.I)
PHONE_RE    = re.compile(r"\b(?:\+\d{1,3}[\s-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b")
WHITESPACE_RE = re.compile(r"\s+")
PUNCT_REPEAT  = re.compile(r"([!?.]){2,}")   # !!! → !
CAPS_RE       = re.compile(r"\b[A-Z]{4,}\b")  # ALL-CAPS words

# Homoglyph map: Cyrillic/Greek lookalikes → Latin
HOMOGLYPH_MAP = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "і": "i", "ο": "o", "ε": "e", "α": "a",
    "υ": "u", "ρ": "r", "ν": "v", "μ": "m", "τ": "t",
}


@dataclass
class ProcessedText:
    original:      str
    cleaned:       str          # for RoBERTa / transformers
    plain:         str          # for classic ML features
    urls:          list[str]    = field(default_factory=list)
    emails:        list[str]    = field(default_factory=list)
    phones:        list[str]    = field(default_factory=list)
    has_html:      bool         = False
    has_unicode:   bool         = False
    char_count:    int          = 0
    word_count:    int          = 0
    caps_ratio:    float        = 0.0
    url_count:     int          = 0
    detected_lang: str          = "en"


class TextPreprocessor:
    """
    Multi-stage text preprocessing pipeline.
    Call preprocess() for a single string, or batch_preprocess() for lists.
    """

    def __init__(
        self,
        mask_urls:    bool = True,
        mask_emails:  bool = True,
        fix_homoglyphs: bool = True,
        max_length:   int  = 10_000,
    ):
        self.mask_urls      = mask_urls
        self.mask_emails    = mask_emails
        self.fix_homoglyphs = fix_homoglyphs
        self.max_length     = max_length

    def preprocess(self, text: str, html_body: str = "") -> ProcessedText:
        """
        Full preprocessing pipeline.

        Args:
            text:      Plain text body
            html_body: HTML body (stripped first, then merged with text)
        """
        original = text[:self.max_length]

        # ── Stage 1: Strip HTML ───────────────────────────────────────────────
        has_html = False
        if html_body:
            has_html = True
            soup = BeautifulSoup(html_body, "lxml")
            # Remove script and style tags entirely
            for tag in soup(["script", "style", "head"]):
                tag.decompose()
            html_text = soup.get_text(separator=" ", strip=True)
            # Merge: prefer HTML-derived text if it's longer
            if len(html_text) > len(text):
                text = html_text

        # ── Stage 2: HTML entity decode ───────────────────────────────────────
        text = html_lib.unescape(text)

        # ── Stage 3: Unicode normalisation ────────────────────────────────────
        has_unicode = bool(re.search(r"[^\x00-\x7F]", text))
        text_nfd = unicodedata.normalize("NFKD", text)

        # ── Stage 4: Homoglyph replacement ────────────────────────────────────
        if self.fix_homoglyphs and has_unicode:
            text_nfd = "".join(HOMOGLYPH_MAP.get(c, c) for c in text_nfd)

        # ── Stage 5: Extract entities BEFORE masking ─────────────────────────
        urls   = URL_RE.findall(text_nfd)
        emails = EMAIL_RE.findall(text_nfd)
        phones = PHONE_RE.findall(text_nfd)

        # ── Stage 6: Build RoBERTa-friendly text (light cleaning) ─────────────
        roberta_text = text_nfd
        if self.mask_urls:
            roberta_text = URL_RE.sub("[URL]", roberta_text)
        if self.mask_emails:
            roberta_text = EMAIL_RE.sub("[EMAIL]", roberta_text)
        roberta_text = PUNCT_REPEAT.sub(r"\1", roberta_text)   # !!! → !
        roberta_text = WHITESPACE_RE.sub(" ", roberta_text).strip()
        roberta_text = roberta_text[:512]   # RoBERTa hard limit prep

        # ── Stage 7: Build plain text for classic features (aggressive) ────────
        plain = re.sub(r"[^\w\s.,!?-]", " ", roberta_text)
        plain = WHITESPACE_RE.sub(" ", plain).strip().lower()

        # ── Stage 8: Stats ────────────────────────────────────────────────────
        words       = roberta_text.split()
        caps_words  = CAPS_RE.findall(roberta_text)
        caps_ratio  = len(caps_words) / max(len(words), 1)

        # ── Stage 9: Language detection (lightweight) ─────────────────────────
        lang = self._detect_language(plain)

        return ProcessedText(
            original=original,
            cleaned=roberta_text,
            plain=plain,
            urls=urls[:50],
            emails=emails[:10],
            phones=phones[:5],
            has_html=has_html,
            has_unicode=has_unicode,
            char_count=len(roberta_text),
            word_count=len(words),
            caps_ratio=round(caps_ratio, 4),
            url_count=len(urls),
            detected_lang=lang,
        )

    def batch_preprocess(self, texts: list[str]) -> list[ProcessedText]:
        """Process a list of texts. Returns list of ProcessedText."""
        return [self.preprocess(t) for t in texts]

    def prepare_for_roberta(self, subject: str, body: str, html_body: str = "") -> str:
        """
        Prepare email text for RoBERTa tokenisation.
        Combines subject and body in a structured format.
        """
        proc = self.preprocess(body, html_body)
        combined = f"Subject: {subject.strip()}\n\n{proc.cleaned}"
        return combined[:5000]   # conservative limit before tokeniser truncates

    def prepare_for_features(self, subject: str, body: str, html_body: str = "") -> str:
        """Prepare email text for classic ML feature extraction (lowercase, stripped)."""
        proc = self.preprocess(body, html_body)
        return f"{subject.lower()} {proc.plain}"

    def extract_urls_from_html(self, html: str) -> list[str]:
        """Extract all URLs from an HTML document including href, src attributes."""
        soup = BeautifulSoup(html, "lxml")
        urls = set()
        for tag in soup.find_all(href=True):
            href = tag["href"]
            if href.startswith("http"):
                urls.add(href)
        for tag in soup.find_all(src=True):
            src = tag["src"]
            if src.startswith("http"):
                urls.add(src)
        # Also find URLs in text
        for url in URL_RE.findall(html):
            urls.add(url)
        return list(urls)[:50]

    @staticmethod
    def _detect_language(text: str) -> str:
        """
        Lightweight language detection using character n-grams.
        Distinguishes English from a few common phishing languages.
        Falls back to 'en' — install langdetect for full support.
        """
        try:
            from langdetect import detect
            return detect(text[:200])
        except Exception:
            pass
        # Naive fallback: check for non-ASCII density
        non_ascii = sum(1 for c in text if ord(c) > 127)
        ratio = non_ascii / max(len(text), 1)
        return "unknown" if ratio > 0.3 else "en"

    @staticmethod
    def clean_url(url: str) -> str:
        """
        Normalise a URL for comparison and feature extraction.
        Lowercases domain, strips tracking parameters.
        """
        url = url.strip().lower()
        # Remove common tracking params
        url = re.sub(r"[?&](utm_source|utm_medium|utm_campaign|fbclid|gclid)=[^&]*", "", url)
        url = re.sub(r"[?&]$", "", url)
        return url

    @staticmethod
    def detect_obfuscation(text: str) -> dict:
        """
        Detect common text obfuscation techniques used to evade classifiers.
        Returns dict of detected technique → count.
        """
        findings = {}

        # Zero-width characters (invisible separators)
        zwc_count = sum(1 for c in text if unicodedata.category(c) in ("Cf", "Mn"))
        if zwc_count > 0:
            findings["zero_width_chars"] = zwc_count

        # Excessive HTML comments (<!-- --> as word separators)
        comment_count = len(re.findall(r"<!--.*?-->", text, re.S))
        if comment_count > 2:
            findings["html_comment_obfuscation"] = comment_count

        # Character substitution in common words
        leet_patterns = [r"p[a@4]yp[a@4]l", r"m[i1]cr[o0]s[o0]ft", r"g[o0][o0]gl[e3]"]
        for pattern in leet_patterns:
            if re.search(pattern, text, re.I):
                findings["leet_speak"] = findings.get("leet_speak", 0) + 1

        # Encoded URLs (common evasion)
        encoded_url_count = len(re.findall(r"%[0-9a-f]{2}", text, re.I))
        if encoded_url_count > 5:
            findings["url_encoding"] = encoded_url_count

        return findings
