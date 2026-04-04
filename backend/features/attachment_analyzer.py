# backend/features/attachment_analyzer.py
"""
Attachment Analyzer — Detects phishing indicators in email attachments.

Scans:
  - PDF files: embedded URLs, suspicious JavaScript, fake invoice patterns
  - Word/Excel docs: embedded macros, suspicious URLs, brand impersonation
  - HTML attachments: standalone phishing pages

Phishing attachments are common vectors:
  - PDF with embedded "click here" link to phishing site
  - HTML file mimicking a bank login page
  - Excel with macros downloading malware
  - Word doc with "Enable macros to view" social engineering

Privacy: attachment content is processed in-memory and never persisted.
"""

import re
import io
import base64
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

# Suspicious patterns in attachments
URL_RE         = re.compile(r"https?://[^\s\"'<>]+", re.I)
MACRO_RE       = re.compile(r"(AutoOpen|AutoExec|Shell|WScript|CreateObject)", re.I)
PHISH_KEYWORDS = [
    "verify your account", "confirm your identity", "your account has been",
    "click here to login", "enter your password", "update your information",
    "suspended", "limited", "unusual activity", "verify now",
]


@dataclass
class AttachmentResult:
    filename:        str
    file_type:       str         # "pdf" | "docx" | "xlsx" | "html" | "unknown"
    file_size_kb:    float
    phishing_score:  float       # [0, 1]
    is_suspicious:   bool
    embedded_urls:   list[str]   = field(default_factory=list)
    has_macros:      bool        = False
    has_javascript:  bool        = False
    phish_keywords:  list[str]   = field(default_factory=list)
    flags:           list[str]   = field(default_factory=list)


class AttachmentAnalyzer:
    """
    Analyses email attachments for phishing indicators.
    Works without executing any attachment content.
    """

    MAX_FILE_SIZE_MB = 10   # skip files larger than this

    def analyze(self, filename: str, content_bytes: bytes) -> AttachmentResult:
        """
        Analyse an attachment by filename and raw bytes.
        Returns an AttachmentResult with phishing indicators.
        """
        size_kb   = len(content_bytes) / 1024
        file_type = self._detect_type(filename, content_bytes)

        if size_kb > self.MAX_FILE_SIZE_MB * 1024:
            return AttachmentResult(
                filename=filename, file_type=file_type, file_size_kb=round(size_kb, 1),
                phishing_score=0.0, is_suspicious=False,
                flags=["File too large to scan"],
            )

        dispatch = {
            "pdf":     self._analyze_pdf,
            "docx":    self._analyze_office,
            "xlsx":    self._analyze_office,
            "html":    self._analyze_html,
        }
        analyze_fn = dispatch.get(file_type, self._analyze_generic)
        result     = analyze_fn(filename, content_bytes)
        result.phishing_score = self._compute_score(result)
        result.is_suspicious  = result.phishing_score >= 0.4
        return result

    def analyze_b64(self, filename: str, content_b64: str) -> AttachmentResult:
        """Convenience wrapper: accepts base64-encoded attachment."""
        try:
            content = base64.b64decode(content_b64)
            return self.analyze(filename, content)
        except Exception as e:
            return AttachmentResult(
                filename=filename, file_type="unknown", file_size_kb=0,
                phishing_score=0.0, is_suspicious=False,
                flags=[f"Base64 decode error: {str(e)[:50]}"],
            )

    # ── Type-specific analyzers ───────────────────────────────────────────────

    def _analyze_pdf(self, filename: str, data: bytes) -> AttachmentResult:
        """Extract text and URLs from PDF without executing JS."""
        result = AttachmentResult(
            filename=filename, file_type="pdf",
            file_size_kb=round(len(data) / 1024, 1),
            phishing_score=0.0, is_suspicious=False,
        )

        try:
            import pypdf
            reader  = pypdf.PdfReader(io.BytesIO(data))
            text    = ""
            for page in reader.pages[:5]:   # scan first 5 pages
                text += page.extract_text() or ""

            result.embedded_urls = URL_RE.findall(text)[:20]
            result.has_javascript = b"/JavaScript" in data or b"/JS " in data

            text_lower = text.lower()
            result.phish_keywords = [kw for kw in PHISH_KEYWORDS if kw in text_lower]

            if result.has_javascript:
                result.flags.append("PDF contains JavaScript (potential exploit)")
            if len(result.embedded_urls) > 3:
                result.flags.append(f"PDF contains {len(result.embedded_urls)} embedded URLs")
            if result.phish_keywords:
                result.flags.append(f"Phishing keywords found: {result.phish_keywords[:3]}")

        except Exception as e:
            logger.debug(f"PDF analysis error ({filename}): {e}")
            result.flags.append("Could not parse PDF")

        return result

    def _analyze_office(self, filename: str, data: bytes) -> AttachmentResult:
        """Scan Word/Excel files for macros and suspicious URLs."""
        result = AttachmentResult(
            filename=filename,
            file_type="docx" if filename.lower().endswith(("doc", "docx")) else "xlsx",
            file_size_kb=round(len(data) / 1024, 1),
            phishing_score=0.0, is_suspicious=False,
        )

        # Check for macro signatures in raw bytes (works without executing)
        data_str = data[:50_000].decode("latin-1", errors="replace")

        result.has_macros = bool(MACRO_RE.search(data_str))
        result.embedded_urls = URL_RE.findall(data_str)[:20]

        # Check for "enable macros" social engineering text
        enable_macro_patterns = [
            r"enable\s+content", r"enable\s+macros",
            r"click\s+enable", r"to\s+view\s+this\s+document",
        ]
        for p in enable_macro_patterns:
            if re.search(p, data_str, re.I):
                result.flags.append("Social engineering: 'Enable macros/content' prompt detected")
                break

        if result.has_macros:
            result.flags.append("VBA macros detected in Office document")
        if result.embedded_urls:
            result.flags.append(f"{len(result.embedded_urls)} embedded URLs found")

        return result

    def _analyze_html(self, filename: str, data: bytes) -> AttachmentResult:
        """Analyse standalone HTML file — common phishing page delivery method."""
        from bs4 import BeautifulSoup

        result = AttachmentResult(
            filename=filename, file_type="html",
            file_size_kb=round(len(data) / 1024, 1),
            phishing_score=0.0, is_suspicious=False,
        )

        try:
            html = data.decode("utf-8", errors="replace")
            soup = BeautifulSoup(html, "lxml")

            result.embedded_urls = [
                a.get("href", "") for a in soup.find_all("a", href=True)
                if str(a.get("href", "")).startswith("http")
            ][:20]

            result.has_javascript = bool(soup.find("script"))

            text = soup.get_text().lower()
            result.phish_keywords = [kw for kw in PHISH_KEYWORDS if kw in text]

            # Suspicious: standalone HTML with a form and no legit domain
            has_form = bool(soup.find("form"))
            has_pass = bool(soup.find("input", {"type": "password"}))

            if has_form and has_pass:
                result.flags.append("HTML attachment contains login form with password field")
            if result.has_javascript:
                result.flags.append("HTML contains embedded JavaScript")
            if result.phish_keywords:
                result.flags.append(f"Phishing text detected: {result.phish_keywords[:2]}")

        except Exception as e:
            logger.debug(f"HTML analysis error ({filename}): {e}")

        return result

    def _analyze_generic(self, filename: str, data: bytes) -> AttachmentResult:
        """Basic byte-level scan for unknown file types."""
        result = AttachmentResult(
            filename=filename, file_type="unknown",
            file_size_kb=round(len(data) / 1024, 1),
            phishing_score=0.0, is_suspicious=False,
        )
        try:
            text = data[:20_000].decode("latin-1", errors="replace")
            result.embedded_urls = URL_RE.findall(text)[:10]
        except Exception:
            pass
        return result

    # ── Scoring ───────────────────────────────────────────────────────────────

    def _compute_score(self, r: AttachmentResult) -> float:
        score = 0.0
        if r.has_macros:       score += 0.4
        if r.has_javascript and r.file_type == "html": score += 0.35
        if r.has_javascript and r.file_type == "pdf":  score += 0.45
        if r.phish_keywords:   score += min(len(r.phish_keywords) * 0.1, 0.3)
        if len(r.embedded_urls) > 3: score += 0.15
        return round(min(score, 1.0), 4)

    @staticmethod
    def _detect_type(filename: str, data: bytes) -> str:
        fn  = filename.lower()
        sig = data[:8] if data else b""
        if fn.endswith(".pdf") or sig[:4] == b"%PDF": return "pdf"
        if fn.endswith((".doc", ".docx")):             return "docx"
        if fn.endswith((".xls", ".xlsx")):             return "xlsx"
        if fn.endswith(".html") or fn.endswith(".htm"): return "html"
        return "unknown"
