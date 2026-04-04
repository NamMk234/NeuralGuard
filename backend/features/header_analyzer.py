# backend/features/header_analyzer.py
"""
Email Header Analyzer — Authentication & Anomaly Detection.

Analyses email headers to extract:
  1. DKIM signature presence and validity
  2. SPF record verification result
  3. DMARC policy compliance
  4. Sender domain vs Reply-To mismatch
  5. X-Mailer / User-Agent anomalies
  6. Received header chain analysis (routing anomalies)
  7. Message-ID format check (spoofed IDs)

These header signals are powerful phishing indicators because
legitimate bulk mailers (Google, Microsoft) always pass DKIM/SPF,
while phishing emails often fail one or both.
"""

import re
import email
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class HeaderAnalysisResult:
    """Results from email header authentication analysis."""

    # Authentication results (extracted from Authentication-Results header)
    dkim_pass:    bool  = False
    dkim_present: bool  = False
    spf_pass:     bool  = False
    spf_present:  bool  = False
    dmarc_pass:   bool  = False
    dmarc_present:bool  = False

    # Sender analysis
    sender_domain:        str            = ""
    reply_to_domain:      str            = ""
    return_path_domain:   str            = ""
    reply_to_mismatch:    bool           = False
    return_path_mismatch: bool           = False
    from_display_name:    str            = ""

    # Routing
    hop_count:            int            = 0
    suspicious_hop:       bool           = False
    received_countries:   list           = field(default_factory=list)

    # Message-ID
    message_id:           str            = ""
    message_id_domain:    str            = ""
    message_id_mismatch:  bool           = False

    # X-Mailer / User-Agent
    mailer:               str            = ""
    suspicious_mailer:    bool           = False

    # Computed risk signals
    auth_score:           float          = 0.0   # 0=perfect auth, 1=no auth
    header_flags:         list           = field(default_factory=list)

    def to_feature_dict(self) -> dict:
        """Convert to feature dict for downstream ML."""
        return {
            "dkim_pass":            float(self.dkim_pass),
            "dkim_present":         float(self.dkim_present),
            "spf_pass":             float(self.spf_pass),
            "spf_present":          float(self.spf_present),
            "dmarc_pass":           float(self.dmarc_pass),
            "reply_to_mismatch":    float(self.reply_to_mismatch),
            "return_path_mismatch": float(self.return_path_mismatch),
            "message_id_mismatch":  float(self.message_id_mismatch),
            "suspicious_hop":       float(self.suspicious_hop),
            "suspicious_mailer":    float(self.suspicious_mailer),
            "hop_count":            min(self.hop_count / 10, 1.0),
            "auth_score":           self.auth_score,
        }


class HeaderAnalyzer:
    """
    Parses raw MIME email headers and extracts authentication signals.
    Works on both full MIME messages and structured header dicts.
    """

    # X-Mailer values that correlate with phishing tools
    SUSPICIOUS_MAILERS = {
        "massmailer", "phpmailer", "sendgrid", "mailchimp",
        "sendinblue", "bulk mailer", "smtp-cracker",
    }
    # Legitimate known mailers (do NOT flag these)
    TRUSTED_MAILERS = {
        "apple mail", "microsoft outlook", "gmail", "thunderbird",
        "evolution", "airmail", "spark", "fastmail",
    }
    # TLDs associated with suspicious mail servers
    SUSPICIOUS_SERVER_TLDS = {
        ".xyz", ".top", ".club", ".online", ".ru", ".cn", ".tk",
    }

    def analyse_raw(self, raw_email: str) -> HeaderAnalysisResult:
        """Parse a raw MIME email string and analyse headers."""
        try:
            msg = email.message_from_string(raw_email)
            return self.analyse_message(msg)
        except Exception as e:
            logger.warning(f"Header parse error: {e}")
            return HeaderAnalysisResult()

    def analyse_message(self, msg) -> HeaderAnalysisResult:
        """Analyse a parsed email.message.Message object."""
        result = HeaderAnalysisResult()

        # ── Authentication-Results header ─────────────────────────────────────
        auth_results = msg.get("Authentication-Results", "").lower()
        if auth_results:
            result.dkim_present = "dkim=" in auth_results
            result.dkim_pass    = "dkim=pass" in auth_results
            result.spf_present  = "spf=" in auth_results
            result.spf_pass     = "spf=pass" in auth_results
            result.dmarc_present= "dmarc=" in auth_results
            result.dmarc_pass   = "dmarc=pass" in auth_results
        else:
            # Fall back to checking DKIM-Signature header directly
            result.dkim_present = bool(msg.get("DKIM-Signature"))
            result.dkim_pass    = result.dkim_present  # can't verify without DNS
            result.spf_present  = bool(msg.get("Received-SPF"))
            spf_val             = msg.get("Received-SPF", "").lower()
            result.spf_pass     = "pass" in spf_val

        # ── Sender analysis ───────────────────────────────────────────────────
        from_header  = msg.get("From", "")
        reply_to     = msg.get("Reply-To", "")
        return_path  = msg.get("Return-Path", "")

        result.sender_domain      = self._extract_domain(from_header)
        result.reply_to_domain    = self._extract_domain(reply_to)
        result.return_path_domain = self._extract_domain(return_path)
        result.from_display_name  = self._extract_display_name(from_header)

        # Mismatch detection
        if result.reply_to_domain and result.reply_to_domain != result.sender_domain:
            result.reply_to_mismatch = True
            result.header_flags.append(f"Reply-To mismatch: {result.reply_to_domain} ≠ {result.sender_domain}")

        if result.return_path_domain and result.return_path_domain != result.sender_domain:
            result.return_path_mismatch = True
            result.header_flags.append(f"Return-Path mismatch: {result.return_path_domain}")

        # ── Message-ID analysis ───────────────────────────────────────────────
        msg_id = msg.get("Message-ID", "")
        result.message_id = msg_id
        m = re.search(r"@([^>]+)>?", msg_id)
        if m:
            result.message_id_domain = m.group(1).lower()
            if (result.sender_domain and result.message_id_domain
                    and result.sender_domain not in result.message_id_domain
                    and result.message_id_domain not in result.sender_domain):
                result.message_id_mismatch = True
                result.header_flags.append(f"Message-ID domain mismatch: {result.message_id_domain}")

        # ── Received headers (routing) ────────────────────────────────────────
        received = msg.get_all("Received", [])
        result.hop_count = len(received)

        for recv_header in received:
            for tld in self.SUSPICIOUS_SERVER_TLDS:
                if tld in recv_header.lower():
                    result.suspicious_hop = True
                    result.header_flags.append(f"Suspicious relay server TLD: {tld}")
                    break

        # ── X-Mailer ──────────────────────────────────────────────────────────
        mailer = (msg.get("X-Mailer", "") or msg.get("User-Agent", "")).lower()
        result.mailer = mailer
        if any(sus in mailer for sus in self.SUSPICIOUS_MAILERS):
            result.suspicious_mailer = True
            result.header_flags.append(f"Suspicious mailer: {mailer[:50]}")

        # ── Composite auth score ──────────────────────────────────────────────
        result.auth_score = self._compute_auth_score(result)
        return result

    def analyse_dict(self, headers: dict) -> HeaderAnalysisResult:
        """
        Analyse headers from a dict (e.g. parsed from Gmail API).
        Keys are header names, values are header values.
        """
        result = HeaderAnalysisResult()

        auth_results = headers.get("Authentication-Results", "").lower()
        if auth_results:
            result.dkim_present = "dkim=" in auth_results
            result.dkim_pass    = "dkim=pass" in auth_results
            result.spf_present  = "spf=" in auth_results
            result.spf_pass     = "spf=pass" in auth_results
            result.dmarc_pass   = "dmarc=pass" in auth_results

        result.sender_domain   = self._extract_domain(headers.get("From", ""))
        result.reply_to_domain = self._extract_domain(headers.get("Reply-To", ""))

        if result.reply_to_domain and result.reply_to_domain != result.sender_domain:
            result.reply_to_mismatch = True

        result.auth_score = self._compute_auth_score(result)
        return result

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _extract_domain(self, value: str) -> str:
        """Extract domain from an email address (From, Reply-To, etc.)."""
        if not value:
            return ""
        m = re.search(r"@([\w.\-]+)", value)
        return m.group(1).lower() if m else ""

    def _extract_display_name(self, from_header: str) -> str:
        """Extract display name from From: header (e.g. 'PayPal <fake@evil.xyz>' → 'PayPal')."""
        m = re.match(r'^"?([^"<]+)"?\s*<', from_header)
        return m.group(1).strip() if m else ""

    def _compute_auth_score(self, r: HeaderAnalysisResult) -> float:
        """
        Compute a 0–1 authentication risk score.
        0 = fully authenticated, 1 = maximum suspicion.
        """
        score = 0.0

        if not r.dkim_present:   score += 0.25
        if not r.dkim_pass:      score += 0.15
        if not r.spf_present:    score += 0.20
        if not r.spf_pass:       score += 0.10
        if not r.dmarc_pass:     score += 0.10
        if r.reply_to_mismatch:  score += 0.10
        if r.return_path_mismatch: score += 0.05
        if r.message_id_mismatch:  score += 0.05
        if r.suspicious_hop:     score += 0.10
        if r.suspicious_mailer:  score += 0.05

        return round(min(score, 1.0), 4)
