# backend/features/url_feature_extractor.py
"""
Standalone URL Feature Extractor — 20 URL-specific numeric features.

These features complement the URLTran neural model by providing
interpretable, rule-based signals that feed the classic RF/XGBoost ensemble.

Feature categories:
  A. Domain characteristics     (features 0–5)
  B. Path & query patterns      (features 6–11)
  C. Character-level statistics (features 12–16)
  D. Network & reputation       (features 17–19)
"""

import re
import math
import string
from urllib.parse import urlparse, parse_qs
from collections import Counter
from dataclasses import dataclass
from typing import Optional
import tldextract
import numpy as np


# ── Suspicion signals ─────────────────────────────────────────────────────────
SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "online", "site", "info", "tk",
    "ml", "ga", "cf", "gq", "ru", "cn", "pw", "buzz",
    "rest", "kim", "click", "download", "zip",
}
BRAND_NAMES = {
    "paypal", "microsoft", "google", "apple", "amazon", "facebook",
    "instagram", "netflix", "barclays", "hsbc", "chase", "wellsfargo",
    "lloyds", "natwest", "dropbox", "docusign", "dhl", "fedex",
}
CREDENTIAL_PATH_WORDS = {
    "login", "signin", "sign-in", "account", "verify", "secure",
    "update", "confirm", "restore", "validate", "reset", "password",
    "credential", "auth", "authenticate", "2fa",
}
DECEPTIVE_SUBDOMAINS = {
    "secure", "login", "account", "verify", "update",
    "banking", "support", "service", "portal",
}


@dataclass
class URLFeatureVector:
    """20-dimensional URL feature vector with named fields."""

    # A. Domain (0–5)
    is_https:              float  # 1 = HTTPS, 0 = HTTP
    domain_length:         float  # normalised [0,1]
    domain_entropy:        float  # [0,1] — high entropy = random-looking domain
    has_suspicious_tld:    float  # 1 if TLD in SUSPICIOUS_TLDS
    brand_in_domain:       float  # 1 if brand name in non-official domain
    has_ip_address:        float  # 1 if domain is IP address

    # B. Path & query (6–11)
    path_depth:            float  # number of path segments / 10
    credential_in_path:    float  # fraction of credential words in path
    path_entropy:          float  # entropy of URL path
    has_query_params:      float  # 1 if has ?key=value
    query_param_count:     float  # number of query params / 10
    suspicious_in_subdomain: float # 1 if deceptive word in subdomain

    # C. Character stats (12–16)
    special_char_ratio:    float  # (%,@,=,-,_) / total length
    digit_ratio:           float  # digits / total length
    url_length_norm:       float  # total URL length / 200
    hyphen_count:          float  # number of hyphens / 10
    dot_count:             float  # number of dots / 10

    # D. Network & rep (17–19)
    is_shortened:          float  # 1 if URL shortener domain
    has_redirect_pattern:  float  # 1 if contains redirect/forward params
    has_encoded_chars:     float  # 1 if has %xx encoding

    def to_array(self) -> np.ndarray:
        return np.array([
            self.is_https, self.domain_length, self.domain_entropy,
            self.has_suspicious_tld, self.brand_in_domain, self.has_ip_address,
            self.path_depth, self.credential_in_path, self.path_entropy,
            self.has_query_params, self.query_param_count, self.suspicious_in_subdomain,
            self.special_char_ratio, self.digit_ratio, self.url_length_norm,
            self.hyphen_count, self.dot_count,
            self.is_shortened, self.has_redirect_pattern, self.has_encoded_chars,
        ], dtype=np.float32)


# Known URL shorteners
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "buff.ly", "goo.gl",
    "short.link", "rb.gy", "cutt.ly", "tiny.cc", "is.gd", "cli.gs",
}


class URLFeatureExtractor:
    """
    Extracts 20 numeric features from a single URL.
    All values normalised to [0, 1].
    """

    IP_RE      = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
    ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")
    REDIRECT_RE = re.compile(r"[?&](redirect|return|url|next|goto|dest)=", re.I)

    def extract(self, url: str) -> URLFeatureVector:
        """Extract all 20 features from a URL string."""
        url = url.strip()
        parsed = urlparse(url)
        ext    = tldextract.extract(url)

        domain     = ext.domain.lower()
        subdomain  = ext.subdomain.lower()
        tld        = ext.suffix.lower()
        full_domain = f"{domain}.{tld}"
        path        = parsed.path.lower()
        query       = parsed.query.lower()

        # ── A. Domain features ────────────────────────────────────────────────
        is_https = float(parsed.scheme == "https")

        domain_length = min(len(full_domain) / 50, 1.0)

        domain_entropy = min(self._entropy(domain) / 4.5, 1.0)

        has_suspicious_tld = float(tld in SUSPICIOUS_TLDS)

        brand_in_domain = float(
            any(brand in domain for brand in BRAND_NAMES)
            and not self._is_official(full_domain)
        )

        has_ip = float(bool(self.IP_RE.match(parsed.netloc.split(":")[0])))

        # ── B. Path & query features ──────────────────────────────────────────
        path_parts  = [p for p in path.split("/") if p]
        path_depth  = min(len(path_parts) / 8, 1.0)

        cred_in_path = min(
            sum(1 for w in CREDENTIAL_PATH_WORDS if w in path) / max(len(CREDENTIAL_PATH_WORDS), 1),
            1.0
        )

        path_entropy = min(self._entropy(path) / 4.5, 1.0) if path else 0.0

        has_query = float(bool(query))

        query_params = parse_qs(query)
        param_count  = min(len(query_params) / 10, 1.0)

        suspicious_subdomain = float(
            any(w in subdomain for w in DECEPTIVE_SUBDOMAINS)
        )

        # ── C. Character stats ────────────────────────────────────────────────
        special_chars = sum(1 for c in url if c in "%@=-_~+")
        special_ratio = min(special_chars / max(len(url), 1), 1.0)

        digit_ratio = min(sum(1 for c in url if c.isdigit()) / max(len(url), 1), 1.0)

        url_length_norm = min(len(url) / 200, 1.0)

        hyphen_count = min(url.count("-") / 10, 1.0)
        dot_count    = min(url.count(".") / 10, 1.0)

        # ── D. Network & reputation ───────────────────────────────────────────
        is_shortened = float(full_domain in URL_SHORTENERS)

        has_redirect = float(bool(self.REDIRECT_RE.search(url)))

        has_encoded = float(bool(self.ENCODED_RE.search(url)))

        return URLFeatureVector(
            is_https=is_https,
            domain_length=domain_length,
            domain_entropy=domain_entropy,
            has_suspicious_tld=has_suspicious_tld,
            brand_in_domain=brand_in_domain,
            has_ip_address=has_ip,
            path_depth=path_depth,
            credential_in_path=cred_in_path,
            path_entropy=path_entropy,
            has_query_params=has_query,
            query_param_count=param_count,
            suspicious_in_subdomain=suspicious_subdomain,
            special_char_ratio=special_ratio,
            digit_ratio=digit_ratio,
            url_length_norm=url_length_norm,
            hyphen_count=hyphen_count,
            dot_count=dot_count,
            is_shortened=is_shortened,
            has_redirect_pattern=has_redirect,
            has_encoded_chars=has_encoded,
        )

    def extract_batch(self, urls: list[str]) -> np.ndarray:
        """
        Extract features for a list of URLs.
        Returns shape (n_urls, 20) float32 array.
        For an email with multiple URLs, use max pooling across all URLs
        to get a single (20,) representative vector.
        """
        if not urls:
            return np.zeros((1, 20), dtype=np.float32)
        vectors = np.array([self.extract(u).to_array() for u in urls], dtype=np.float32)
        return vectors

    def max_pool(self, urls: list[str]) -> np.ndarray:
        """
        Returns (20,) array: element-wise maximum across all URL feature vectors.
        The "most suspicious URL" dominates each feature — appropriate for email scanning.
        """
        vectors = self.extract_batch(urls)
        return vectors.max(axis=0)

    def aggregate_for_email(self, urls: list[str]) -> dict:
        """
        Return a richer aggregate for logging/debugging.
        Includes max-pooled vector plus per-URL scores.
        """
        if not urls:
            return {"max_vector": np.zeros(20, dtype=np.float32), "url_scores": []}

        scored = []
        for url in urls[:20]:
            fv = self.extract(url)
            arr = fv.to_array()
            scored.append({
                "url":             url[:100],
                "phish_score":     float(arr.mean()),   # simple heuristic
                "is_https":        bool(fv.is_https),
                "has_susp_tld":    bool(fv.has_suspicious_tld),
                "brand_spoofed":   bool(fv.brand_in_domain),
                "credential_path": bool(fv.credential_in_path > 0),
            })

        vectors = np.array([self.extract(u).to_array() for u in urls[:20]])
        return {
            "max_vector":  vectors.max(axis=0),
            "url_scores":  scored,
            "most_suspicious": max(scored, key=lambda x: x["phish_score"])["url"],
        }

    @staticmethod
    def _entropy(s: str) -> float:
        if not s:
            return 0.0
        c = Counter(s)
        n = len(s)
        return -sum((v / n) * math.log2(v / n) for v in c.values())

    @staticmethod
    def _is_official(domain: str) -> bool:
        official = {
            "paypal.com", "microsoft.com", "google.com", "apple.com",
            "amazon.com", "facebook.com", "instagram.com", "netflix.com",
            "barclays.co.uk", "hsbc.com", "chase.com",
        }
        return any(domain.endswith(od) for od in official)


# ── Feature Names ─────────────────────────────────────────────────────────────

URL_FEATURE_NAMES = [
    "is_https", "domain_length", "domain_entropy",
    "has_suspicious_tld", "brand_in_domain", "has_ip_address",
    "path_depth", "credential_in_path", "path_entropy",
    "has_query_params", "query_param_count", "suspicious_in_subdomain",
    "special_char_ratio", "digit_ratio", "url_length_norm",
    "hyphen_count", "dot_count",
    "is_shortened", "has_redirect_pattern", "has_encoded_chars",
]

assert len(URL_FEATURE_NAMES) == 20
