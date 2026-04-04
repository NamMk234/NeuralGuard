# backend/api/routes/scan.py
"""
/scan — Main phishing detection endpoint.
Runs all 4 modalities in parallel and returns ensemble verdict.
"""

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form
from pydantic import BaseModel, Field
from typing import Optional
import asyncio
import time
from urllib.parse import urlparse
from PIL import Image
import io
import os

from ..dependencies import get_pipeline
from ...features.email_parser import EmailParser
from ...models.pipeline import NeuralGuardPipeline

router = APIRouter()

OFFICIAL_BRAND_DOMAINS = {
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "office.com", "live.com"],
    "google": ["google.com", "gmail.com", "youtube.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazonaws.com"],
    "netflix": ["netflix.com"],
    "starbucks": ["starbucks.com"],
    "github": ["github.com"],
    "meta": ["meta.com", "facebook.com", "instagram.com", "whatsapp.com"],
    "facebook": ["facebook.com", "meta.com"],
    "instagram": ["instagram.com", "meta.com"],
    "whatsapp": ["whatsapp.com", "meta.com"],
    "equitybank": ["equitygroupholdings.com", "equitybank.co.ke"],
    "safaricom": ["safaricom.co.ke"],
}


# ── Request / Response Schemas ────────────────────────────────────────────────

class EmailScanRequest(BaseModel):
    raw_email: Optional[str] = None      # raw MIME string
    subject:   Optional[str] = None
    sender:    Optional[str] = None
    body:      Optional[str] = None
    html_body: Optional[str] = None
    urls:      Optional[list[str]] = []

class Modality(BaseModel):
    score: float
    latency_ms: float
    confidence: float

class ScanResponse(BaseModel):
    phishing_probability: float
    risk_level: str                      # "low" | "medium" | "high" | "critical"
    verdict: str                         # "LEGITIMATE" | "PHISHING"
    modalities: dict[str, Modality]
    top_flags: list[str]
    model_version: str
    latency_ms: float


class SimpleEmailScanRequest(BaseModel):
    sender: str = Field(default="", max_length=500)
    subject: str = Field(default="", max_length=1000)
    body: str = Field(default="", max_length=100_000)
    urls: list[str] = Field(default_factory=list, max_length=50)


class SimpleEmailScanResponse(BaseModel):
    prediction: str  # "phishing" | "legitimate"
    confidence: float
    reasons: list[str]


class LogoScanResponse(BaseModel):
    prediction: str
    confidence: float
    reasons: list[str]
    summary_label: str
    brand_detected: Optional[str] = None
    official_domain_match: Optional[bool] = None
    visual_confidence: Optional[float] = None


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.post("/scan", response_model=ScanResponse)
async def scan_email(
    request: EmailScanRequest,
    pipeline: NeuralGuardPipeline = Depends(get_pipeline),
):
    """
    Scan a single email across all four modalities and return
    an ensemble phishing probability with SHAP-ready flags.
    """
    start = time.perf_counter()

    # 1. Parse & normalise email features
    parser = EmailParser()
    features = parser.parse(
        raw=request.raw_email,
        subject=request.subject,
        sender=request.sender,
        body=request.body,
        html_body=request.html_body,
        urls=request.urls,
    )

    # 2. Run available modalities (text is mandatory; others optional)
    text_res = await pipeline.text_model.predict_async(features.text_features)
    visual_res = await pipeline.visual_model.predict_async(features.visual_features) if pipeline.visual_model else None
    url_res = await pipeline.url_model.predict_async(features.url_features) if pipeline.url_model else None
    dom_res = await pipeline.dom_model.predict_async(features.dom_features) if pipeline.dom_model else None

    # 3. Fusion: use ensemble when all modalities are available; otherwise text-first fallback
    if visual_res and url_res and dom_res and pipeline.ensemble:
        final_score = pipeline.ensemble.fuse(
            roberta=text_res.score,
            clip=visual_res.score,
            urltran=url_res.score,
            dom=dom_res.score,
        )
    else:
        final_score = float(text_res.score)

    # 4. Risk level categorisation
    risk_level = _categorize_risk(final_score)

    # 5. Top flags from SHAP-ranked features
    if pipeline.explainer:
        top_flags = pipeline.explainer.get_top_flags(features, final_score)
    else:
        top_flags = _build_simple_reasons(
            sender=request.sender or "",
            subject=request.subject or "",
            body=request.body or "",
            urls=request.urls or [],
            text_score=float(text_res.score),
            url_reasons=[],
            final_prediction="phishing" if final_score >= 0.5 else "legitimate",
        )

    total_ms = (time.perf_counter() - start) * 1000

    # 6. Log for drift monitoring (non-blocking)
    if pipeline.monitor:
        asyncio.create_task(
            pipeline.monitor.log_prediction(features, final_score)
        )

    return ScanResponse(
        phishing_probability=round(final_score, 4),
        risk_level=risk_level,
        verdict="PHISHING" if final_score >= 0.5 else "LEGITIMATE",
        modalities={
            "roberta": Modality(score=text_res.score,   latency_ms=text_res.latency_ms,   confidence=text_res.confidence),
            "clip":    Modality(score=visual_res.score, latency_ms=visual_res.latency_ms, confidence=visual_res.confidence) if visual_res else Modality(score=0.0, latency_ms=0.0, confidence=0.0),
            "urltran": Modality(score=url_res.score,    latency_ms=url_res.latency_ms,    confidence=url_res.confidence) if url_res else Modality(score=0.0, latency_ms=0.0, confidence=0.0),
            "dom_gnn": Modality(score=dom_res.score,    latency_ms=dom_res.latency_ms,    confidence=dom_res.confidence) if dom_res else Modality(score=0.0, latency_ms=0.0, confidence=0.0),
        },
        top_flags=top_flags,
        model_version=pipeline.version,
        latency_ms=round(total_ms, 2),
    )


@router.post("/scan/file")
async def scan_email_file(
    file: UploadFile = File(...),
    pipeline: NeuralGuardPipeline = Depends(get_pipeline),
):
    """Accept a raw .eml or .msg file upload and scan it."""
    if not file.filename.endswith((".eml", ".msg", ".txt")):
        raise HTTPException(status_code=400, detail="Only .eml, .msg, .txt files accepted")

    raw_content = await file.read()
    request = EmailScanRequest(raw_email=raw_content.decode("utf-8", errors="replace"))
    return await scan_email(request, pipeline)


@router.post("/scan/logo", response_model=LogoScanResponse)
async def scan_logo_image(
    file: UploadFile = File(...),
    claimed_brand: str = Form(default=""),
    source_url: str = Form(default=""),
    pipeline: NeuralGuardPipeline = Depends(get_pipeline),
):
    """Run AI-assisted logo legitimacy analysis using the visual model plus domain checks."""
    if not file.filename:
        raise HTTPException(status_code=400, detail="No image file provided.")

    _, ext = os.path.splitext(file.filename.lower())
    if ext not in {".png", ".jpg", ".jpeg", ".webp", ".bmp"}:
        raise HTTPException(status_code=400, detail="Only PNG, JPG, JPEG, WEBP, or BMP files accepted.")

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded image is empty.")

    try:
        image = Image.open(io.BytesIO(raw_bytes)).convert("RGB")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not parse uploaded image: {exc}") from exc

    try:
        visual_model = await pipeline.ensure_visual_model()
        visual_res = await asyncio.get_running_loop().run_in_executor(
            None,
            visual_model.predict_from_image,
            image,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Visual logo model is unavailable: {exc}",
        ) from exc

    domain_score, domain_reasons, official_match = _analyze_logo_source(source_url, claimed_brand)
    visual_score = float(visual_res.score)
    score = (0.68 * visual_score) + (0.32 * domain_score)

    reasons: list[str] = []
    if visual_res.brand_detected:
        reasons.append(f"Visual model most strongly matched the brand: {visual_res.brand_detected}.")
    if visual_res.logo_spoofed:
        score = max(score, 0.78)
        reasons.append("Visual model detected likely logo spoofing or inconsistent brand patterns.")
    elif visual_res.brand_mismatch:
        score = max(score, 0.62)
        reasons.append("Visual model confidence in the detected brand was weak, which can indicate impersonation.")

    if visual_res.confidence >= 0.8 and visual_score <= 0.3:
        reasons.append("Visual model found the uploaded image visually consistent with a legitimate brand asset.")

    reasons.extend(domain_reasons)

    if official_match is True and visual_score < 0.35:
        score = max(0.0, score - 0.18)
        reasons.append("Source URL matches a known official brand domain.")
    elif official_match is False:
        score = max(score, 0.58)

    score = max(0.0, min(1.0, score))
    prediction = "phishing" if score >= 0.5 else "legitimate"
    summary_label = _logo_summary_label(score, prediction)

    if not reasons:
        reasons.append("No strong spoof indicators were detected.")

    return LogoScanResponse(
        prediction=prediction,
        confidence=round(score, 4),
        reasons=reasons[:8],
        summary_label=summary_label,
        brand_detected=visual_res.brand_detected,
        official_domain_match=official_match,
        visual_confidence=round(float(visual_res.confidence), 4),
    )


@router.post("/scan/batch")
async def scan_batch(
    emails: list[EmailScanRequest],
    pipeline: NeuralGuardPipeline = Depends(get_pipeline),
):
    """Scan up to 50 emails in one request."""
    if len(emails) > 50:
        raise HTTPException(status_code=400, detail="Max 50 emails per batch request")

    tasks = [scan_email(email, pipeline) for email in emails]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    return {"results": results, "total": len(emails)}


# ── Helpers ───────────────────────────────────────────────────────────────────

def _categorize_risk(score: float) -> str:
    if score < 0.3:   return "low"
    if score < 0.6:   return "medium"
    if score < 0.85:  return "high"
    return "critical"


def _analyze_logo_source(source_url: str, claimed_brand: str) -> tuple[float, list[str], Optional[bool]]:
    source = (source_url or "").strip()
    brand = (claimed_brand or "").strip().lower()
    normalized_brand = "".join(ch for ch in brand if ch.isalnum())
    reasons: list[str] = []
    score = 0.0
    official_match: Optional[bool] = None

    if not source:
        return 0.18, ["No source URL supplied, so domain legitimacy could not be verified."], None

    try:
        parsed = urlparse(source if source.startswith(("http://", "https://")) else f"https://{source}")
    except Exception:
        return 0.28, ["Source URL could not be parsed cleanly."], False

    host = (parsed.netloc or parsed.path or "").lower()
    host = host.split("/")[0]
    if host.startswith("www."):
        host = host[4:]
    root = ".".join(host.split(".")[-2:]) if "." in host else host
    host_compact = "".join(ch for ch in host if ch.isalnum())

    if not host:
        return 0.28, ["Source URL did not contain a valid host."], False

    if parsed.scheme and parsed.scheme != "https":
        score += 0.12
        reasons.append(f"Source URL is not HTTPS: {source_url}")

    if any(token in parsed.path.lower() for token in ("login", "verify", "secure", "update", "auth")):
        score += 0.22
        reasons.append(f"Source path looks credential-oriented: {parsed.path}")

    if root.endswith((".xyz", ".top", ".click", ".zip", ".ru", ".tk")):
        score += 0.24
        reasons.append(f"Source domain uses a higher-risk TLD: {root}")

    if host.count(".") >= 3:
        score += 0.12
        reasons.append(f"Source host uses many subdomains: {host}")

    if host.count("-") >= 2:
        score += 0.12
        reasons.append(f"Source host uses multiple hyphens: {host}")

    if normalized_brand:
        if normalized_brand not in host_compact:
            score += 0.3
            reasons.append(f'Claimed brand "{claimed_brand}" does not clearly appear in the source host {host}.')
        elif normalized_brand in host_compact and normalized_brand not in "".join(ch for ch in root if ch.isalnum()):
            score += 0.18
            reasons.append(f'Brand name appears in a subdomain, not the main registered domain: {host}.')

        root_compact = "".join(ch for ch in root.split(".")[0] if ch.isalnum())
        typo_distance = _levenshtein_distance(root_compact, normalized_brand)
        if normalized_brand not in root_compact and 0 < typo_distance <= 2:
            score += 0.32
            reasons.append(f'Registered domain "{root}" is very close to "{claimed_brand}" and may be a typo-squatted imitation.')

        official_domains = OFFICIAL_BRAND_DOMAINS.get(normalized_brand, [])
        if official_domains:
            official_match = any(host == domain or host.endswith(f".{domain}") for domain in official_domains)
            if not official_match:
                score += 0.26
                reasons.append(f"Source host {host} is not in the known official domain list for {claimed_brand}.")

    return max(0.0, min(1.0, score)), reasons, official_match


def _logo_summary_label(score: float, prediction: str) -> str:
    if prediction == "phishing":
        if score >= 0.85:
            return "Highly Suspicious"
        if score >= 0.65:
            return "Likely Fake"
        return "Suspicious"
    if score <= 0.18:
        return "Likely Legitimate"
    return "Needs Review"


def _levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        curr = [i]
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            curr.append(min(
                prev[j] + 1,
                curr[j - 1] + 1,
                prev[j - 1] + cost,
            ))
        prev = curr
    return prev[-1]


@router.post("/scan/simple", response_model=SimpleEmailScanResponse)
async def scan_email_simple(
    request: SimpleEmailScanRequest,
    pipeline: NeuralGuardPipeline = Depends(get_pipeline),
):
    """
    Lightweight text + URL phishing detection endpoint for dashboard usage.
    Uses the loaded transformer model and domain heuristics.
    """
    combined_text = "\n".join(
        part for part in [request.sender, request.subject, request.body] if part
    ).strip()
    if not combined_text and not request.urls:
        raise HTTPException(
            status_code=400,
            detail="Provide at least one of sender, subject, body, or urls.",
        )

    text_prediction = await pipeline.text_model.predict_async(
        {"combined_text": combined_text}
    )

    url_score, url_reasons = _analyze_urls(request.urls, request.sender)
    heuristic_score = _text_heuristic_score(request.subject, request.body)
    combined_score = (
        (0.45 * float(text_prediction.score))
        + (0.30 * url_score)
        + (0.25 * heuristic_score)
    )
    combined_score = max(0.0, min(1.0, combined_score))
    prediction = "phishing" if combined_score >= 0.5 else "legitimate"

    reasons = _build_simple_reasons(
        sender=request.sender,
        subject=request.subject,
        body=request.body,
        urls=request.urls,
        text_score=float(text_prediction.score),
        url_reasons=url_reasons,
        final_prediction=prediction,
    )

    return SimpleEmailScanResponse(
        prediction=prediction,
        confidence=round(combined_score, 4),
        reasons=reasons[:6],
    )


def _analyze_urls(urls: list[str], sender: str = "") -> tuple[float, list[str]]:
    if not urls:
        return 0.0, []

    suspicious_keywords = ("verify", "secure", "login", "update", "account", "confirm")
    risky_tlds = (".xyz", ".top", ".click", ".zip", ".ru", ".tk")
    score = 0.0
    reasons: list[str] = []
    sender_domain = _extract_domain(sender)

    for raw_url in urls[:20]:
        url = str(raw_url or "").strip().lower()
        if not url:
            continue

        parsed = urlparse(url)
        domain = (parsed.netloc or "").lower()
        if domain.startswith("www."):
            domain = domain[4:]

        if any(k in url for k in suspicious_keywords):
            score += 0.15
            reasons.append(f"Suspicious keyword in URL: {raw_url}")
        if domain.endswith(risky_tlds):
            score += 0.24
            reasons.append(f"Risky domain extension detected: {domain}")
        if "@" in url or "%40" in url:
            score += 0.22
            reasons.append(f"URL contains obfuscation pattern: {raw_url}")
        if parsed.scheme != "https":
            score += 0.12
            reasons.append(f"Non-HTTPS link found: {raw_url}")
        if sender_domain and domain and domain != sender_domain and not domain.endswith(f".{sender_domain}"):
            score += 0.2
            reasons.append(
                f"URL domain mismatch: sender domain '{sender_domain}' vs link domain '{domain}'"
            )

    return min(score, 1.0), reasons


def _extract_domain(email_or_host: str) -> str:
    value = (email_or_host or "").strip().lower()
    if not value:
        return ""
    if "@" in value:
        value = value.rsplit("@", 1)[-1]
    if value.startswith("www."):
        value = value[4:]
    return value


def _build_simple_reasons(
    sender: str,
    subject: str,
    body: str,
    urls: list[str],
    text_score: float,
    url_reasons: list[str],
    final_prediction: str,
) -> list[str]:
    reasons: list[str] = []
    full_text = f"{subject}\n{body}".lower()

    urgent_tokens = ("urgent", "immediately", "suspended", "verify", "action required")
    if any(token in full_text for token in urgent_tokens):
        reasons.append("Urgency or account pressure language detected in email text.")

    if sender and any(ch.isdigit() for ch in sender.split("@")[0]):
        reasons.append("Sender name contains unusual numeric pattern.")

    if text_score >= 0.75:
        reasons.append("Transformer model strongly predicts phishing language.")
    elif text_score <= 0.25:
        reasons.append("Transformer model finds language patterns typical of legitimate mail.")

    reasons.extend(url_reasons[:3])

    if urls and not url_reasons:
        reasons.append("URLs detected, but no strong URL risk indicators were found.")

    if not reasons:
        reasons.append(
            "No major phishing indicators detected from text and URL analysis."
            if final_prediction == "legitimate"
            else "Multiple subtle indicators combine into a phishing prediction."
        )
    return reasons


def _text_heuristic_score(subject: str, body: str) -> float:
    text = f"{subject}\n{body}".lower()
    if not text.strip():
        return 0.0
    suspicious = (
        "urgent", "verify", "suspend", "limited", "action required",
        "password", "click here", "confirm", "immediately", "account",
    )
    safe = ("meeting", "schedule", "tomorrow", "regards", "thanks", "agenda")
    risk_hits = sum(1 for token in suspicious if token in text)
    safe_hits = sum(1 for token in safe if token in text)
    score = min(1.0, 0.12 * risk_hits) - min(0.35, 0.08 * safe_hits)
    return max(0.0, score)
