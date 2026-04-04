# backend/api/schemas.py
"""
Centralised Pydantic v2 schemas for all NeuralGuard API models.

Import from here instead of defining inline in routes:
    from backend.api.schemas import ScanRequest, ScanResponse, ...
"""

from pydantic import BaseModel, EmailStr, Field, field_validator
from typing import Optional, List, Dict
from datetime import datetime
from enum import Enum


# ── Enums ─────────────────────────────────────────────────────────────────────

class RiskLevel(str, Enum):
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"

class Verdict(str, Enum):
    PHISHING   = "PHISHING"
    LEGITIMATE = "LEGITIMATE"

class FeedbackType(str, Enum):
    FALSE_POSITIVE = "false_positive"
    FALSE_NEGATIVE = "false_negative"
    CORRECT        = "correct"


# ── Scan ──────────────────────────────────────────────────────────────────────

class ScanRequest(BaseModel):
    raw_email: Optional[str]  = Field(None,  description="Raw MIME email string")
    subject:   Optional[str]  = Field(None,  max_length=1000)
    sender:    Optional[str]  = Field(None,  max_length=500)
    body:      Optional[str]  = Field(None,  max_length=100_000)
    html_body: Optional[str]  = Field(None,  max_length=500_000)
    urls:      List[str]      = Field(default_factory=list, max_length=50)

    @field_validator("urls")
    @classmethod
    def validate_urls(cls, v):
        cleaned = []
        for url in v:
            url = url.strip()
            if url and (url.startswith("http://") or url.startswith("https://")):
                cleaned.append(url[:2048])   # cap URL length
        return cleaned


class ModalityScore(BaseModel):
    score:      float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    latency_ms: float = Field(ge=0.0)


class ScanResponse(BaseModel):
    scan_id:              str
    phishing_probability: float        = Field(ge=0.0, le=1.0)
    risk_level:           RiskLevel
    verdict:              Verdict
    modalities:           Dict[str, ModalityScore]
    top_flags:            List[str]    = Field(default_factory=list)
    model_version:        str
    latency_ms:           float
    timestamp:            datetime     = Field(default_factory=datetime.utcnow)


class BatchScanRequest(BaseModel):
    emails: List[ScanRequest] = Field(max_length=50)

class BatchScanResponse(BaseModel):
    results: List[ScanResponse]
    total:   int
    phishing_count:   int
    legitimate_count: int
    avg_latency_ms:   float


# ── Explain ───────────────────────────────────────────────────────────────────

class ExplainRequest(BaseModel):
    subject:   Optional[str] = None
    sender:    Optional[str] = None
    body:      Optional[str] = None
    html_body: Optional[str] = None
    urls:      List[str]     = Field(default_factory=list)

class WordWeight(BaseModel):
    word:   str
    weight: float

class SHAPFeature(BaseModel):
    feature:    str
    shap_value: float
    direction:  str   # "phishing" | "legitimate"

class ExplainResponse(BaseModel):
    natural_language:      str
    top_flags:             List[str]
    lime_words:            List[WordWeight]
    shap_features:         List[SHAPFeature]
    confidence_breakdown:  Dict[str, float]
    explanation_version:   str = "2.0"


# ── Feedback ──────────────────────────────────────────────────────────────────

class FeedbackRequest(BaseModel):
    scan_id:        Optional[str]          = None
    email_hash:     Optional[str]          = Field(None, max_length=64)
    feedback_type:  FeedbackType
    original_score: Optional[float]        = Field(None, ge=0.0, le=1.0)
    user_note:      Optional[str]          = Field(None, max_length=1000)

class FeedbackResponse(BaseModel):
    accepted:    bool
    message:     str
    feedback_id: str


# ── Auth ──────────────────────────────────────────────────────────────────────

class UserCreate(BaseModel):
    email:    EmailStr
    password: str         = Field(min_length=8, max_length=128)
    name:     Optional[str] = Field(None, max_length=100)

class UserResponse(BaseModel):
    id:    str
    email: str
    name:  Optional[str]
    tier:  str = "free"

class TokenResponse(BaseModel):
    access_token:  str
    refresh_token: str
    token_type:    str = "bearer"
    expires_in:    int

class RefreshRequest(BaseModel):
    refresh_token: str


# ── Admin ─────────────────────────────────────────────────────────────────────

class SystemStats(BaseModel):
    total_scans_today:    int
    phishing_caught_today:int
    false_positive_rate:  float
    avg_latency_p95_ms:   float
    cache_hit_rate:       float
    model_version:        str
    uptime_seconds:       float
    drift_alerts_pending: int

class ModelInfo(BaseModel):
    name:        str
    version:     str
    status:      str   # "loaded" | "loading" | "error"
    device:      str   # "cuda" | "cpu"
    f1_score:    Optional[float]
    loaded_at:   Optional[datetime]

class RetrainRequest(BaseModel):
    reason:        str  = Field(max_length=200)
    min_samples:   int  = Field(default=100, ge=10, le=10000)
    notify_slack:  bool = True

class RetrainResponse(BaseModel):
    triggered: bool
    job_id:    Optional[str]
    message:   str


# ── Health ────────────────────────────────────────────────────────────────────

class HealthResponse(BaseModel):
    status:    str
    service:   str
    version:   str
    timestamp: str

class ModelHealthResponse(BaseModel):
    roberta:   ModelInfo
    clip:      ModelInfo
    urltran:   ModelInfo
    dom_gnn:   ModelInfo
    ensemble:  ModelInfo
    explainer: ModelInfo
