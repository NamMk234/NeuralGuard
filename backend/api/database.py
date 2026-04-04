# backend/api/database.py
"""
Database models and async session management.
Uses SQLAlchemy 2.0 async with asyncpg driver.

Tables:
  - scan_results   : every email scan with scores and flags
  - feedback       : user-submitted corrections (FP/FN)
  - mpesa_transactions : STK push requests and callback outcomes
  - model_versions : deployed model registry mirror
  - drift_logs     : drift detection events
"""

from datetime import datetime
from typing import Optional, AsyncGenerator
import os
import json

from sqlalchemy import (
    Column, String, Float, Boolean, Integer,
    DateTime, Text, JSON, Index, ForeignKey
)
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.ext.asyncio import (
    AsyncSession, AsyncEngine,
    create_async_engine, async_sessionmaker
)

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+asyncpg://postgres:password@localhost:5432/neuralguard"
)

# ── Engine & Session ──────────────────────────────────────────────────────────

engine_kwargs = {"echo": False}
if not DATABASE_URL.startswith("sqlite"):
    engine_kwargs.update({"pool_size": 10, "max_overflow": 20})

engine: AsyncEngine = create_async_engine(DATABASE_URL, **engine_kwargs)

AsyncSessionLocal = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency: yields an async DB session."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


# ── Base ──────────────────────────────────────────────────────────────────────

class Base(DeclarativeBase):
    pass


# ── Models ────────────────────────────────────────────────────────────────────

class ScanResult(Base):
    """
    Stores every email scan request and its verdict.
    Used for drift monitoring, feedback correlation, and audit trail.
    """
    __tablename__ = "scan_results"

    id                   = Column(String(64),  primary_key=True)   # UUID
    timestamp            = Column(DateTime,    default=datetime.utcnow, index=True)
    sender               = Column(String(512), nullable=True)
    subject_hash         = Column(String(64),  nullable=True)       # SHA-256, privacy
    phishing_probability = Column(Float,       nullable=False)
    risk_level           = Column(String(16),  nullable=False)
    verdict              = Column(String(16),  nullable=False)      # PHISHING|LEGITIMATE

    # Per-modality scores
    score_roberta        = Column(Float, nullable=True)
    score_clip           = Column(Float, nullable=True)
    score_urltran        = Column(Float, nullable=True)
    score_dom            = Column(Float, nullable=True)

    top_flags            = Column(JSON,  nullable=True)             # list[str]
    latency_ms           = Column(Float, nullable=True)
    model_version        = Column(String(16), nullable=True)

    # Feature vector (42 dims) stored as JSON for drift monitoring
    feature_vector       = Column(JSON, nullable=True)

    __table_args__ = (
        Index("ix_scan_timestamp", "timestamp"),
        Index("ix_scan_risk",      "risk_level"),
        Index("ix_scan_verdict",   "verdict"),
    )

    def to_dict(self) -> dict:
        return {
            "id":                   self.id,
            "timestamp":            self.timestamp.isoformat(),
            "phishing_probability": self.phishing_probability,
            "risk_level":           self.risk_level,
            "verdict":              self.verdict,
            "latency_ms":           self.latency_ms,
        }


class Feedback(Base):
    """
    User-submitted label corrections.
    false_positive : model said phishing, user says legitimate
    false_negative : model said legitimate, user says phishing
    """
    __tablename__ = "feedback"

    id              = Column(String(64),  primary_key=True)
    timestamp       = Column(DateTime,    default=datetime.utcnow, index=True)
    scan_id         = Column(String(64),  ForeignKey("scan_results.id"), nullable=True)
    feedback_type   = Column(String(32),  nullable=False)   # false_positive|false_negative|correct
    original_score  = Column(Float,       nullable=True)
    user_note       = Column(Text,        nullable=True)
    email_hash      = Column(String(64),  nullable=True)
    processed       = Column(Boolean,     default=False)    # consumed by retraining job

    __table_args__ = (
        Index("ix_feedback_type",      "feedback_type"),
        Index("ix_feedback_processed", "processed"),
    )


class MpesaTransaction(Base):
    """Stores M-Pesa STK push lifecycle for audit and billing UI."""
    __tablename__ = "mpesa_transactions"

    id = Column(String(64), primary_key=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow)
    phone_number = Column(String(20), nullable=False)
    amount = Column(Integer, nullable=False)
    account_reference = Column(String(30), nullable=False)
    description = Column(String(120), nullable=True)
    status = Column(String(24), nullable=False, default="initiated")  # initiated|success|failed
    result_code = Column(Integer, nullable=True)
    result_desc = Column(String(255), nullable=True)
    merchant_request_id = Column(String(120), nullable=True, index=True)
    checkout_request_id = Column(String(120), nullable=True, unique=True, index=True)
    mpesa_receipt_number = Column(String(120), nullable=True)
    callback_payload = Column(JSON, nullable=True)


class ModelVersion(Base):
    """Mirrors MLflow model registry. Tracks active deployment."""
    __tablename__ = "model_versions"

    id            = Column(Integer,    primary_key=True, autoincrement=True)
    version       = Column(String(16), nullable=False, unique=True)
    deployed_at   = Column(DateTime,   default=datetime.utcnow)
    is_active     = Column(Boolean,    default=False)
    f1_score      = Column(Float,      nullable=True)
    auc_roc       = Column(Float,      nullable=True)
    false_pos_rate= Column(Float,      nullable=True)
    notes         = Column(Text,       nullable=True)


class DriftLog(Base):
    """Records each drift detection event."""
    __tablename__ = "drift_logs"

    id               = Column(Integer, primary_key=True, autoincrement=True)
    timestamp        = Column(DateTime, default=datetime.utcnow, index=True)
    drift_detected   = Column(Boolean,  nullable=False)
    drift_score      = Column(Float,    nullable=True)
    drifted_features = Column(JSON,     nullable=True)
    window_size      = Column(Integer,  nullable=True)
    action_taken     = Column(String(64), nullable=True)   # "retraining_triggered" | "none"


# ── Create All Tables ─────────────────────────────────────────────────────────

async def create_tables():
    """Run once at startup to create tables if they don't exist."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
