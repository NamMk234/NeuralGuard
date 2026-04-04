# tests/test_database.py
"""
Tests for SQLAlchemy database models and schema.
Uses SQLite in-memory for fast, dependency-free testing.
"""

import pytest
import pytest_asyncio
import asyncio
from datetime import datetime
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession

from backend.api.database import Base, ScanResult, Feedback, ModelVersion, DriftLog


# ── Test DB setup ─────────────────────────────────────────────────────────────

TEST_DB_URL = "sqlite+aiosqlite:///:memory:"

@pytest_asyncio.fixture
async def db_session():
    """Create in-memory SQLite session for testing."""
    engine = create_async_engine(TEST_DB_URL, echo=False)

    # Create all tables
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with SessionLocal() as session:
        yield session
        await session.rollback()

    await engine.dispose()


# ── ScanResult Tests ──────────────────────────────────────────────────────────

class TestScanResultModel:

    @pytest.mark.asyncio
    async def test_create_scan_result(self, db_session):
        scan = ScanResult(
            id="test_scan_001",
            timestamp=datetime.utcnow(),
            sender="fake@phish.xyz",
            phishing_probability=0.97,
            risk_level="critical",
            verdict="PHISHING",
            score_roberta=0.95,
            score_clip=0.90,
            score_urltran=0.93,
            score_dom=0.85,
            top_flags=["Typosquatting detected", "Urgency language"],
            latency_ms=43.2,
            model_version="v2.3.1",
            feature_vector=[0.1] * 42,
        )
        db_session.add(scan)
        await db_session.commit()
        await db_session.refresh(scan)

        assert scan.id == "test_scan_001"
        assert scan.verdict == "PHISHING"
        assert scan.phishing_probability == 0.97

    @pytest.mark.asyncio
    async def test_to_dict_method(self, db_session):
        scan = ScanResult(
            id="test_scan_002",
            timestamp=datetime.utcnow(),
            phishing_probability=0.03,
            risk_level="low",
            verdict="LEGITIMATE",
        )
        db_session.add(scan)
        await db_session.commit()

        d = scan.to_dict()
        assert d["id"]      == "test_scan_002"
        assert d["verdict"] == "LEGITIMATE"
        assert "timestamp"  in d

    @pytest.mark.asyncio
    async def test_scan_result_null_fields_ok(self, db_session):
        """Required fields: id, phishing_probability, risk_level, verdict."""
        scan = ScanResult(
            id="minimal_scan",
            timestamp=datetime.utcnow(),
            phishing_probability=0.5,
            risk_level="medium",
            verdict="PHISHING",
        )
        db_session.add(scan)
        await db_session.commit()  # Should not raise

    @pytest.mark.asyncio
    async def test_multiple_scans(self, db_session):
        from sqlalchemy import select
        for i in range(5):
            scan = ScanResult(
                id=f"batch_scan_{i:03d}",
                timestamp=datetime.utcnow(),
                phishing_probability=float(i) / 5,
                risk_level="low",
                verdict="LEGITIMATE" if i < 3 else "PHISHING",
            )
            db_session.add(scan)
        await db_session.commit()

        result = await db_session.execute(select(ScanResult))
        scans  = result.scalars().all()
        assert len(scans) == 5


# ── Feedback Tests ────────────────────────────────────────────────────────────

class TestFeedbackModel:

    @pytest.mark.asyncio
    async def test_create_feedback(self, db_session):
        fb = Feedback(
            id="fb_001",
            timestamp=datetime.utcnow(),
            feedback_type="false_positive",
            original_score=0.87,
            user_note="This is our company newsletter",
            processed=False,
        )
        db_session.add(fb)
        await db_session.commit()
        await db_session.refresh(fb)

        assert fb.feedback_type == "false_positive"
        assert fb.processed     is False

    @pytest.mark.asyncio
    async def test_mark_feedback_processed(self, db_session):
        fb = Feedback(
            id="fb_002",
            timestamp=datetime.utcnow(),
            feedback_type="false_negative",
            processed=False,
        )
        db_session.add(fb)
        await db_session.commit()

        fb.processed = True
        await db_session.commit()
        await db_session.refresh(fb)

        assert fb.processed is True

    @pytest.mark.asyncio
    async def test_feedback_types(self, db_session):
        """All three feedback types should be storable."""
        for i, fb_type in enumerate(["false_positive", "false_negative", "correct"]):
            fb = Feedback(
                id=f"fb_type_{i}",
                timestamp=datetime.utcnow(),
                feedback_type=fb_type,
            )
            db_session.add(fb)
        await db_session.commit()  # Should not raise


# ── ModelVersion Tests ────────────────────────────────────────────────────────

class TestModelVersionModel:

    @pytest.mark.asyncio
    async def test_create_model_version(self, db_session):
        mv = ModelVersion(
            version="v2.3.1",
            deployed_at=datetime.utcnow(),
            is_active=True,
            f1_score=0.974,
            auc_roc=0.998,
            false_pos_rate=0.002,
            notes="Initial production deployment",
        )
        db_session.add(mv)
        await db_session.commit()
        await db_session.refresh(mv)

        assert mv.version   == "v2.3.1"
        assert mv.is_active is True
        assert mv.f1_score  == 0.974

    @pytest.mark.asyncio
    async def test_only_one_active_version(self, db_session):
        """Production setup: only one model version should be active."""
        from sqlalchemy import select, update

        # Create two versions
        for ver, active in [("v2.2.0", False), ("v2.3.1", True)]:
            db_session.add(ModelVersion(
                version=ver, deployed_at=datetime.utcnow(), is_active=active
            ))
        await db_session.commit()

        result  = await db_session.execute(
            select(ModelVersion).where(ModelVersion.is_active == True)
        )
        actives = result.scalars().all()
        assert len(actives) == 1
        assert actives[0].version == "v2.3.1"


# ── DriftLog Tests ────────────────────────────────────────────────────────────

class TestDriftLogModel:

    @pytest.mark.asyncio
    async def test_create_drift_log(self, db_session):
        log = DriftLog(
            timestamp=datetime.utcnow(),
            drift_detected=True,
            drift_score=0.35,
            drifted_features=["urgency_score", "url_entropy"],
            window_size=1000,
            action_taken="retraining_triggered",
        )
        db_session.add(log)
        await db_session.commit()
        await db_session.refresh(log)

        assert log.drift_detected    is True
        assert log.drift_score       == 0.35
        assert log.action_taken      == "retraining_triggered"
        assert "urgency_score"       in log.drifted_features

    @pytest.mark.asyncio
    async def test_no_drift_log(self, db_session):
        log = DriftLog(
            timestamp=datetime.utcnow(),
            drift_detected=False,
            drift_score=0.05,
            window_size=1000,
            action_taken="none",
        )
        db_session.add(log)
        await db_session.commit()

        assert log.drift_detected is False
