# backend/api/main.py
"""
NeuralGuard FastAPI Backend — Main Application
"""

from fastapi import FastAPI, HTTPException, Depends, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from contextlib import asynccontextmanager
import asyncio
import logging
import time
from pathlib import Path

from dotenv import load_dotenv

from .routes import scan, explain, feedback, health, auth, admin, stats, payments
from .dependencies import get_pipeline
from .middleware import (
    RequestLoggingMiddleware,
    RateLimitMiddleware,
    TimingMiddleware,
    SecurityHeadersMiddleware,
)
from ..models.pipeline import NeuralGuardPipeline
from .database import create_tables

logger = logging.getLogger("neuralguard")

# Load environment variables from project .env when present.
# This keeps local dev behavior consistent (e.g. NEURALGUARD_MOCK_MODE=True).
load_dotenv(dotenv_path=Path(__file__).resolve().parents[2] / ".env", override=False)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Load models on startup, clean up on shutdown."""
    logger.info("🛡️  NeuralGuard starting up — loading models...")
    app.state.pipeline = NeuralGuardPipeline()
    await app.state.pipeline.initialize()
    logger.info("✅  All models loaded. Ready to scan.")
    yield
    logger.info("🔴  Shutting down NeuralGuard...")
    await app.state.pipeline.cleanup()


app = FastAPI(
    title="NeuralGuard API",
    description="Multimodal AI Phishing Detection System",
    version="2.3.1",
    lifespan=lifespan,
)

# ── Middleware ────────────────────────────────────────────────────────────────
app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(TimingMiddleware)
app.add_middleware(RequestLoggingMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:3001", "http://127.0.0.1:3000", "http://127.0.0.1:3001", "chrome-extension://*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Routers ───────────────────────────────────────────────────────────────────
from .websocket import router as ws_router

app.include_router(health.router,   prefix="/v1", tags=["Health"])
app.include_router(auth.router,     prefix="/v1", tags=["Auth"])
app.include_router(scan.router,     prefix="/v1", tags=["Scanning"])
app.include_router(explain.router,  prefix="/v1", tags=["Explainability"])
app.include_router(feedback.router, prefix="/v1", tags=["Feedback"])
app.include_router(stats.router,    prefix="/v1", tags=["Statistics"])
app.include_router(admin.router,    prefix="/v1", tags=["Admin"])
app.include_router(payments.router, prefix="/v1", tags=["Payments"])
app.include_router(ws_router,                     tags=["WebSocket"])
