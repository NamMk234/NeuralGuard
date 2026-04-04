# backend/models/pipeline.py
"""
NeuralGuardPipeline — Top-level orchestrator.
Loads all models on startup and exposes them as a single object.

Model inventory:
  - text_model      : RoBERTaPhishingModel (primary text encoder)
  - distilbert      : DistilBertPhishingModel (ensemble diversity)
  - visual_model    : VisualPhishingDetector (CLIP + EfficientNet)
  - url_model       : URLAnalyzer (URLTran + heuristics)
  - dom_model       : DOMAnalyzer (GNN + heuristics)
  - adversarial     : AdversarialDetector (AI-generated phishing)
  - ensemble        : NeuralGuardEnsemble (soft-voting fusion)
  - explainer       : NeuralGuardExplainer (SHAP + LIME + Grad-CAM)
  - feature_store   : FeatureStore (Redis cache)
  - monitor         : DriftMonitor (Evidently + MLflow)
"""

import logging
import os
import time
import asyncio
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class FallbackTextPrediction:
    score: float
    confidence: float
    latency_ms: float


class FallbackTextModel:
    """Small local heuristic used when the transformer cannot load."""

    async def predict_async(self, text_features: dict):
        start = time.perf_counter()
        text = (text_features or {}).get("combined_text", "").lower()
        suspicious = (
            "urgent", "verify", "suspend", "limited", "action required",
            "password", "click here", "confirm", "immediately", "account",
        )
        safe = ("meeting", "schedule", "tomorrow", "regards", "thanks", "agenda")
        risk_hits = sum(1 for token in suspicious if token in text)
        safe_hits = sum(1 for token in safe if token in text)
        score = min(1.0, 0.12 * risk_hits) - min(0.35, 0.08 * safe_hits)
        score = max(0.0, score)
        latency_ms = (time.perf_counter() - start) * 1000
        return FallbackTextPrediction(
            score=score,
            confidence=max(score, 1 - score),
            latency_ms=round(latency_ms, 2),
        )


class NeuralGuardPipeline:
    """
    Holds all loaded models and orchestrates inference.
    Instantiated once at app startup via lifespan context.
    """

    version = "2.3.1"

    def __init__(self):
        self.text_model    = None
        self.distilbert    = None
        self.visual_model  = None
        self.url_model     = None
        self.dom_model     = None
        self.adversarial   = None
        self.ensemble      = None
        self.explainer     = None
        self.feature_store = None
        self.monitor       = None
        self.redis         = None
        self._ready        = False
        self._load_times   = {}
        self.text_model_name = "deberta-v3"
        self.runtime_mode = "real"

    async def initialize(self):
        """Load all models and services. Called once at FastAPI startup."""
        # ── Redis ─────────────────────────────────────────────────────────────
        try:
            import aioredis
            self.redis = await aioredis.from_url(
                os.getenv("REDIS_URL", "redis://localhost:6379/0"),
                decode_responses=True,
            )
            logger.info("Redis connected.")
        except Exception as e:
            logger.warning(f"Redis unavailable — caching disabled: {e}")
            self.redis = None

        # ── Feature Store ─────────────────────────────────────────────────────
        from ..mlops.feature_store import FeatureStore
        self.feature_store = FeatureStore(redis_client=self.redis)

        # ── Text Transformer (DeBERTa) ─────────────────────────────────────────
        t = time.perf_counter()
        logger.info("Loading DeBERTa text model...")
        try:
            from .deberta_model import DebertaPhishingModel

            # Prefer an explicit DeBERTa/text checkpoint path, but keep backwards compatibility.
            path = (
                os.getenv("TEXT_MODEL_PATH")
                or os.getenv("DEBERTA_MODEL_PATH")
                or os.getenv("ROBERTA_MODEL_PATH")
            )

            def _load_text_model():
                return DebertaPhishingModel(
                    model_path=path if path and os.path.exists(path) else None
                )

            self.text_model = await asyncio.wait_for(
                asyncio.get_running_loop().run_in_executor(None, _load_text_model),
                timeout=60,
            )
            self._load_times["roberta"] = round((time.perf_counter() - t) * 1000)
        except Exception as exc:
            logger.warning(f"Text transformer unavailable, falling back to heuristic model: {exc}")
            self.text_model = FallbackTextModel()
            self.text_model_name = "local-heuristic-fallback"
            self.runtime_mode = "degraded"
            self._load_times["roberta"] = round((time.perf_counter() - t) * 1000)

        # ── Ensemble ──────────────────────────────────────────────────────────
        from .ensemble_model import NeuralGuardEnsemble
        self.ensemble = NeuralGuardEnsemble()

        # Optional heavyweight components can be added later without blocking startup.
        self.distilbert = None
        self.visual_model = None
        self.url_model = None
        self.dom_model = None
        self.adversarial = None
        self.explainer = None
        self.monitor = None

        self._ready = True
        logger.info(f"NeuralGuardPipeline ready. Load times: {self._load_times}")

    async def cleanup(self):
        """Release GPU memory and close connections on shutdown."""
        try:
            import torch
            if torch.cuda.is_available():
                torch.cuda.empty_cache()
        except Exception:
            pass
        if self.redis:
            await self.redis.close()
        self._ready = False

    async def ensure_visual_model(self):
        """Load the visual model lazily on first use."""
        if self.visual_model is not None:
            return self.visual_model

        t = time.perf_counter()
        logger.info("Loading visual phishing model on demand...")

        def _load():
            from .visual_model import VisualPhishingDetector
            return VisualPhishingDetector()

        self.visual_model = await asyncio.get_running_loop().run_in_executor(None, _load)
        self._load_times["clip"] = round((time.perf_counter() - t) * 1000)
        logger.info("Visual phishing model loaded.")
        return self.visual_model

    def health(self) -> dict:
        """Return health status of all loaded components."""
        cuda = self._is_cuda()
        device = "cuda" if cuda else "cpu"
        return {
            "runtime": {
                "ready": self._ready,
                "mode": self.runtime_mode,
                "text_model_name": self.text_model_name,
                "version": self.version,
            },
            "roberta":    {"status": "loaded" if self.text_model   else "not_loaded", "device": device},
            "distilbert": {"status": "loaded" if self.distilbert   else "not_loaded", "device": device},
            "clip":       {"status": "loaded" if self.visual_model else "lazy_available", "device": device},
            "urltran":    {"status": "loaded" if self.url_model    else "not_loaded", "device": device},
            "dom_gnn":    {"status": "loaded" if self.dom_model    else "not_loaded"},
            "adversarial":{"status": "loaded" if self.adversarial  else "not_loaded"},
            "ensemble":   {"status": "loaded" if self.ensemble     else "not_loaded"},
            "explainer":  {"status": "loaded" if self.explainer    else "not_loaded"},
            "redis":      {"status": "connected" if self.redis     else "unavailable"},
        }

    @staticmethod
    def _is_cuda() -> bool:
        try:
            import torch
            return torch.cuda.is_available()
        except Exception:
            return False
