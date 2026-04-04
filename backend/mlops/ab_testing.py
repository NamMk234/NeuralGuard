# backend/mlops/ab_testing.py
"""
A/B Testing & Shadow Mode Deployment for NeuralGuard Models.

Three deployment strategies:
  1. Shadow mode  — new model runs in parallel, results logged but NOT served
  2. Canary       — new model serves X% of traffic, rest goes to production
  3. Full rollout — new model serves 100% of traffic

Shadow mode is the safest way to validate a new model version in production
without risking user-facing changes. Drift monitor compares shadow vs production
scores to detect divergence before promotion.

Usage:
    ab_manager = ABTestManager(
        production_pipeline=prod_pipeline,
        shadow_pipeline=shadow_pipeline,
        strategy=DeploymentStrategy.SHADOW,
    )
    result = await ab_manager.predict(email_data)
"""

import asyncio
import hashlib
import logging
import time
import json
from dataclasses import dataclass
from enum import Enum
from typing import Optional
import random

logger = logging.getLogger(__name__)


# ── Enums ─────────────────────────────────────────────────────────────────────

class DeploymentStrategy(str, Enum):
    PRODUCTION = "production"   # 100% production model
    SHADOW     = "shadow"       # production served, shadow logged silently
    CANARY     = "canary"       # X% shadow, (100-X)% production
    ROLLOUT    = "rollout"      # 100% new model


@dataclass
class ABResult:
    production_score: float
    shadow_score:     Optional[float]
    served_score:     float     # what was actually returned to user
    strategy:         str
    used_shadow:      bool
    divergence:       Optional[float]   # |production - shadow|
    latency_ms:       float


# ── AB Test Manager ───────────────────────────────────────────────────────────

class ABTestManager:
    """
    Manages A/B testing between production and candidate models.

    Shadow mode: both models run in parallel (asyncio.gather), but only
    the production score is returned. Shadow scores are logged for analysis.

    Canary mode: traffic is split deterministically by request hash,
    ensuring the same email always hits the same model bucket.
    """

    def __init__(
        self,
        production_pipeline,
        shadow_pipeline=None,
        strategy: DeploymentStrategy = DeploymentStrategy.PRODUCTION,
        canary_percentage: float = 10.0,
        redis_client=None,
    ):
        self.prod     = production_pipeline
        self.shadow   = shadow_pipeline
        self.strategy = strategy
        self.canary_pct = canary_percentage / 100.0
        self.redis    = redis_client
        self._divergence_log = []

    async def predict(self, email_data: dict, request_id: str = None) -> ABResult:
        """
        Route request to appropriate model(s) based on strategy.
        Always returns the production-safe result.
        """
        start = time.perf_counter()

        if self.strategy == DeploymentStrategy.PRODUCTION or self.shadow is None:
            prod_score = await self._run_pipeline(self.prod, email_data)
            return ABResult(
                production_score=prod_score,
                shadow_score=None,
                served_score=prod_score,
                strategy=self.strategy,
                used_shadow=False,
                divergence=None,
                latency_ms=round((time.perf_counter() - start) * 1000, 2),
            )

        if self.strategy == DeploymentStrategy.ROLLOUT:
            shadow_score = await self._run_pipeline(self.shadow, email_data)
            return ABResult(
                production_score=shadow_score,   # shadow IS the new production
                shadow_score=None,
                served_score=shadow_score,
                strategy=self.strategy,
                used_shadow=True,
                divergence=None,
                latency_ms=round((time.perf_counter() - start) * 1000, 2),
            )

        if self.strategy == DeploymentStrategy.SHADOW:
            # Run both in parallel — shadow result is logged only
            prod_score, shadow_score = await asyncio.gather(
                self._run_pipeline(self.prod, email_data),
                self._run_pipeline(self.shadow, email_data),
            )
            divergence = abs(prod_score - shadow_score)
            await self._log_shadow_result(email_data, prod_score, shadow_score, divergence)

            return ABResult(
                production_score=prod_score,
                shadow_score=shadow_score,
                served_score=prod_score,   # Always serve production
                strategy=self.strategy,
                used_shadow=False,
                divergence=divergence,
                latency_ms=round((time.perf_counter() - start) * 1000, 2),
            )

        if self.strategy == DeploymentStrategy.CANARY:
            use_shadow = self._should_use_shadow(request_id or str(time.time()))

            if use_shadow:
                shadow_score = await self._run_pipeline(self.shadow, email_data)
                prod_score   = shadow_score   # log as prod for consistency
            else:
                prod_score   = await self._run_pipeline(self.prod, email_data)
                shadow_score = None

            return ABResult(
                production_score=prod_score,
                shadow_score=shadow_score,
                served_score=prod_score,
                strategy=self.strategy,
                used_shadow=use_shadow,
                divergence=None,
                latency_ms=round((time.perf_counter() - start) * 1000, 2),
            )

        raise ValueError(f"Unknown strategy: {self.strategy}")

    async def _run_pipeline(self, pipeline, email_data: dict) -> float:
        """Run a full pipeline inference and return the phishing probability."""
        from backend.features.email_parser import EmailParser
        parser = EmailParser()
        features = parser.parse(
            subject=email_data.get("subject"),
            sender=email_data.get("sender"),
            body=email_data.get("body"),
            urls=email_data.get("urls", []),
        )
        text_res, visual_res, url_res, dom_res = await asyncio.gather(
            pipeline.text_model.predict_async(features.text_features),
            pipeline.visual_model.predict_async(features.visual_features),
            pipeline.url_model.predict_async(features.url_features_dict),
            pipeline.dom_model.predict_async(features.dom_features),
        )
        return pipeline.ensemble.fuse(
            roberta=text_res.score,
            clip=visual_res.score,
            urltran=url_res.score,
            dom=dom_res.score,
        )

    def _should_use_shadow(self, request_id: str) -> bool:
        """
        Deterministic traffic split by request ID hash.
        Same request_id always routes to same bucket (consistent user experience).
        """
        hash_val = int(hashlib.md5(request_id.encode()).hexdigest(), 16)
        return (hash_val % 100) < int(self.canary_pct * 100)

    async def _log_shadow_result(
        self,
        email_data: dict,
        prod_score: float,
        shadow_score: float,
        divergence: float,
    ):
        """Log shadow comparison to Redis for MLflow analysis."""
        entry = {
            "timestamp":    time.time(),
            "prod_score":   round(prod_score,   4),
            "shadow_score": round(shadow_score, 4),
            "divergence":   round(divergence,   4),
        }
        self._divergence_log.append(entry)

        if self.redis:
            try:
                await self.redis.lpush("ng:shadow:log", json.dumps(entry))
                await self.redis.ltrim("ng:shadow:log", 0, 9999)   # keep last 10k
            except Exception:
                pass

        if divergence > 0.3:
            logger.warning(
                f"High shadow divergence: prod={prod_score:.3f}, "
                f"shadow={shadow_score:.3f}, diff={divergence:.3f}"
            )

    def divergence_summary(self) -> dict:
        """Statistical summary of production vs shadow divergence."""
        if not self._divergence_log:
            return {"samples": 0}
        import numpy as np
        divs = [e["divergence"] for e in self._divergence_log]
        return {
            "samples":       len(divs),
            "mean":          round(float(np.mean(divs)),   4),
            "p95":           round(float(np.percentile(divs, 95)), 4),
            "max":           round(float(np.max(divs)),    4),
            "high_div_count": sum(1 for d in divs if d > 0.2),
        }

    def recommend_action(self) -> str:
        """Based on divergence stats, recommend whether to promote or rollback."""
        summary = self.divergence_summary()
        if summary.get("samples", 0) < 100:
            return "INSUFFICIENT_DATA"
        if summary.get("p95", 1.0) < 0.1 and summary.get("high_div_count", 99) == 0:
            return "PROMOTE"
        if summary.get("p95", 0) > 0.3 or summary.get("high_div_count", 0) > 10:
            return "ROLLBACK"
        return "CONTINUE_MONITORING"
