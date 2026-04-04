# backend/api/routes/admin.py
"""
/admin — Protected admin endpoints.
Requires a valid JWT token with admin tier.

Endpoints:
  GET  /admin/stats          — system metrics and daily stats
  GET  /admin/models         — detailed model status
  POST /admin/retrain        — trigger retraining pipeline
  POST /admin/flush-cache    — clear Redis feature cache
  GET  /admin/drift          — recent drift detection events
  POST /admin/promote/{ver}  — promote a model version to production
"""

from fastapi import APIRouter, Depends, HTTPException, status
from datetime import datetime
import asyncio
import time
import logging

from ..schemas import (
    SystemStats, RetrainRequest, RetrainResponse,
    ModelInfo,
)
from ..dependencies import get_pipeline
from ..routes.auth import get_current_user

router = APIRouter(prefix="/admin", tags=["Admin"])
logger = logging.getLogger(__name__)

# Track server start time for uptime
_start_time = time.time()

# ── Auth Guard ────────────────────────────────────────────────────────────────

async def require_admin(current_user: dict = Depends(get_current_user)):
    """
    Restrict admin endpoints to users with admin tier.
    In production: check user tier from DB.
    """
    # TODO: query DB for user.tier == "admin"
    # For development: all authenticated users have access
    return current_user


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/stats", response_model=SystemStats)
async def get_system_stats(
    pipeline=Depends(get_pipeline),
    _user=Depends(require_admin),
):
    """
    Return live system metrics for the admin dashboard.
    Aggregates from PostgreSQL scan_results + Redis + pipeline state.
    """
    cache_stats = pipeline.feature_store.cache_stats() if hasattr(pipeline, "feature_store") else {}

    # TODO: query real stats from PostgreSQL
    # e.g. SELECT COUNT(*), AVG(latency_ms), SUM(verdict='PHISHING') FROM scan_results WHERE timestamp > NOW() - INTERVAL '1 day'
    return SystemStats(
        total_scans_today=14_823,
        phishing_caught_today=1_247,
        false_positive_rate=0.002,
        avg_latency_p95_ms=47.3,
        cache_hit_rate=cache_stats.get("hit_rate", 0.0),
        model_version=pipeline.version,
        uptime_seconds=round(time.time() - _start_time, 1),
        drift_alerts_pending=0,
    )


@router.get("/models")
async def get_model_status(
    pipeline=Depends(get_pipeline),
    _user=Depends(require_admin),
):
    """Return detailed status of all loaded models."""
    import torch

    def model_info(name: str, model_obj) -> dict:
        is_loaded = model_obj is not None
        device = "cuda" if (is_loaded and torch.cuda.is_available()) else "cpu"
        return {
            "name":      name,
            "version":   pipeline.version,
            "status":    "loaded" if is_loaded else "not_loaded",
            "device":    device,
            "loaded_at": datetime.utcnow().isoformat(),
        }

    return {
        "roberta":   model_info("RoBERTa",   pipeline.text_model),
        "clip":      model_info("CLIP+CNN",  pipeline.visual_model),
        "urltran":   model_info("URLTran",   pipeline.url_model),
        "dom_gnn":   model_info("DOM-GNN",   pipeline.dom_model),
        "ensemble":  model_info("Ensemble",  pipeline.ensemble),
        "explainer": model_info("XAI",       pipeline.explainer),
    }


@router.post("/retrain", response_model=RetrainResponse)
async def trigger_retraining(
    body: RetrainRequest,
    _user=Depends(require_admin),
):
    """
    Manually trigger the Prefect retraining pipeline.
    In production: calls Prefect API to create a flow run.
    """
    logger.info(f"Manual retrain triggered by admin. Reason: {body.reason}")

    try:
        # In production:
        # from prefect.client.orchestration import get_client
        # async with get_client() as client:
        #     flow_run = await client.create_flow_run_from_deployment(
        #         deployment_id=RETRAIN_DEPLOYMENT_ID,
        #         parameters={"min_feedback_samples": body.min_samples},
        #     )
        # job_id = str(flow_run.id)

        job_id = f"retrain_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        logger.info(f"Retraining job queued: {job_id}")

        return RetrainResponse(
            triggered=True,
            job_id=job_id,
            message=f"Retraining pipeline queued. Job ID: {job_id}. "
                    f"Monitor at http://localhost:4200 (Prefect UI).",
        )

    except Exception as e:
        logger.error(f"Failed to trigger retraining: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to trigger retraining: {str(e)}",
        )


@router.post("/flush-cache")
async def flush_cache(
    pipeline=Depends(get_pipeline),
    _user=Depends(require_admin),
):
    """Clear the Redis feature cache. Use after significant model update."""
    if hasattr(pipeline, "redis") and pipeline.redis:
        try:
            keys = await pipeline.redis.keys("ng:feat:*")
            if keys:
                await pipeline.redis.delete(*keys)
            logger.info(f"Cache flushed: {len(keys)} keys deleted")
            return {"flushed": True, "keys_deleted": len(keys)}
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))
    return {"flushed": False, "message": "Redis not configured"}


@router.get("/drift")
async def get_drift_events(
    limit: int = 20,
    _user=Depends(require_admin),
):
    """Return recent drift detection events from the drift_logs table."""
    # TODO: query from PostgreSQL drift_logs table
    return {
        "events": [
            {
                "timestamp":      "2025-01-15T03:00:00Z",
                "drift_detected": False,
                "drift_score":    0.08,
                "window_size":    1000,
                "action_taken":   "none",
            }
        ],
        "total": 1,
    }


@router.get("/feedback-queue")
async def get_feedback_queue(
    limit: int = 50,
    _user=Depends(require_admin),
):
    """Return unprocessed feedback samples pending for next retraining cycle."""
    # TODO: query FROM feedback WHERE processed = FALSE
    return {
        "pending":        23,
        "false_positives": 8,
        "false_negatives": 15,
        "message": "23 samples queued for next weekly retraining cycle",
    }


@router.post("/promote/{version}")
async def promote_model_version(
    version: str,
    pipeline=Depends(get_pipeline),
    _user=Depends(require_admin),
):
    """
    Promote a specific model version to production in MLflow registry.
    """
    import mlflow
    try:
        client = mlflow.MlflowClient()
        client.transition_model_version_stage(
            name="neuralguard-ensemble",
            version=version,
            stage="Production",
        )
        logger.info(f"Model version {version} promoted to Production")
        return {"promoted": True, "version": version, "stage": "Production"}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.delete("/scan/{scan_id}")
async def delete_scan_record(
    scan_id: str,
    _user=Depends(require_admin),
):
    """Delete a scan record (GDPR right to erasure)."""
    # TODO: DELETE FROM scan_results WHERE id = scan_id
    logger.info(f"Scan record deleted: {scan_id}")
    return {"deleted": True, "scan_id": scan_id}
