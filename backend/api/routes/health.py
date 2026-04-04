# backend/api/routes/health.py
from fastapi import APIRouter, Depends
from datetime import datetime
from ..dependencies import get_pipeline

router = APIRouter()


@router.get("/health")
async def health():
    return {
        "status":    "ok",
        "service":   "NeuralGuard API",
        "version":   "2.3.1",
        "mode":      "real",
        "timestamp": datetime.utcnow().isoformat(),
    }


@router.get("/health/models")
async def model_health(pipeline=Depends(get_pipeline)):
    """Return detailed status of all loaded models."""
    return pipeline.health()
