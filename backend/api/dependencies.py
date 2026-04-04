# backend/api/dependencies.py
"""
FastAPI dependency injection.
Provides a singleton NeuralGuardPipeline to all route handlers.
"""

from fastapi import Request


def get_pipeline(request: Request):
    """
    Returns the pre-loaded pipeline from app state.
    Injected via Depends(get_pipeline) in route handlers.
    """
    pipeline = getattr(request.app.state, "pipeline", None)
    if pipeline is None:
        raise RuntimeError("Pipeline not initialised. Check app lifespan startup.")
    return pipeline
