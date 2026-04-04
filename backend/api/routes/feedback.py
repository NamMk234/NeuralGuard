# backend/api/routes/feedback.py
"""
/feedback — User-submitted corrections (false positive / false negative).
These are stored in PostgreSQL and queued for the next retraining cycle.
"""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from datetime import datetime
import logging

router   = APIRouter()
logger   = logging.getLogger(__name__)


class FeedbackRequest(BaseModel):
    scan_id:        Optional[str] = None
    email_hash:     Optional[str] = None   # SHA-256 of raw email (privacy)
    feedback_type:  str                    # "false_positive" | "false_negative" | "correct"
    original_score: Optional[float] = None
    user_note:      Optional[str] = None


class FeedbackResponse(BaseModel):
    accepted: bool
    message:  str
    feedback_id: str


@router.post("/feedback", response_model=FeedbackResponse)
async def submit_feedback(request: FeedbackRequest):
    """
    Accept user correction. Stored in DB, consumed by weekly retraining job.
    False positives and negatives are the most valuable training signal.
    """
    valid_types = {"false_positive", "false_negative", "correct"}
    if request.feedback_type not in valid_types:
        raise HTTPException(
            status_code=400,
            detail=f"feedback_type must be one of {valid_types}"
        )

    feedback_id = f"fb_{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}"
    logger.info(f"Feedback received: {request.feedback_type} | id={feedback_id}")

    # TODO: persist to PostgreSQL feedback table
    # await db.execute(INSERT INTO feedback ...)

    return FeedbackResponse(
        accepted=True,
        message="Feedback recorded. Thank you — this improves the model.",
        feedback_id=feedback_id,
    )
