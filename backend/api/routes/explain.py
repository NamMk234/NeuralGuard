# backend/api/routes/explain.py
"""
/explain — On-demand SHAP/LIME explanation for a scan result.
Returns full technical + human-readable explanation.
"""

from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional
import numpy as np

from ..dependencies import get_pipeline

router = APIRouter()


class ExplainRequest(BaseModel):
    subject:     Optional[str] = None
    sender:      Optional[str] = None
    body:        Optional[str] = None
    html_body:   Optional[str] = None
    urls:        Optional[list[str]] = []


class WordWeight(BaseModel):
    word:   str
    weight: float


class ExplainResponse(BaseModel):
    natural_language:   str
    top_flags:          list[str]
    lime_words:         list[WordWeight]
    shap_features:      list[dict]
    confidence_breakdown: dict


@router.post("/explain", response_model=ExplainResponse)
async def explain_prediction(
    request: ExplainRequest,
    pipeline=Depends(get_pipeline),
):
    """
    Run full SHAP + LIME explanation on an email.
    Slower than /scan — intended for the dashboard 'Why?' deep-dive.
    """
    from ...features.email_parser import EmailParser
    parser   = EmailParser()
    features = parser.parse(
        subject=request.subject,
        sender=request.sender,
        body=request.body,
        html_body=request.html_body,
        urls=request.urls,
    )

    feat_vec = np.array(features.feature_vector, dtype=np.float32)

    explanation = pipeline.explainer.explain(
        text=features.combined_text,
        features_vec=feat_vec,
        url_flags=[],
        visual_mismatch=False,
        final_score=0.5,   # placeholder — re-run scan for accurate score
    )

    lime_words = []
    if explanation.lime:
        lime_words = [
            WordWeight(word=w, weight=round(float(s), 4))
            for w, s in explanation.lime.word_weights[:15]
        ]

    shap_features = []
    if explanation.shap:
        shap_features = [
            {"feature": name, "shap_value": round(float(val), 4)}
            for name, val in explanation.shap.top_positive[:10]
        ]

    return ExplainResponse(
        natural_language=explanation.natural_language,
        top_flags=explanation.top_flags,
        lime_words=lime_words,
        shap_features=shap_features,
        confidence_breakdown=explanation.confidence_breakdown,
    )
