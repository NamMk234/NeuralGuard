# backend/api/routes/stats.py
"""
/stats — User-facing scan analytics and personal dashboard data.
Returns aggregated statistics for the current user's scan history.
"""

from fastapi import APIRouter, Depends, Query
from datetime import datetime, timedelta
from typing import Optional

from ..routes.auth import get_current_user

router = APIRouter()


@router.get("/stats/overview")
async def get_overview(
    days: int = Query(default=7, ge=1, le=90),
    current_user: dict = Depends(get_current_user),
):
    """
    Personal scan statistics overview.
    In production: queries scan_results WHERE user_id = current_user['user_id']
    """
    # TODO: replace with real PostgreSQL queries
    return {
        "period_days":        days,
        "total_scans":        247,
        "phishing_caught":    18,
        "legitimate":         229,
        "false_positive_rate": 0.004,
        "catch_rate":         0.986,
        "avg_latency_ms":     43.2,
        "trending": {
            "phishing_up":   True,
            "pct_change":    12.5,
            "note":          "Phishing attempts increased 12.5% vs previous period",
        },
    }


@router.get("/stats/daily")
async def get_daily_counts(
    days: int = Query(default=14, ge=1, le=90),
    current_user: dict = Depends(get_current_user),
):
    """Daily scan counts for the chart on the dashboard."""
    import random
    random.seed(42)
    today = datetime.utcnow().date()
    data  = []
    for i in range(days, 0, -1):
        date = today - timedelta(days=i)
        total = random.randint(10, 50)
        phish = random.randint(0, max(1, total // 8))
        data.append({
            "date":     date.isoformat(),
            "total":    total,
            "phishing": phish,
            "legitimate": total - phish,
        })
    return {"days": days, "data": data}


@router.get("/stats/top-flags")
async def get_top_flags(
    days: int = Query(default=7, ge=1, le=90),
    limit: int = Query(default=10, ge=1, le=50),
    current_user: dict = Depends(get_current_user),
):
    """Most common detection flags in the period."""
    return {
        "period_days": days,
        "flags": [
            {"flag": "Urgency language detected",             "count": 12, "pct": 66.7},
            {"flag": "Typosquatting domain",                  "count": 8,  "pct": 44.4},
            {"flag": "Suspicious URL (new domain <30 days)",  "count": 7,  "pct": 38.9},
            {"flag": "No DKIM/SPF authentication",            "count": 6,  "pct": 33.3},
            {"flag": "Brand impersonation (visual)",          "count": 5,  "pct": 27.8},
            {"flag": "Credential harvest form detected",      "count": 4,  "pct": 22.2},
            {"flag": "Reply-to domain mismatch",              "count": 3,  "pct": 16.7},
            {"flag": "URL uses IP address",                   "count": 2,  "pct": 11.1},
        ][:limit],
    }


@router.get("/stats/risk-distribution")
async def get_risk_distribution(
    days: int = Query(default=7, ge=1, le=90),
    current_user: dict = Depends(get_current_user),
):
    """Distribution of risk levels in the period."""
    return {
        "period_days": days,
        "distribution": [
            {"risk": "critical", "count": 5,   "pct": 27.8, "color": "#ff3d6b"},
            {"risk": "high",     "count": 6,   "pct": 33.3, "color": "#ff7a1a"},
            {"risk": "medium",   "count": 7,   "pct": 38.9, "color": "#f59e0b"},
            {"risk": "low",      "count": 229, "pct": 92.7, "color": "#00c896"},
        ],
    }


@router.get("/stats/latency")
async def get_latency_percentiles(
    current_user: dict = Depends(get_current_user),
):
    """API latency percentiles over the last 24 hours."""
    return {
        "p50_ms":  38.1,
        "p75_ms":  51.4,
        "p95_ms":  74.3,
        "p99_ms":  98.7,
        "mean_ms": 43.2,
        "samples": 1847,
        "sla_met": True,
        "sla_target_ms": 100,
    }
