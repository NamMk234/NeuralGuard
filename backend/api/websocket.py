# backend/api/websocket.py
"""
WebSocket endpoint for real-time phishing scan streaming.

Clients connect to /ws/scan and send email JSON payloads.
The server streams back partial results as each modality completes,
giving a live "scanning..." experience in the dashboard.

Message protocol:
  Client → Server:  { "action": "scan", "data": { subject, sender, body, urls } }
  Server → Client:  { "stage": "roberta|clip|urltran|dom|ensemble|done", "score": float, ... }
  Server → Client:  { "stage": "error", "message": str }

Also supports:
  Client → Server:  { "action": "ping" }
  Server → Client:  { "stage": "pong", "timestamp": iso }
"""

import asyncio
import json
import logging
import time
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Depends
from fastapi.websockets import WebSocketState

from .dependencies import get_pipeline

router = APIRouter()
logger = logging.getLogger(__name__)


# ── Connection Manager ────────────────────────────────────────────────────────

class ConnectionManager:
    """
    Manages active WebSocket connections.
    Supports broadcasting to all connected clients (e.g. for threat alerts).
    """

    def __init__(self):
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)
        logger.info(f"WebSocket connected. Active connections: {len(self.active)}")

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)
        logger.info(f"WebSocket disconnected. Active connections: {len(self.active)}")

    async def send(self, ws: WebSocket, data: dict):
        """Send JSON to a specific client, handling closed connections gracefully."""
        try:
            if ws.client_state == WebSocketState.CONNECTED:
                await ws.send_json(data)
        except Exception as e:
            logger.warning(f"WebSocket send error: {e}")

    async def broadcast(self, data: dict):
        """Broadcast to all connected clients (used for threat intelligence alerts)."""
        disconnected = []
        for ws in self.active:
            try:
                await ws.send_json(data)
            except Exception:
                disconnected.append(ws)
        for ws in disconnected:
            self.disconnect(ws)


manager = ConnectionManager()


# ── Main WebSocket Endpoint ───────────────────────────────────────────────────

@router.websocket("/ws/scan")
async def websocket_scan(websocket: WebSocket):
    """
    Real-time phishing scan with streaming modality results.

    Connect and send:
        { "action": "scan", "data": { "subject": "...", "body": "...", "urls": [...] } }

    Receive stream of stage updates:
        { "stage": "started",  "timestamp": "..." }
        { "stage": "roberta",  "score": 0.95, "latency_ms": 38.2 }
        { "stage": "urltran",  "score": 0.93, "latency_ms": 8.1  }
        { "stage": "clip",     "score": 0.90, "latency_ms": 12.3 }
        { "stage": "dom",      "score": 0.85, "latency_ms": 3.1  }
        { "stage": "ensemble", "score": 0.97, "risk_level": "critical", "verdict": "PHISHING" }
        { "stage": "done",     "top_flags": [...], "latency_total_ms": 47.3 }
    """
    pipeline = None
    # Try to get pipeline from app state
    try:
        app = websocket.app
        pipeline = getattr(app.state, "pipeline", None)
    except Exception:
        pass

    await manager.connect(websocket)
    start_total = time.perf_counter()

    try:
        while True:
            raw = await websocket.receive_text()

            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                await manager.send(websocket, {"stage": "error", "message": "Invalid JSON"})
                continue

            action = msg.get("action")

            # ── Ping ──────────────────────────────────────────────────────────
            if action == "ping":
                await manager.send(websocket, {
                    "stage":     "pong",
                    "timestamp": datetime.utcnow().isoformat(),
                })
                continue

            # ── Scan ──────────────────────────────────────────────────────────
            if action == "scan":
                email_data = msg.get("data", {})
                await _stream_scan(websocket, email_data, pipeline)

            # ── Unknown ───────────────────────────────────────────────────────
            else:
                await manager.send(websocket, {
                    "stage":   "error",
                    "message": f"Unknown action: {action}. Supported: scan, ping",
                })

    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        try:
            await manager.send(websocket, {"stage": "error", "message": str(e)})
        except Exception:
            pass
        manager.disconnect(websocket)


async def _stream_scan(websocket: WebSocket, email_data: dict, pipeline) -> None:
    """
    Stream scan results stage by stage as each modality completes.
    Falls back gracefully if pipeline is not available.
    """
    start = time.perf_counter()

    await manager.send(websocket, {
        "stage":     "started",
        "timestamp": datetime.utcnow().isoformat(),
        "message":   "Parsing email and starting multimodal analysis...",
    })

    if pipeline is None:
        # Demo mode — simulate results with delays
        await _stream_demo(websocket, email_data)
        return

    try:
        from ..features.email_parser import EmailParser
        parser   = EmailParser()
        features = parser.parse(
            subject=email_data.get("subject"),
            sender=email_data.get("sender"),
            body=email_data.get("body"),
            urls=email_data.get("urls", []),
        )

        # Run modalities one-at-a-time for streaming (not parallel)
        # Each result is sent as soon as it's ready

        # 1. RoBERTa
        t0 = time.perf_counter()
        text_res = await pipeline.text_model.predict_async(features.text_features)
        await manager.send(websocket, {
            "stage":      "roberta",
            "score":      round(text_res.score, 4),
            "confidence": round(text_res.confidence, 4),
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
        })

        # 2. URLTran
        t0 = time.perf_counter()
        url_res = await pipeline.url_model.predict_async(features.url_features_dict)
        await manager.send(websocket, {
            "stage":      "urltran",
            "score":      round(url_res.score, 4),
            "confidence": round(url_res.confidence, 4),
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
        })

        # 3. CLIP visual
        t0 = time.perf_counter()
        vis_res = await pipeline.visual_model.predict_async(features.visual_features)
        await manager.send(websocket, {
            "stage":        "clip",
            "score":        round(vis_res.score, 4),
            "confidence":   round(vis_res.confidence, 4),
            "latency_ms":   round((time.perf_counter() - t0) * 1000, 2),
            "brand_spoof":  getattr(vis_res, "logo_spoofed", False),
        })

        # 4. DOM-GNN
        t0 = time.perf_counter()
        dom_res = await pipeline.dom_model.predict_async(features.dom_features)
        await manager.send(websocket, {
            "stage":      "dom",
            "score":      round(dom_res.score, 4),
            "confidence": round(dom_res.confidence, 4),
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
        })

        # 5. Ensemble fusion
        final = pipeline.ensemble.fuse(
            roberta=text_res.score,
            clip=vis_res.score,
            urltran=url_res.score,
            dom=dom_res.score,
        )
        risk    = pipeline.ensemble.get_risk_level(final)
        verdict = pipeline.ensemble.get_verdict(final)

        await manager.send(websocket, {
            "stage":      "ensemble",
            "score":      final,
            "risk_level": risk,
            "verdict":    verdict,
        })

        # 6. Flags and done
        flags = pipeline.explainer.get_top_flags(features, final)
        total_ms = round((time.perf_counter() - start) * 1000, 2)

        await manager.send(websocket, {
            "stage":            "done",
            "phishing_probability": final,
            "risk_level":       risk,
            "verdict":          verdict,
            "top_flags":        flags,
            "model_version":    pipeline.version,
            "latency_total_ms": total_ms,
        })

    except Exception as e:
        logger.error(f"Scan stream error: {e}")
        await manager.send(websocket, {"stage": "error", "message": str(e)})


async def _stream_demo(websocket: WebSocket, email_data: dict) -> None:
    """Demo mode streaming when pipeline is not loaded."""
    body = (email_data.get("body") or "").lower()
    is_phish = any(w in body for w in ["urgent", "verify", "suspended", "immediately", "click here"])
    base = 0.92 if is_phish else 0.03

    stages = [
        ("roberta",  base + 0.03, 38.2),
        ("urltran",  base - 0.02, 8.1),
        ("clip",     base - 0.05, 12.3),
        ("dom",      base - 0.07, 3.1),
    ]

    for stage, score, latency in stages:
        await asyncio.sleep(latency / 1000)   # simulate real latency
        await manager.send(websocket, {
            "stage":      stage,
            "score":      round(min(max(score, 0), 1), 4),
            "confidence": 0.95,
            "latency_ms": latency,
        })

    final = round(base, 4)
    risk  = "critical" if final >= 0.85 else ("high" if final >= 0.6 else ("medium" if final >= 0.3 else "low"))
    verdict = "PHISHING" if final >= 0.5 else "LEGITIMATE"

    await manager.send(websocket, {"stage": "ensemble", "score": final, "risk_level": risk, "verdict": verdict})
    await manager.send(websocket, {
        "stage":            "done",
        "phishing_probability": final,
        "risk_level":       risk,
        "verdict":          verdict,
        "top_flags":        ["Demo mode — pipeline not loaded"],
        "latency_total_ms": 62.1,
    })


# ── Threat Alert Broadcaster ──────────────────────────────────────────────────

async def broadcast_threat_alert(alert: dict):
    """
    Called by the monitor when a high-confidence phishing email is detected.
    Pushes alert to all connected dashboard clients in real time.
    """
    await manager.broadcast({
        "type":      "threat_alert",
        "timestamp": datetime.utcnow().isoformat(),
        **alert,
    })
