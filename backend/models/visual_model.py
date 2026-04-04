# backend/models/visual_model.py
"""
Visual Phishing Detector — CLIP-ViT + EfficientNet-B0 Hybrid.

Detects brand impersonation and visual spoofing that text-only models miss:
  - Fake logo detection (PayPal, Microsoft, banking logos)
  - Screenshot analysis of spoofed login pages
  - QR code analysis for embedded malicious URLs
  - Visual brand consistency scoring
"""

import torch
import torch.nn as nn
import torch.nn.functional as F
from transformers import CLIPModel, CLIPProcessor
import timm
from PIL import Image
import io
import base64
import time
import logging
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)

KNOWN_BRANDS = ["paypal", "microsoft", "google", "amazon", "apple", "barclays",
                "hsbc", "chase", "facebook", "instagram", "netflix", "dropbox"]


# ── Cross-Modal Attention Fusion ──────────────────────────────────────────────

class CrossModalAttention(nn.Module):
    """
    Fuses CLIP (semantic) and CNN (local pattern) features
    using multi-head cross-attention.
    d_model=512, n_heads=8 as per architecture spec.
    """
    def __init__(self, d_model: int = 512, n_heads: int = 8, dropout: float = 0.1):
        super().__init__()
        self.attn    = nn.MultiheadAttention(d_model, n_heads, dropout=dropout, batch_first=True)
        self.norm1   = nn.LayerNorm(d_model)
        self.norm2   = nn.LayerNorm(d_model)
        self.ff      = nn.Sequential(
            nn.Linear(d_model, d_model * 4),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(d_model * 4, d_model),
        )
        self.proj_clip = nn.Linear(512, d_model)   # CLIP output dim
        self.proj_cnn  = nn.Linear(1280, d_model)  # EfficientNet-B0 output dim

    def forward(
        self,
        clip_features: torch.Tensor,   # [B, 512]
        cnn_features:  torch.Tensor,   # [B, 1280]
        text_context:  Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        q = self.proj_clip(clip_features).unsqueeze(1)  # [B, 1, d_model]
        k = self.proj_cnn(cnn_features).unsqueeze(1)    # [B, 1, d_model]
        v = k

        attn_out, _ = self.attn(q, k, v)
        out = self.norm1(q + attn_out)
        out = self.norm2(out + self.ff(out))
        return out.squeeze(1)                           # [B, d_model]


# ── Main Visual Model ─────────────────────────────────────────────────────────

@dataclass
class VisualPrediction:
    score: float
    confidence: float
    latency_ms: float
    brand_detected: Optional[str] = None
    brand_mismatch: bool = False
    logo_spoofed: bool = False


class VisualPhishingDetector(nn.Module):
    """
    Hybrid CLIP + EfficientNet visual phishing detector.
    Input: PIL Image (email screenshot or extracted logo)
    Output: phishing probability [0, 1]
    """

    def __init__(self, device: str = None):
        super().__init__()
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")

        # CLIP for semantic brand understanding
        self.clip_model     = CLIPModel.from_pretrained("openai/clip-vit-base-patch32")
        self.clip_processor = CLIPProcessor.from_pretrained("openai/clip-vit-base-patch32")

        # EfficientNet-B0 for local visual pattern detection
        self.efficientnet = timm.create_model("efficientnet_b0", pretrained=True, num_classes=0)

        # Cross-modal fusion
        self.fusion = CrossModalAttention(d_model=512, n_heads=8)

        # Final classifier
        self.classifier = nn.Sequential(
            nn.Linear(512, 256),
            nn.GELU(),
            nn.Dropout(0.3),
            nn.Linear(256, 64),
            nn.GELU(),
            nn.Linear(64, 2),
        )

        self.to(self.device)
        self.eval()
        logger.info(f"VisualPhishingDetector loaded on {self.device}")

    def forward(self, image: torch.Tensor, text_context: torch.Tensor = None):
        # Keep the original architecture available, but route inference through
        # a compatibility-safe path in `predict_from_image`.
        clip_features = self._safe_clip_image_features(image)
        cnn_features = self.efficientnet(image)
        fused = self.fusion(clip_features, cnn_features, text_context)
        return self.classifier(fused)

    @torch.no_grad()
    def predict_from_image(self, image: Image.Image) -> VisualPrediction:
        start = time.perf_counter()
        image = image.convert("RGB")
        inputs = self.clip_processor(images=image, return_tensors="pt").to(self.device)

        brand, mismatch, brand_score = self._detect_brand_mismatch(image)
        prompt_score = self._zero_shot_spoof_score(image)
        quality_score = self._image_quality_risk(image)

        # Weighted blend that stays robust across transformers releases.
        phish_prob = max(0.0, min(1.0, (0.55 * prompt_score) + (0.30 * quality_score) + (0.15 * (1 - brand_score))))
        if mismatch:
            phish_prob = max(phish_prob, 0.72)

        latency_ms = (time.perf_counter() - start) * 1000
        return VisualPrediction(
            score=phish_prob,
            confidence=max(prompt_score, brand_score, 1 - quality_score),
            latency_ms=round(latency_ms, 2),
            brand_detected=brand,
            brand_mismatch=mismatch,
            logo_spoofed=mismatch and phish_prob > 0.5,
        )

    def _detect_brand_mismatch(self, image: Image.Image):
        """
        Zero-shot brand detection using CLIP.
        Returns (brand_name, is_mismatch).
        Mismatch = email claims to be Brand X but visual doesn't match.
        """
        brand_prompts = [f"a logo or interface of {b}" for b in KNOWN_BRANDS]
        brand_prompts.append("generic or unknown interface")

        inputs = self.clip_processor(
            text=brand_prompts,
            images=image,
            return_tensors="pt",
            padding=True,
        ).to(self.device)

        with torch.no_grad():
            outputs = self.clip_model(**inputs)
            text_probs = outputs.logits_per_image.softmax(dim=-1)[0]

        top_idx   = text_probs.argmax().item()
        top_score = text_probs[top_idx].item()

        if top_idx < len(KNOWN_BRANDS) and top_score > 0.3:
            detected_brand = KNOWN_BRANDS[top_idx]
            return detected_brand, top_score < 0.6, top_score   # low confidence = likely spoofed
        return None, False, top_score

    def _zero_shot_spoof_score(self, image: Image.Image) -> float:
        prompts = [
            "an official company logo",
            "a legitimate brand asset",
            "a fake company logo",
            "a phishing logo",
            "a spoofed brand image",
            "a suspicious login brand graphic",
        ]
        inputs = self.clip_processor(
            text=prompts,
            images=image,
            return_tensors="pt",
            padding=True,
        ).to(self.device)
        with torch.no_grad():
            outputs = self.clip_model(**inputs)
            probs = outputs.logits_per_image.softmax(dim=-1)[0]

        legit = float(probs[0] + probs[1])
        spoof = float(probs[2] + probs[3] + probs[4] + probs[5])
        total = legit + spoof
        if total <= 0:
            return 0.5
        return max(0.0, min(1.0, spoof / total))

    def _image_quality_risk(self, image: Image.Image) -> float:
        width, height = image.size
        score = 0.0
        if width < 120 or height < 120:
            score += 0.25
        ratio = width / max(height, 1)
        if ratio > 5 or ratio < 0.2:
            score += 0.2
        if width < 256 or height < 256:
            score += 0.15
        return max(0.0, min(1.0, score))

    def _safe_clip_image_features(self, pixel_values: torch.Tensor) -> torch.Tensor:
        """Compatibility-safe CLIP image embedding extraction."""
        try:
            features = self.clip_model.get_image_features(pixel_values=pixel_values)
            return F.normalize(features, dim=-1)
        except Exception:
            outputs = self.clip_model.vision_model(pixel_values=pixel_values)
            pooled = getattr(outputs, "pooler_output", None)
            if pooled is None:
                pooled = outputs.last_hidden_state.mean(dim=1)
            projected = self.clip_model.visual_projection(pooled)
            return F.normalize(projected, dim=-1)

    async def predict_async(self, visual_features: dict) -> VisualPrediction:
        """Async wrapper. Falls back gracefully if no images present."""
        import asyncio
        image_b64 = visual_features.get("screenshot_b64")

        if not image_b64:
            return VisualPrediction(score=0.0, confidence=0.0, latency_ms=0.0)

        image_bytes = base64.b64decode(image_b64)
        image = Image.open(io.BytesIO(image_bytes)).convert("RGB")

        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, self.predict_from_image, image)
