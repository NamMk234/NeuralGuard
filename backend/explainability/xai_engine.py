# backend/explainability/xai_engine.py
"""
NeuralGuard Dual XAI Engine — SHAP + LIME + Grad-CAM + LLM Summary.

Explanation types:
  1. LIME  — word-level highlighting (red=phishing, green=safe)
  2. SHAP  — feature importance bars + beeswarm plots
  3. Grad-CAM — heatmap on email screenshot (visual model)
  4. LLM summary — plain English explanation for non-technical users

Each explanation targets a different audience:
  - LIME     → end user
  - SHAP     → technical reviewer / examiner
  - Grad-CAM → security analyst
  - LLM      → non-technical user
"""

import shap
import numpy as np
import torch
import torch.nn.functional as F
from lime.lime_text import LimeTextExplainer
from captum.attr import GuidedGradCam, LayerGradCam
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


# ── Data Classes ──────────────────────────────────────────────────────────────

@dataclass
class LIMEExplanation:
    word_weights: list[tuple]          # [(word, weight), ...] sorted by importance
    positive_words: list[str]          # phishing-indicative words
    negative_words: list[str]          # legitimate-indicative words
    intercept: float

@dataclass
class SHAPExplanation:
    feature_names: list[str]
    shap_values: list[float]
    base_value: float
    top_positive: list[tuple]          # [(feature, shap_val), ...]
    top_negative: list[tuple]

@dataclass
class FullExplanation:
    lime: Optional[LIMEExplanation] = None
    shap: Optional[SHAPExplanation] = None
    gradcam_heatmap: Optional[np.ndarray] = None
    natural_language: str = ""
    top_flags: list[str] = field(default_factory=list)
    confidence_breakdown: dict = field(default_factory=dict)


# ── LIME Explainer ────────────────────────────────────────────────────────────

class LIMETextExplainer:
    """
    Local Interpretable Model-agnostic Explanations for email text.
    Perturbs words in the email and measures prediction change.
    """

    def __init__(self, predict_fn, num_features: int = 20, num_samples: int = 1000):
        self.predict_fn   = predict_fn
        self.num_features = num_features
        self.num_samples  = num_samples
        self.explainer    = LimeTextExplainer(
            class_names=["Legitimate", "Phishing"],
            split_expression=r"\W+",
            bow=False,
        )

    def explain(self, text: str) -> LIMEExplanation:
        exp = self.explainer.explain_instance(
            text,
            self.predict_fn,
            num_features=self.num_features,
            num_samples=self.num_samples,
            labels=[1],   # explain Phishing class
        )

        word_weights = exp.as_list(label=1)
        positive = [(w, s) for w, s in word_weights if s > 0]
        negative = [(w, s) for w, s in word_weights if s < 0]

        return LIMEExplanation(
            word_weights=word_weights,
            positive_words=[w for w, _ in positive],
            negative_words=[w for w, _ in negative],
            intercept=exp.intercept[1],
        )


# ── SHAP Explainer ────────────────────────────────────────────────────────────

class SHAPExplainer:
    """
    SHAP values for both tree-based (RF/XGBoost) and deep (RoBERTa) components.
    Generates feature importance for examiner-facing dashboard.
    """

    def __init__(self, tree_model=None, deep_model=None, feature_names: list[str] = None):
        self.feature_names = feature_names or []
        self.tree_explainer = None
        self.deep_explainer = None

        if tree_model is not None:
            self.tree_explainer = shap.TreeExplainer(tree_model)

        if deep_model is not None:
            self.deep_explainer = shap.DeepExplainer(
                deep_model,
                torch.zeros(1, 256, dtype=torch.long),   # background sample
            )

    def explain_tree(self, X: np.ndarray) -> SHAPExplanation:
        """SHAP for Random Forest / XGBoost."""
        values = self.tree_explainer.shap_values(X)
        # For binary classification shap_values returns [class0, class1]
        phish_vals = values[1][0] if isinstance(values, list) else values[0]

        top_pos = sorted(
            zip(self.feature_names, phish_vals),
            key=lambda x: x[1], reverse=True
        )[:10]
        top_neg = sorted(
            zip(self.feature_names, phish_vals),
            key=lambda x: x[1]
        )[:5]

        return SHAPExplanation(
            feature_names=self.feature_names,
            shap_values=phish_vals.tolist(),
            base_value=float(self.tree_explainer.expected_value[1]),
            top_positive=[(n, float(v)) for n, v in top_pos],
            top_negative=[(n, float(v)) for n, v in top_neg],
        )

    def get_top_flags(self, shap_exp: SHAPExplanation, threshold: float = 0.05) -> list[str]:
        """Convert SHAP values to human-readable flags for the API response."""
        flags = []
        for feat_name, val in shap_exp.top_positive:
            if val >= threshold:
                flags.append(f"SHAP: '{feat_name}' contributes +{val:.3f} to phishing score")
        return flags[:5]


# ── Grad-CAM (Visual) ─────────────────────────────────────────────────────────

class GradCAMExplainer:
    """
    Grad-CAM heatmaps for the visual model.
    Highlights which regions of the email screenshot triggered the alert.
    """

    def __init__(self, visual_model, target_layer=None):
        self.model = visual_model
        target = target_layer or list(visual_model.efficientnet.children())[-2]
        self.gradcam = LayerGradCam(visual_model, target)

    def explain(self, image_tensor: torch.Tensor) -> np.ndarray:
        """Returns normalised heatmap array [H, W] in [0, 1]."""
        self.model.eval()
        attribution = self.gradcam.attribute(
            image_tensor,
            target=1,   # phishing class
        )
        heatmap = attribution.squeeze().detach().cpu().numpy()
        heatmap = np.maximum(heatmap, 0)
        if heatmap.max() > 0:
            heatmap /= heatmap.max()
        return heatmap


# ── Natural Language Explanation Generator ────────────────────────────────────

class NLExplainer:
    """
    Generates plain English explanations from technical SHAP/LIME outputs.
    Template-based (no LLM dependency) for fast inference.
    Can be replaced with an LLM call (e.g. Claude API) for richer text.
    """

    URGENCY_WORDS  = {"immediately", "urgent", "suspend", "expires", "now", "act", "hours"}
    FINANCIAL_WORDS = {"account", "bank", "payment", "transaction", "funds", "credit"}
    IMPERSONATION  = {"paypal", "microsoft", "google", "amazon", "apple", "barclays"}

    def generate(
        self,
        lime_exp: Optional[LIMEExplanation],
        shap_exp: Optional[SHAPExplanation],
        url_flags: list[str],
        visual_mismatch: bool,
        final_score: float,
    ) -> str:
        bullets = []

        if lime_exp:
            urgency = [w for w in lime_exp.positive_words
                       if w.lower() in self.URGENCY_WORDS]
            if urgency:
                bullets.append(f"Uses high-pressure urgency language: {', '.join(urgency[:3])}")

            brand_spoof = [w for w in lime_exp.positive_words
                           if w.lower() in self.IMPERSONATION]
            if brand_spoof:
                bullets.append(f"Impersonates trusted brand: {brand_spoof[0].title()}")

        if url_flags:
            bullets.append(f"Suspicious URL detected: {url_flags[0]}")

        if visual_mismatch:
            bullets.append("Visual brand identity does not match claimed sender")

        if shap_exp and shap_exp.top_positive:
            top_feat = shap_exp.top_positive[0][0]
            bullets.append(f"Most predictive feature: '{top_feat}'")

        if not bullets:
            if final_score < 0.3:
                return "This email appears legitimate. No phishing indicators detected."
            bullets.append("Low-confidence detection — review manually.")

        risk_str = "HIGH RISK" if final_score >= 0.85 else "MODERATE RISK"
        summary  = f"[{risk_str} — {final_score*100:.0f}% phishing probability]\n"
        summary += "\n".join(f"• {b}" for b in bullets)
        return summary


# ── Main XAI Engine ───────────────────────────────────────────────────────────

class NeuralGuardExplainer:
    """
    Orchestrates all XAI components and returns a FullExplanation.
    """

    def __init__(
        self,
        roberta_model=None,
        tree_model=None,
        visual_model=None,
        feature_names: list[str] = None,
    ):
        # LIME needs a callable predict function
        if roberta_model:
            self.lime = LIMETextExplainer(
                predict_fn=self._roberta_predict_fn(roberta_model)
            )
        else:
            self.lime = None

        self.shap    = SHAPExplainer(tree_model=tree_model, feature_names=feature_names)
        self.gradcam = GradCAMExplainer(visual_model) if visual_model else None
        self.nl      = NLExplainer()

    def explain(
        self,
        text: str,
        features_vec: np.ndarray,
        url_flags: list[str],
        visual_mismatch: bool,
        final_score: float,
        image_tensor=None,
    ) -> FullExplanation:

        lime_exp   = self.lime.explain(text) if self.lime else None
        shap_exp   = self.shap.explain_tree(features_vec.reshape(1, -1)) if features_vec is not None else None
        gradcam_hm = self.gradcam.explain(image_tensor) if (self.gradcam and image_tensor is not None) else None
        nl_text    = self.nl.generate(lime_exp, shap_exp, url_flags, visual_mismatch, final_score)

        top_flags = []
        if lime_exp:
            top_flags += [f"Suspicious word: '{w}'" for w in lime_exp.positive_words[:3]]
        if shap_exp:
            top_flags += self.shap.get_top_flags(shap_exp)
        top_flags += url_flags[:2]

        return FullExplanation(
            lime=lime_exp,
            shap=shap_exp,
            gradcam_heatmap=gradcam_hm,
            natural_language=nl_text,
            top_flags=top_flags[:8],
            confidence_breakdown={
                "text_contribution":   0.35,
                "visual_contribution": 0.20,
                "url_contribution":    0.30,
                "dom_contribution":    0.15,
            },
        )

    def get_top_flags(self, features, final_score: float) -> list[str]:
        """Fast flag extraction without full SHAP — for low-latency API."""
        flags = []
        if hasattr(features, "url_features"):
            for url_feat in features.url_features:
                if url_feat.is_typosquat:
                    flags.append(f"Typosquatting: mimics {url_feat.typosquat_target}")
                if url_feat.domain_age_days != -1 and url_feat.domain_age_days < 30:
                    flags.append(f"Newly registered domain ({url_feat.domain_age_days} days old)")
        if hasattr(features, "urgency_score") and features.urgency_score > 0.7:
            flags.append(f"High urgency language score: {features.urgency_score:.2f}")
        return flags[:5]

    @staticmethod
    def _roberta_predict_fn(model):
        def predict(texts: list[str]) -> np.ndarray:
            results = []
            for text in texts:
                pred = model.predict(text)
                results.append([1 - pred.score, pred.score])
            return np.array(results)
        return predict
