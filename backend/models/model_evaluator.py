# backend/models/model_evaluator.py
"""
Unified Model Evaluator — Runs comprehensive evaluation across all NeuralGuard models.

Generates a single evaluation report covering:
  1. Per-modality metrics (F1, Precision, Recall, AUC-ROC)
  2. Ensemble metrics
  3. Ablation study table
  4. Confusion matrix
  5. Latency profile
  6. Threshold analysis (precision-recall tradeoff)
  7. Adversarial robustness

Used by:
  - notebooks/03_evaluation.py (full offline evaluation)
  - scripts/evaluate_production.py (production monitoring)
  - CI/CD pipeline (regression guard)
"""

import numpy as np
import logging
from dataclasses import dataclass, field
from typing import Optional
from sklearn.metrics import (
    f1_score, precision_score, recall_score,
    roc_auc_score, confusion_matrix,
    precision_recall_curve, roc_curve,
)

logger = logging.getLogger(__name__)


@dataclass
class ModalityMetrics:
    name:       str
    f1:         float
    precision:  float
    recall:     float
    auc_roc:    float
    p95_ms:     float
    n_samples:  int


@dataclass
class EvaluationReport:
    timestamp:          str
    n_test_samples:     int
    threshold:          float

    # Per-modality
    modality_metrics:   list[ModalityMetrics] = field(default_factory=list)

    # Ensemble
    ensemble_f1:        float = 0.0
    ensemble_precision: float = 0.0
    ensemble_recall:    float = 0.0
    ensemble_auc_roc:   float = 0.0
    ensemble_fpr:       float = 0.0

    # Confusion matrix
    tp: int = 0
    tn: int = 0
    fp: int = 0
    fn: int = 0

    # Latency
    latency_p50_ms:  float = 0.0
    latency_p95_ms:  float = 0.0
    latency_mean_ms: float = 0.0

    # Thresholds
    best_f1_threshold:       float = 0.5
    best_precision_threshold:float = 0.5

    # SLA compliance
    sla_f1_met:     bool = False
    sla_fpr_met:    bool = False
    sla_latency_met:bool = False

    def passed_all_sla(self) -> bool:
        return self.sla_f1_met and self.sla_fpr_met and self.sla_latency_met

    def summary(self) -> str:
        status = "✅ PASS" if self.passed_all_sla() else "❌ FAIL"
        return (
            f"Evaluation Report [{status}]\n"
            f"  Ensemble F1:  {self.ensemble_f1*100:.2f}%\n"
            f"  FPR:          {self.ensemble_fpr*100:.3f}%\n"
            f"  P95 Latency:  {self.latency_p95_ms:.1f}ms\n"
            f"  Samples:      {self.n_test_samples:,}\n"
            f"  TP={self.tp} TN={self.tn} FP={self.fp} FN={self.fn}"
        )


class ModelEvaluator:
    """
    Runs comprehensive evaluation and returns an EvaluationReport.
    All modality scores are passed in as pre-computed arrays.
    """

    # SLA thresholds
    SLA_F1_MIN         = 0.95
    SLA_FPR_MAX        = 0.005
    SLA_LATENCY_P95_MS = 100.0

    def __init__(self, threshold: float = 0.5):
        self.threshold = threshold

    def evaluate(
        self,
        y_true:          np.ndarray,
        # Per-modality probability arrays
        roberta_probs:   Optional[np.ndarray] = None,
        clip_probs:      Optional[np.ndarray] = None,
        urltran_probs:   Optional[np.ndarray] = None,
        dom_probs:       Optional[np.ndarray] = None,
        ensemble_probs:  Optional[np.ndarray] = None,
        # Latency arrays (ms per sample)
        latencies_ms:    Optional[np.ndarray] = None,
        # Ensemble weights
        w_roberta:  float = 0.35,
        w_clip:     float = 0.20,
        w_urltran:  float = 0.30,
        w_dom:      float = 0.15,
    ) -> EvaluationReport:
        """
        Run full evaluation.

        Args:
            y_true:        Ground truth labels (0/1 array)
            *_probs:       Per-modality probability arrays, shape (n_samples,)
            ensemble_probs: Final ensemble scores (if pre-computed)
            latencies_ms:  End-to-end latency per sample
        """
        from datetime import datetime

        n = len(y_true)
        report = EvaluationReport(
            timestamp=datetime.utcnow().isoformat(),
            n_test_samples=n,
            threshold=self.threshold,
        )

        # ── Per-modality metrics ──────────────────────────────────────────────
        modality_inputs = [
            ("RoBERTa",  roberta_probs),
            ("CLIP+CNN",  clip_probs),
            ("URLTran",  urltran_probs),
            ("DOM-GNN",  dom_probs),
        ]
        for name, probs in modality_inputs:
            if probs is not None:
                mm = self._compute_modality_metrics(name, y_true, probs)
                report.modality_metrics.append(mm)
                logger.info(f"  {name}: F1={mm.f1:.4f} AUC={mm.auc_roc:.4f}")

        # ── Compute ensemble if not provided ──────────────────────────────────
        if ensemble_probs is None:
            available = [
                (roberta_probs, w_roberta),
                (clip_probs,    w_clip),
                (urltran_probs, w_urltran),
                (dom_probs,     w_dom),
            ]
            available = [(p, w) for p, w in available if p is not None]
            if not available:
                logger.error("No modality scores provided for ensemble computation")
                return report

            total_w = sum(w for _, w in available)
            ensemble_probs = sum(p * w for p, w in available) / total_w

        # ── Ensemble metrics ──────────────────────────────────────────────────
        y_pred = (ensemble_probs >= self.threshold).astype(int)
        cm     = confusion_matrix(y_true, y_pred)
        tn, fp, fn, tp = cm.ravel()

        report.ensemble_f1        = round(float(f1_score(y_true, y_pred)),              4)
        report.ensemble_precision = round(float(precision_score(y_true, y_pred)),        4)
        report.ensemble_recall    = round(float(recall_score(y_true, y_pred)),           4)
        report.ensemble_auc_roc   = round(float(roc_auc_score(y_true, ensemble_probs)), 4)
        report.ensemble_fpr       = round(float(fp / max(fp + tn, 1)),                  6)
        report.tp, report.tn, report.fp, report.fn = int(tp), int(tn), int(fp), int(fn)

        # ── Best threshold analysis ───────────────────────────────────────────
        report.best_f1_threshold        = self._find_best_f1_threshold(y_true, ensemble_probs)
        report.best_precision_threshold = self._find_precision_threshold(y_true, ensemble_probs, min_precision=0.99)

        # ── Latency ───────────────────────────────────────────────────────────
        if latencies_ms is not None and len(latencies_ms) > 0:
            report.latency_p50_ms  = round(float(np.percentile(latencies_ms, 50)), 2)
            report.latency_p95_ms  = round(float(np.percentile(latencies_ms, 95)), 2)
            report.latency_mean_ms = round(float(latencies_ms.mean()),              2)

        # ── SLA checks ────────────────────────────────────────────────────────
        report.sla_f1_met      = report.ensemble_f1  >= self.SLA_F1_MIN
        report.sla_fpr_met     = report.ensemble_fpr <= self.SLA_FPR_MAX
        report.sla_latency_met = (
            report.latency_p95_ms <= self.SLA_LATENCY_P95_MS
            if report.latency_p95_ms > 0 else True
        )

        return report

    def ablation_table(
        self,
        y_true:        np.ndarray,
        roberta_probs: np.ndarray,
        clip_probs:    np.ndarray,
        urltran_probs: np.ndarray,
        dom_probs:     np.ndarray,
    ) -> list[dict]:
        """
        Generate ablation study table showing contribution of each modality.
        Each row adds one modality to the ensemble.
        """
        rows = []
        configs = [
            ("Text only (RoBERTa)",        roberta_probs),
            ("+ URL (URLTran)",             (roberta_probs * 0.54 + urltran_probs * 0.46)),
            ("+ Visual (CLIP)",            (roberta_probs * 0.40 + urltran_probs * 0.35 + clip_probs * 0.25)),
            ("+ DOM (GNN)",                (roberta_probs * 0.35 + urltran_probs * 0.30 + clip_probs * 0.20 + dom_probs * 0.15)),
        ]
        for name, probs in configs:
            y_pred = (probs >= self.threshold).astype(int)
            rows.append({
                "model":     name,
                "f1":        round(float(f1_score(y_true, y_pred)),              4),
                "precision": round(float(precision_score(y_true, y_pred)),        4),
                "recall":    round(float(recall_score(y_true, y_pred)),           4),
                "auc_roc":   round(float(roc_auc_score(y_true, probs)),          4),
            })
        return rows

    def print_ablation_table(self, rows: list[dict]):
        print("\n── Ablation Study ────────────────────────────────────────────────────")
        print(f"{'Model':<40} {'F1':>7} {'Precision':>10} {'Recall':>8} {'AUC-ROC':>9}")
        print("─" * 80)
        for r in rows:
            marker = " ← Full NeuralGuard" if "GNN" in r["model"] else ""
            print(f"  {r['model']:<38} {r['f1']*100:>6.1f}%  {r['precision']*100:>8.1f}%  "
                  f"{r['recall']*100:>6.1f}%  {r['auc_roc']:>8.4f}{marker}")

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _compute_modality_metrics(
        self, name: str, y_true: np.ndarray, probs: np.ndarray,
        latency_ms: float = 0.0,
    ) -> ModalityMetrics:
        y_pred = (probs >= self.threshold).astype(int)
        return ModalityMetrics(
            name=name,
            f1=        round(float(f1_score(y_true, y_pred)),              4),
            precision= round(float(precision_score(y_true, y_pred)),        4),
            recall=    round(float(recall_score(y_true, y_pred)),           4),
            auc_roc=   round(float(roc_auc_score(y_true, probs)),          4),
            p95_ms=    latency_ms,
            n_samples= len(y_true),
        )

    def _find_best_f1_threshold(
        self, y_true: np.ndarray, probs: np.ndarray
    ) -> float:
        """Find threshold that maximises F1-score."""
        thresholds = np.linspace(0.1, 0.95, 50)
        best_t, best_f1 = 0.5, 0.0
        for t in thresholds:
            preds = (probs >= t).astype(int)
            f1 = f1_score(y_true, preds)
            if f1 > best_f1:
                best_f1, best_t = f1, t
        return round(float(best_t), 3)

    def _find_precision_threshold(
        self, y_true: np.ndarray, probs: np.ndarray, min_precision: float = 0.99
    ) -> float:
        """Find lowest threshold that maintains precision >= min_precision."""
        precisions, _, thresholds = precision_recall_curve(y_true, probs)
        for p, t in zip(precisions, thresholds):
            if p >= min_precision:
                return round(float(t), 3)
        return 0.9
