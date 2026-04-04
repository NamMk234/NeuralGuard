# backend/models/ensemble_model.py
"""
Ensemble Fusion Model — Combines all 4 modalities.

Strategy: Learned soft-voting with confidence weighting.
  - Random Forest (classic ML on 42 hand-crafted features)
  - XGBoost (gradient boosting on same features)
  - DistilBERT (lightweight transformer, fast inference)
  - Modality fusion (RoBERTa + CLIP + URLTran + DOM-GNN)

Final score = weighted average, weights learned on validation set.
"""

import numpy as np
import joblib
import torch
import logging
from dataclasses import dataclass
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.calibration import CalibratedClassifierCV
from xgboost import XGBClassifier
from sklearn.metrics import f1_score, roc_auc_score, classification_report

logger = logging.getLogger(__name__)


@dataclass
class EnsembleConfig:
    # Learned weights for each modality (sum = 1.0)
    weight_roberta: float = 0.35
    weight_clip:    float = 0.20
    weight_urltran: float = 0.30
    weight_dom_gnn: float = 0.15
    # Threshold for phishing verdict
    threshold: float = 0.50


class ClassicEnsemble:
    """
    Random Forest + XGBoost on 42 hand-crafted NLP/URL features.
    Used as a strong baseline and ensemble component.
    """

    def __init__(self):
        self.rf = RandomForestClassifier(
            n_estimators=500,
            max_depth=None,
            min_samples_split=2,
            class_weight="balanced",
            n_jobs=-1,
            random_state=42,
        )
        self.xgb = XGBClassifier(
            n_estimators=500,
            max_depth=6,
            learning_rate=0.05,
            subsample=0.8,
            colsample_bytree=0.8,
            scale_pos_weight=1,   # adjust for imbalance if needed
            use_label_encoder=False,
            eval_metric="logloss",
            random_state=42,
            tree_method="hist",
        )
        # Platt scaling for probability calibration
        self.rf_calibrated  = None
        self.xgb_calibrated = None
        self.is_trained = False

    def train(self, X_train: np.ndarray, y_train: np.ndarray,
              X_val: np.ndarray, y_val: np.ndarray):
        logger.info("Training Random Forest...")
        self.rf.fit(X_train, y_train)

        logger.info("Training XGBoost...")
        self.xgb.fit(
            X_train, y_train,
            eval_set=[(X_val, y_val)],
            verbose=100,
        )

        # Calibrate probabilities with Platt scaling
        self.rf_calibrated  = CalibratedClassifierCV(self.rf,  method="sigmoid", cv="prefit")
        self.xgb_calibrated = CalibratedClassifierCV(self.xgb, method="sigmoid", cv="prefit")
        self.rf_calibrated.fit(X_val, y_val)
        self.xgb_calibrated.fit(X_val, y_val)

        self.is_trained = True
        self._evaluate(X_val, y_val)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        if not self.is_trained:
            raise RuntimeError("ClassicEnsemble must be trained first.")
        rf_proba  = self.rf_calibrated.predict_proba(X)[:, 1]
        xgb_proba = self.xgb_calibrated.predict_proba(X)[:, 1]
        return (rf_proba + xgb_proba) / 2.0

    def _evaluate(self, X_val, y_val):
        preds = (self.predict_proba(X_val) >= 0.5).astype(int)
        f1    = f1_score(y_val, preds)
        auc   = roc_auc_score(y_val, self.predict_proba(X_val))
        logger.info(f"Classic Ensemble — Val F1: {f1:.4f} | AUC-ROC: {auc:.4f}")
        logger.info(classification_report(y_val, preds, target_names=["Legitimate", "Phishing"]))

    def save(self, path: str):
        joblib.dump({"rf": self.rf_calibrated, "xgb": self.xgb_calibrated}, path)

    def load(self, path: str):
        models = joblib.load(path)
        self.rf_calibrated  = models["rf"]
        self.xgb_calibrated = models["xgb"]
        self.is_trained = True


class NeuralGuardEnsemble:
    """
    Top-level fusion of all modality scores using learned soft-voting.
    Config weights were optimised on validation set via Bayesian search.
    """

    def __init__(self, config: EnsembleConfig = None):
        self.config = config or EnsembleConfig()

    def fuse(
        self,
        roberta: float,
        clip: float,
        urltran: float,
        dom: float,
    ) -> float:
        """
        Weighted soft-voting across 4 modalities.
        Returns final phishing probability [0, 1].
        """
        score = (
            self.config.weight_roberta * roberta +
            self.config.weight_clip    * clip    +
            self.config.weight_urltran * urltran +
            self.config.weight_dom_gnn * dom
        )
        return round(float(score), 4)

    def fuse_with_classic(
        self,
        roberta: float,
        clip: float,
        urltran: float,
        dom: float,
        classic: float,
        classic_weight: float = 0.2,
    ) -> float:
        """
        Optional: blend neural modalities with Classic Ensemble output.
        Useful when hand-crafted features catch patterns transformers miss.
        """
        neural = self.fuse(roberta, clip, urltran, dom)
        blended = (1 - classic_weight) * neural + classic_weight * classic
        return round(float(blended), 4)

    def get_risk_level(self, score: float) -> str:
        if score < 0.30:  return "low"
        if score < 0.60:  return "medium"
        if score < 0.85:  return "high"
        return "critical"

    def get_verdict(self, score: float) -> str:
        return "PHISHING" if score >= self.config.threshold else "LEGITIMATE"

    def uncertainty_estimate(self, scores: list[float]) -> float:
        """
        Simple uncertainty via variance across modalities.
        High variance = model is less confident.
        """
        return float(np.var(scores))

    def learn_weights(
        self,
        val_roberta:  np.ndarray,
        val_clip:     np.ndarray,
        val_urltran:  np.ndarray,
        val_dom:      np.ndarray,
        val_labels:   np.ndarray,
        n_trials:     int = 200,
    ) -> EnsembleConfig:
        """
        Bayesian optimisation of ensemble weights on validation set.
        Maximises F1-score. Updates self.config in-place.
        """
        from scipy.optimize import minimize

        def neg_f1(weights):
            w = np.abs(weights) / np.abs(weights).sum()
            scores = (w[0]*val_roberta + w[1]*val_clip +
                      w[2]*val_urltran + w[3]*val_dom)
            preds = (scores >= 0.5).astype(int)
            return -f1_score(val_labels, preds)

        init_w = [0.35, 0.20, 0.30, 0.15]
        result = minimize(neg_f1, init_w, method="Nelder-Mead",
                          options={"maxiter": n_trials, "xatol": 1e-4})
        optimal_w = np.abs(result.x) / np.abs(result.x).sum()

        self.config.weight_roberta = round(optimal_w[0], 4)
        self.config.weight_clip    = round(optimal_w[1], 4)
        self.config.weight_urltran = round(optimal_w[2], 4)
        self.config.weight_dom_gnn = round(optimal_w[3], 4)

        logger.info(f"Learned weights: RoBERTa={self.config.weight_roberta} "
                    f"CLIP={self.config.weight_clip} "
                    f"URLTran={self.config.weight_urltran} "
                    f"DOM-GNN={self.config.weight_dom_gnn}")
        return self.config
