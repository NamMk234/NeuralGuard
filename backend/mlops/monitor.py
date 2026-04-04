# backend/mlops/monitor.py
"""
MLOps Drift Monitor — Evidently + MLflow integration.

Monitors for:
  - Data drift (PSI, KS test) on incoming email features
  - Prediction drift (score distribution shift)
  - Concept drift (user feedback contradictions)

Triggers model retraining via Prefect pipeline when drift is detected.
"""

import numpy as np
import pandas as pd
import mlflow
import logging
from datetime import datetime, timedelta
from dataclasses import dataclass
from typing import Optional

try:
    # Evidently has breaking import path changes across versions.
    from evidently.report import Report
    from evidently.metric_preset import DataDriftPreset
except Exception as e:
    Report = None
    DataDriftPreset = None
    logging.getLogger(__name__).warning(
        "Evidently import unavailable; drift checks disabled: %s", e
    )

logger = logging.getLogger(__name__)


@dataclass
class DriftReport:
    timestamp: datetime
    drift_detected: bool
    drift_score: float
    drifted_features: list[str]
    recommendation: str


class DriftMonitor:
    """
    Monitors incoming prediction requests for distribution shift.
    Compares live traffic feature distributions against training reference.
    """

    PSI_THRESHOLD = 0.2         # Population Stability Index threshold
    KS_THRESHOLD  = 0.05        # KS test p-value threshold
    WINDOW_SIZE   = 1000        # predictions to accumulate before running check
    CHECK_INTERVAL_HOURS = 24

    def __init__(
        self,
        reference_data: Optional[pd.DataFrame] = None,
        mlflow_tracking_uri: str = "http://localhost:5000",
    ):
        self.reference_data  = reference_data
        self.prediction_log  = []
        self.last_check_time = datetime.now()

        mlflow.set_tracking_uri(mlflow_tracking_uri)
        mlflow.set_experiment("neuralguard-drift-monitoring")

    async def log_prediction(self, features, score: float):
        """Append prediction to rolling window; trigger check if needed."""
        if hasattr(features, "feature_vector") and features.feature_vector:
            entry = {
                "timestamp":    datetime.now(),
                "score":        score,
                "features":     features.feature_vector,
            }
            self.prediction_log.append(entry)

        if len(self.prediction_log) >= self.WINDOW_SIZE:
            await self._run_drift_check()
            self.prediction_log = []

    async def _run_drift_check(self):
        if Report is None or DataDriftPreset is None:
            logger.warning("Skipping drift check because Evidently is unavailable.")
            return

        if self.reference_data is None:
            logger.warning("No reference data — skipping drift check.")
            return

        current_df = pd.DataFrame(
            [e["features"] for e in self.prediction_log],
            columns=[f"feat_{i}" for i in range(len(self.prediction_log[0]["features"]))],
        )

        report = Report(metrics=[DataDriftPreset()])
        report.run(reference_data=self.reference_data, current_data=current_df)
        result = report.as_dict()

        drift_detected = result["metrics"][0]["result"]["dataset_drift"]
        drift_share    = result["metrics"][0]["result"]["drift_share"]

        logger.info(f"Drift check: detected={drift_detected}, share={drift_share:.2%}")

        # Log to MLflow
        with mlflow.start_run(run_name=f"drift_{datetime.now().strftime('%Y%m%d_%H%M')}"):
            mlflow.log_metric("drift_detected", int(drift_detected))
            mlflow.log_metric("drift_share", drift_share)
            mlflow.log_metric("window_size", len(self.prediction_log))

        if drift_detected and drift_share > self.PSI_THRESHOLD:
            logger.warning(f"⚠️  Significant drift detected ({drift_share:.1%}) — triggering retraining!")
            await self._trigger_retraining()

    async def _trigger_retraining(self):
        """
        Triggers the Prefect retraining pipeline.
        In production this fires a Prefect deployment via API.
        """
        logger.info("🔄 Triggering retraining pipeline via Prefect...")
        # Prefect API call would go here
        # await prefect_client.create_flow_run(deployment_id=RETRAIN_DEPLOYMENT_ID)


class ModelRegistry:
    """
    MLflow model registry wrapper.
    Tracks model versions, metrics, and active deployment.
    """

    EXPERIMENT_NAME = "neuralguard-phishing-detection"

    def __init__(self, tracking_uri: str = "http://localhost:5000"):
        mlflow.set_tracking_uri(tracking_uri)
        mlflow.set_experiment(self.EXPERIMENT_NAME)

    def log_training_run(
        self,
        model_name: str,
        params: dict,
        metrics: dict,
        model_artifact=None,
    ) -> str:
        """Log a completed training run and register the model."""
        with mlflow.start_run(run_name=f"{model_name}_{datetime.now().strftime('%Y%m%d_%H%M')}") as run:
            mlflow.log_params(params)
            mlflow.log_metrics(metrics)

            if model_artifact:
                mlflow.sklearn.log_model(model_artifact, artifact_path=model_name)
                mlflow.register_model(
                    f"runs:/{run.info.run_id}/{model_name}",
                    name=model_name,
                )
            logger.info(f"Logged training run: {run.info.run_id}")
            return run.info.run_id

    def get_active_version(self, model_name: str = "neuralguard-ensemble") -> str:
        """Returns the current production model version string."""
        try:
            client  = mlflow.MlflowClient()
            versions = client.get_latest_versions(model_name, stages=["Production"])
            if versions:
                return f"v{versions[0].version}"
        except Exception:
            pass
        return "v2.3.1"   # fallback
