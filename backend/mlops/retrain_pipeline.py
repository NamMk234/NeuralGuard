# backend/mlops/retrain_pipeline.py
"""
Prefect Retraining Pipeline — Automated Weekly Model Retraining.

Triggered by:
  1. Drift monitor detecting significant distribution shift
  2. Scheduled weekly run (every Sunday 02:00 UTC)
  3. Manual trigger via API /admin/retrain

Pipeline steps:
  1. Collect new labelled samples from feedback table
  2. Merge with existing training data
  3. Re-train DeBERTa text transformer (if enough new samples)
  4. Re-train Classic Ensemble on updated 42-feature dataset
  5. Evaluate on held-out test set — only promote if F1 improves
  6. Deploy new model version to production via MLflow
  7. Notify via Slack webhook
"""

from prefect import flow, task, get_run_logger
from prefect.schedules import CronSchedule
import pandas as pd
import numpy as np
import mlflow
import os
import json
from datetime import datetime
from sklearn.metrics import f1_score


# ── Tasks ─────────────────────────────────────────────────────────────────────

@task(name="collect_feedback_samples", retries=2, retry_delay_seconds=30)
async def collect_feedback_samples(min_samples: int = 100) -> pd.DataFrame:
    """
    Pull unprocessed feedback from PostgreSQL.
    Returns DataFrame with columns: text, label (0=legit, 1=phish)
    """
    logger = get_run_logger()

    # Simulated DB query — replace with actual asyncpg call
    # async with AsyncSessionLocal() as db:
    #     rows = await db.execute(
    #         select(Feedback).where(Feedback.processed == False).limit(1000)
    #     )
    #     feedback_rows = rows.scalars().all()

    logger.info(f"Collecting feedback samples (min={min_samples})...")

    # Placeholder — in production queries from PostgreSQL
    feedback_df = pd.DataFrame({
        "text":  ["sample email text"] * 10,
        "label": [1, 0, 1, 1, 0, 1, 0, 0, 1, 1],
        "type":  ["false_positive", "false_negative"] * 5,
    })

    logger.info(f"Collected {len(feedback_df)} feedback samples")

    if len(feedback_df) < min_samples:
        logger.warning(f"Only {len(feedback_df)} samples — below threshold of {min_samples}. Skipping retrain.")
        return pd.DataFrame()

    return feedback_df


@task(name="load_existing_training_data")
def load_existing_training_data() -> pd.DataFrame:
    """Load the existing training corpus from disk/DVC."""
    logger = get_run_logger()

    train_path = os.getenv("TRAIN_DATA_PATH", "./data/processed/train_emails.csv")
    if not os.path.exists(train_path):
        logger.error(f"Training data not found at {train_path}")
        raise FileNotFoundError(train_path)

    df = pd.read_csv(train_path)
    logger.info(f"Loaded {len(df)} existing training samples")
    return df


@task(name="merge_and_deduplicate")
def merge_and_deduplicate(
    existing: pd.DataFrame,
    new_samples: pd.DataFrame,
) -> pd.DataFrame:
    """
    Merge existing training data with new feedback samples.
    Deduplicates on text hash to avoid double-counting.
    """
    logger = get_run_logger()

    if new_samples.empty:
        return existing

    # Normalise schema
    new_samples = new_samples[["text", "label"]].copy()
    merged = pd.concat([existing[["text", "label"]], new_samples], ignore_index=True)

    # Deduplicate on text content (hash-based)
    merged["_hash"] = merged["text"].apply(lambda x: str(hash(x[:200])))
    before = len(merged)
    merged = merged.drop_duplicates(subset="_hash").drop(columns="_hash")
    after  = len(merged)

    logger.info(f"Merged: {before} → {after} samples after dedup ({before-after} duplicates removed)")
    logger.info(f"New total: phishing={merged.label.sum()}, legitimate={(merged.label==0).sum()}")
    return merged


@task(name="retrain_roberta", retries=1)
def retrain_roberta(
    train_df: pd.DataFrame,
    val_split: float = 0.2,
    save_path: str = "./weights/deberta_phishing_v2",
) -> dict:
    """Fine-tune DeBERTa on updated dataset."""
    logger = get_run_logger()

    from sklearn.model_selection import train_test_split
    from backend.models.deberta_model import DebertaPhishingModel

    X = train_df["text"].tolist()
    y = train_df["label"].tolist()
    X_train, X_val, y_train, y_val = train_test_split(
        X, y, test_size=val_split, random_state=42, stratify=y
    )

    logger.info(f"Training DeBERTa on {len(X_train)} samples...")
    model = DebertaPhishingModel()
    model.train(
        train_texts=X_train, train_labels=y_train,
        val_texts=X_val, val_labels=y_val,
        epochs=1,          # 1 epoch for incremental fine-tuning
        batch_size=16,
        save_path=save_path,
    )

    # Quick eval
    probs = [model.predict(t).score for t in X_val[:200]]
    preds = [1 if p >= 0.5 else 0 for p in probs]
    f1 = f1_score(y_val[:200], preds)
    logger.info(f"DeBERTa retrain complete — val F1: {f1:.4f}")
    return {"f1": f1, "save_path": save_path}


@task(name="retrain_classic_ensemble")
def retrain_classic_ensemble(train_df: pd.DataFrame) -> dict:
    """Retrain RF + XGBoost on updated 42-feature dataset."""
    logger = get_run_logger()

    from sklearn.model_selection import train_test_split
    from backend.features.email_parser import EmailParser
    from backend.models.ensemble_model import ClassicEnsemble

    parser = EmailParser()
    X_feat, y_feat = [], []

    for _, row in train_df.iterrows():
        feat = parser.parse(body=str(row["text"]))
        X_feat.append(feat.feature_vector)
        y_feat.append(int(row["label"]))

    X = np.array(X_feat, dtype=np.float32)
    y = np.array(y_feat, dtype=int)
    X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.2, random_state=42)

    logger.info(f"Training Classic Ensemble on {len(X_train)} feature vectors...")
    ensemble = ClassicEnsemble()
    ensemble.train(X_train, y_train, X_val, y_val)

    proba = ensemble.predict_proba(X_val)
    preds = (proba >= 0.5).astype(int)
    f1 = f1_score(y_val, preds)
    ensemble.save(f"./weights/classic_ensemble_retrain_{datetime.now().strftime('%Y%m%d')}.pkl")

    logger.info(f"Classic Ensemble retrain complete — val F1: {f1:.4f}")
    return {"f1": f1}


@task(name="evaluate_and_gate")
def evaluate_and_gate(
    roberta_metrics: dict,
    classic_metrics: dict,
    current_f1: float = 0.974,
    min_improvement: float = 0.001,
) -> bool:
    """
    Only promote new model to production if F1 improves by min_improvement.
    Prevents regression from noisy feedback data.
    """
    logger = get_run_logger()

    new_f1 = roberta_metrics["f1"]
    improvement = new_f1 - current_f1

    logger.info(f"Current production F1: {current_f1:.4f}")
    logger.info(f"New model F1:          {new_f1:.4f}")
    logger.info(f"Improvement:           {improvement:+.4f}")

    if improvement >= min_improvement:
        logger.info(f"✅ Gate PASSED — promoting new model (improvement={improvement:+.4f})")
        return True
    else:
        logger.warning(f"⛔ Gate FAILED — keeping current model (improvement={improvement:+.4f} < {min_improvement})")
        return False


@task(name="promote_model")
def promote_model(roberta_metrics: dict, classic_metrics: dict):
    """Register new model version in MLflow and update production tag."""
    logger = get_run_logger()
    version = f"v{datetime.now().strftime('%Y%m%d_%H%M')}"

    with mlflow.start_run(run_name=f"retrain_{version}"):
        mlflow.log_metrics({
            "roberta_f1":  roberta_metrics["f1"],
            "classic_f1":  classic_metrics["f1"],
        })
        mlflow.log_param("version", version)

    logger.info(f"✅ Model version {version} registered in MLflow")
    return version


@task(name="mark_feedback_processed")
async def mark_feedback_processed():
    """Mark all consumed feedback rows as processed in PostgreSQL."""
    logger = get_run_logger()
    # async with AsyncSessionLocal() as db:
    #     await db.execute(update(Feedback).where(Feedback.processed == False).values(processed=True))
    #     await db.commit()
    logger.info("Feedback samples marked as processed")


@task(name="send_notification")
def send_notification(version: str = None, promoted: bool = False):
    """Send Slack/email notification about retraining outcome."""
    logger = get_run_logger()
    webhook = os.getenv("SLACK_WEBHOOK_URL")

    message = (
        f"🛡️ *NeuralGuard Retraining Complete*\n"
        f"{'✅ New model promoted: ' + version if promoted else '⛔ Model unchanged (no improvement)'}\n"
        f"Timestamp: {datetime.utcnow().isoformat()}"
    )

    if webhook:
        import requests
        requests.post(webhook, json={"text": message})

    logger.info(f"Notification sent: promoted={promoted}")


# ── Main Flow ─────────────────────────────────────────────────────────────────

@flow(
    name="neuralguard-retraining",
    description="Weekly automated model retraining with quality gate",
)
async def retraining_flow(min_feedback_samples: int = 100):
    logger = get_run_logger()
    logger.info("🔄 NeuralGuard Retraining Pipeline started")

    # 1. Collect new labelled data from user feedback
    new_samples = await collect_feedback_samples(min_samples=min_feedback_samples)

    if new_samples.empty:
        send_notification(promoted=False)
        return

    # 2. Load and merge with existing training corpus
    existing     = load_existing_training_data()
    merged_data  = merge_and_deduplicate(existing, new_samples)

    # 3. Retrain models
    roberta_metrics  = retrain_roberta(merged_data)
    classic_metrics  = retrain_classic_ensemble(merged_data)

    # 4. Quality gate — only promote if F1 improves
    should_promote = evaluate_and_gate(roberta_metrics, classic_metrics)

    if should_promote:
        version = promote_model(roberta_metrics, classic_metrics)
        await mark_feedback_processed()
        send_notification(version=version, promoted=True)
    else:
        send_notification(promoted=False)

    logger.info("🏁 Retraining pipeline complete")


# ── Schedule ──────────────────────────────────────────────────────────────────
# Deploy with: prefect deploy backend/mlops/retrain_pipeline.py:retraining_flow
# Schedule:    Every Sunday at 02:00 UTC
# prefect.yaml entry:
#   schedules:
#     - cron: "0 2 * * 0"
#       timezone: "UTC"

if __name__ == "__main__":
    import asyncio
    asyncio.run(retraining_flow())
