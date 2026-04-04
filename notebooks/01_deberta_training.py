# notebooks/01_deberta_training.py
"""
NeuralGuard — DeBERTa Training Script (Advanced Transformer)

Run as a script or copy cells into Jupyter Notebook.

Steps:
  1. Load Nazario phishing corpus + Enron email dataset
  2. Preprocess and balance classes
  3. Train DeBERTa with Focal Loss + Mixup
  4. Evaluate on held-out test set
  5. Log to MLflow and save weights
"""

import os
import sys

import mlflow
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.abspath(".."))

from backend.models.deberta_model import DebertaPhishingModel


print("Loading datasets...")

# Nazario phishing corpus (download from: https://monkey.org/~jose/phishing/)
phishing_df = pd.read_csv("../data/raw/nazario_phishing.csv")  # columns: text, label
phishing_df["label"] = 1

# Enron legitimate emails (download from: https://www.cs.cmu.edu/~./enron/)
legit_df = pd.read_csv("../data/raw/enron_legitimate.csv")
legit_df["label"] = 0

# Balance: 11,500 phishing + 11,500 legitimate = 23,000 total
phishing_df = phishing_df.sample(n=11_500, random_state=42)
legit_df = legit_df.sample(n=11_500, random_state=42)

df = pd.concat([phishing_df, legit_df]).sample(frac=1, random_state=42).reset_index(drop=True)

print(f"Total samples: {len(df)} | Phishing: {df.label.sum()} | Legitimate: {(df.label == 0).sum()}")


# Train / Val / Test split (60 / 20 / 20)
texts = df["text"].tolist()
labels = df["label"].tolist()

X_train, X_temp, y_train, y_temp = train_test_split(
    texts, labels, test_size=0.4, random_state=42, stratify=labels
)
X_val, X_test, y_val, y_test = train_test_split(
    X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp
)

print(f"Train: {len(X_train)} | Val: {len(X_val)} | Test: {len(X_test)}")


# Train DeBERTa
model = DebertaPhishingModel()

mlflow.set_experiment("neuralguard-deberta-training")
with mlflow.start_run(run_name="deberta-focal-loss-v1"):
    mlflow.log_params(
        {
            "model": "microsoft/deberta-v3-base",
            "epochs": 3,
            "batch_size": 16,
            "learning_rate": 2e-5,
            "weight_decay": 0.01,
            "warmup_steps": 500,
            "focal_gamma": 2.0,
            "mixup_alpha": 0.2,
            "label_smoothing": 0.1,
            "max_length": 256,
            "train_size": len(X_train),
        }
    )

    model.train(
        train_texts=X_train,
        train_labels=y_train,
        val_texts=X_val,
        val_labels=y_val,
        epochs=3,
        batch_size=16,
        learning_rate=2e-5,
        save_path="../weights/deberta_phishing_v1",
    )


# Evaluate on held-out test set
print("\n── Test Set Evaluation ──────────────────────────────────────────")
probs = [model.predict(t).score for t in X_test]
preds = [1 if p >= 0.5 else 0 for p in probs]

print(classification_report(y_test, preds, target_names=["Legitimate", "Phishing"]))
print(f"AUC-ROC: {roc_auc_score(y_test, probs):.4f}")
print("Confusion Matrix:")
print(confusion_matrix(y_test, preds))


# Error analysis
results_df = pd.DataFrame({"text": X_test, "true": y_test, "pred": preds, "prob": probs})

false_positives = results_df[(results_df.true == 0) & (results_df.pred == 1)]
false_negatives = results_df[(results_df.true == 1) & (results_df.pred == 0)]

print(f"\nFalse Positives (legitimate flagged as phishing): {len(false_positives)}")
print(f"False Negatives (phishing missed):                 {len(false_negatives)}")

false_positives.to_csv("../data/processed/false_positives.csv", index=False)
false_negatives.to_csv("../data/processed/false_negatives.csv", index=False)

print("\n✅ Training complete. Model saved to ../weights/deberta_phishing_v1")
print("    Next: run URL + visual training notebooks, then evaluate.")

