# notebooks/06_error_analysis.py
"""
NeuralGuard — Error Analysis Notebook

Deep dive into false positives and false negatives to understand:
  1. What types of legitimate emails get incorrectly flagged
  2. What types of phishing emails escape detection
  3. Which features drive the misclassification
  4. Actionable insights for model improvement

Run after training: python notebooks/06_error_analysis.py
"""

import sys, os
sys.path.insert(0, os.path.abspath(".."))

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from sklearn.metrics import confusion_matrix, classification_report
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

from backend.models.roberta_model import RoBERTaPhishingModel
from backend.features.email_parser import EmailParser
from backend.features.feature_engineering import FeatureEngineer, FEATURE_NAMES


# ─────────────────────────────────────────────────────────────────────────────
# 1. LOAD MODELS AND TEST DATA
# ─────────────────────────────────────────────────────────────────────────────
print("Loading models and test data...")

roberta = RoBERTaPhishingModel(model_path="../weights/roberta_phishing_v1")
parser  = EmailParser()
fe      = FeatureEngineer()

test_df = pd.read_csv("../data/processed/test_emails.csv")
print(f"Test samples: {len(test_df):,}")

# Get predictions
print("Running predictions...")
probs, preds, y_true, texts = [], [], [], []

for _, row in test_df.iterrows():
    feat = parser.parse(subject=row.get("subject",""), body=row.get("body",""))
    p    = roberta.predict(feat.combined_text).score
    probs.append(p)
    preds.append(1 if p >= 0.5 else 0)
    y_true.append(int(row["label"]))
    texts.append(feat.combined_text)

probs  = np.array(probs)
preds  = np.array(preds)
y_true = np.array(y_true)


# ─────────────────────────────────────────────────────────────────────────────
# 2. CONFUSION MATRIX
# ─────────────────────────────────────────────────────────────────────────────
print("\n── Confusion Matrix ─────────────────────────────────────────────────")
cm = confusion_matrix(y_true, preds)
tn, fp, fn, tp = cm.ravel()

print(f"  True  Positives (correct phishing):    {tp:>5,} ({tp/(tp+fn)*100:.1f}% catch rate)")
print(f"  True  Negatives (correct legitimate):  {tn:>5,} ({tn/(tn+fp)*100:.1f}% specificity)")
print(f"  False Positives (legit flagged):        {fp:>5,} ({fp/(fp+tn)*100:.2f}% FPR)")
print(f"  False Negatives (phishing missed):      {fn:>5,} ({fn/(fn+tp)*100:.2f}% FNR)")
print()
print(classification_report(y_true, preds, target_names=["Legitimate", "Phishing"]))


# ─────────────────────────────────────────────────────────────────────────────
# 3. FALSE POSITIVE ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────
print("\n── False Positive Analysis (legitimate flagged as phishing) ──────────")

fp_mask   = (y_true == 0) & (preds == 1)
fp_indices = np.where(fp_mask)[0]
fp_probs   = probs[fp_indices]
fp_texts   = [texts[i] for i in fp_indices]

print(f"  Total false positives: {len(fp_indices)}")
print(f"  Avg phishing score:    {fp_probs.mean():.3f}")
print(f"  Score range:           {fp_probs.min():.3f} – {fp_probs.max():.3f}")

# Categorise FPs
fp_df = pd.DataFrame({
    "text":  fp_texts,
    "score": fp_probs,
    "index": fp_indices,
})

# Look for common patterns in FPs
if len(fp_df) > 0:
    print("\n  Top 5 false positives (most confident wrong predictions):")
    for _, row in fp_df.nlargest(min(5, len(fp_df)), "score").iterrows():
        preview = row["text"][:100].replace("\n", " ")
        print(f"    [{row['score']:.3f}] {preview}...")


# ─────────────────────────────────────────────────────────────────────────────
# 4. FALSE NEGATIVE ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────
print("\n── False Negative Analysis (phishing missed) ────────────────────────")

fn_mask    = (y_true == 1) & (preds == 0)
fn_indices = np.where(fn_mask)[0]
fn_probs   = probs[fn_indices]
fn_texts   = [texts[i] for i in fn_indices]

print(f"  Total false negatives: {len(fn_indices)}")
if len(fn_probs) > 0:
    print(f"  Avg phishing score:    {fn_probs.mean():.3f}")
    print(f"  Score range:           {fn_probs.min():.3f} – {fn_probs.max():.3f}")

    fn_df = pd.DataFrame({"text": fn_texts, "score": fn_probs})
    print("\n  Top 5 false negatives (hardest phishing to detect):")
    for _, row in fn_df.nsmallest(min(5, len(fn_df)), "score").iterrows():
        preview = row["text"][:100].replace("\n", " ")
        print(f"    [{row['score']:.3f}] {preview}...")


# ─────────────────────────────────────────────────────────────────────────────
# 5. FEATURE ANALYSIS OF MISCLASSIFICATIONS
# ─────────────────────────────────────────────────────────────────────────────
print("\n── Feature Analysis of Misclassifications ───────────────────────────")

def get_feature_vectors(indices):
    vecs = []
    for i in indices:
        row  = test_df.iloc[i]
        feat = parser.parse(subject=row.get("subject",""), body=row.get("body",""))
        vec  = fe.extract(
            subject=row.get("subject",""),
            sender=row.get("sender",""),
            body=row.get("body",""),
        )
        vecs.append(vec)
    return np.array(vecs) if vecs else np.zeros((0, 42))

fp_features = get_feature_vectors(fp_indices)
fn_features = get_feature_vectors(fn_indices)
all_features = get_feature_vectors(range(min(500, len(test_df))))  # sample for comparison

if len(fp_features) > 0:
    print("\n  Top features in false positives (why legit emails got flagged):")
    fp_means   = fp_features.mean(axis=0)
    all_means  = all_features.mean(axis=0)
    fp_elevated = sorted(
        [(FEATURE_NAMES[i], fp_means[i], all_means[i])
         for i in range(42) if fp_means[i] > all_means[i] + 0.1],
        key=lambda x: -(x[1] - x[2])
    )[:5]
    for name, fp_val, all_val in fp_elevated:
        print(f"    {name:<35} FP: {fp_val:.3f}  All: {all_val:.3f}  (+{fp_val-all_val:.3f})")

if len(fn_features) > 0:
    print("\n  Top features in false negatives (why phishing escaped detection):")
    fn_means    = fn_features.mean(axis=0)
    fn_low      = sorted(
        [(FEATURE_NAMES[i], fn_means[i])
         for i in range(42) if fn_means[i] < 0.2],
        key=lambda x: x[1]
    )[:5]
    for name, val in fn_low:
        print(f"    {name:<35} Score: {val:.3f}  ← suspiciously low")


# ─────────────────────────────────────────────────────────────────────────────
# 6. THRESHOLD ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────
print("\n── Threshold Analysis ───────────────────────────────────────────────")
thresholds = np.linspace(0.1, 0.95, 18)

rows = []
for t in thresholds:
    p = (probs >= t).astype(int)
    from sklearn.metrics import precision_score, recall_score, f1_score
    try:
        rows.append({
            "threshold": round(t, 2),
            "f1":        round(f1_score(y_true, p), 4),
            "precision": round(precision_score(y_true, p, zero_division=0), 4),
            "recall":    round(recall_score(y_true, p, zero_division=0), 4),
            "fp":        int(((y_true==0) & (p==1)).sum()),
            "fn":        int(((y_true==1) & (p==0)).sum()),
        })
    except Exception:
        continue

thresh_df = pd.DataFrame(rows)
print(thresh_df.to_string(index=False))
best_row   = thresh_df.loc[thresh_df["f1"].idxmax()]
print(f"\n  Best F1 threshold: {best_row['threshold']} (F1={best_row['f1']:.4f})")

# Save results
fp_df.to_csv("../data/processed/false_positives_analysis.csv", index=False)
if len(fn_indices) > 0:
    pd.DataFrame({"text": fn_texts, "score": fn_probs}).to_csv(
        "../data/processed/false_negatives_analysis.csv", index=False
    )

print("\n✅  Error analysis complete.")
print("    Results saved to data/processed/")
print("    Use insights to improve training data and threshold selection.")
