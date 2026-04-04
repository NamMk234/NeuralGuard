# notebooks/04_xai_analysis.py
"""
NeuralGuard — XAI Analysis & Visualisation Notebook

Generates:
  1. SHAP beeswarm plot (global feature importance)
  2. SHAP waterfall plot (single prediction explanation)
  3. LIME word-level highlighting for example emails
  4. Feature importance comparison: RF vs XGBoost
  5. False positive/negative deep-dive with SHAP

Run: python notebooks/04_xai_analysis.py
     Or copy cells into Jupyter notebook.
"""

import shap
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from sklearn.inspection import permutation_importance
import sys, os
sys.path.insert(0, os.path.abspath(".."))

from backend.features.email_parser import EmailParser
from backend.models.roberta_model import RoBERTaPhishingModel
from backend.models.ensemble_model import ClassicEnsemble
from backend.explainability.xai_engine import LIMETextExplainer


# ─────────────────────────────────────────────────────────────────────────────
# Setup
# ─────────────────────────────────────────────────────────────────────────────
print("Loading models and test data...")

parser  = EmailParser()
roberta = RoBERTaPhishingModel(model_path="../weights/roberta_phishing_v1")
classic = ClassicEnsemble()
classic.load("../weights/classic_ensemble_v1.pkl")

test_df = pd.read_csv("../data/processed/test_emails.csv").sample(n=500, random_state=42)

# Build feature matrix
X_test, y_test = [], []
texts = []
for _, row in test_df.iterrows():
    feat = parser.parse(subject=row.get("subject",""), body=row.get("body",""))
    X_test.append(feat.feature_vector)
    y_test.append(int(row["label"]))
    texts.append(feat.combined_text)

X_test = np.array(X_test, dtype=np.float32)

FEATURE_NAMES = [
    "urgency_score", "financial_score", "anomalous_greeting", "reply_to_mismatch",
    "sender_domain_mismatch", "dkim_present", "spf_present", "has_html",
    "has_attachment", "has_form", "has_hidden_text", "has_http_url",
    "subject_urgency", "subject_has_emoji", "url_count", "unique_domains",
    "image_count", "exclamation_count", "question_count", "caps_ratio",
    "avg_word_length", "char_entropy", "body_length", "subject_length",
    "tld_xyz", "tld_ru", "tld_tk", "has_ip_url", "url_has_login",
    "url_has_verify", "url_has_secure", "url_has_account", "url_has_suspend",
    "url_has_update", "url_is_http", "many_urls", "no_urls", "many_images",
    "many_exclamations", "high_caps", "high_entropy", "short_body",
]


# ─────────────────────────────────────────────────────────────────────────────
# 1. SHAP — Global Feature Importance (Tree Explainer on RF)
# ─────────────────────────────────────────────────────────────────────────────
print("\n── SHAP: Global Feature Importance ──────────────────────────────────")

explainer  = shap.TreeExplainer(classic.rf_calibrated.estimator)
shap_values = explainer.shap_values(X_test)
phish_shap  = shap_values[1] if isinstance(shap_values, list) else shap_values

# Beeswarm plot
plt.figure(figsize=(10, 8))
shap.summary_plot(
    phish_shap,
    X_test,
    feature_names=FEATURE_NAMES,
    plot_type="beeswarm",
    show=False,
    max_display=20,
)
plt.title("SHAP Feature Importance — NeuralGuard (Phishing Class)", fontsize=14, fontweight="bold")
plt.tight_layout()
plt.savefig("../data/processed/shap_beeswarm.png", dpi=150, bbox_inches="tight")
plt.close()
print("Saved: data/processed/shap_beeswarm.png")

# Bar chart (mean |SHAP|)
mean_shap = np.abs(phish_shap).mean(axis=0)
sorted_idx = np.argsort(mean_shap)[::-1][:15]

plt.figure(figsize=(10, 6))
colors = ["#ff3d6b" if mean_shap[i] > 0.05 else "#3882ff" for i in sorted_idx]
plt.barh([FEATURE_NAMES[i] for i in sorted_idx[::-1]],
         mean_shap[sorted_idx[::-1]], color=colors[::-1])
plt.xlabel("Mean |SHAP Value|", fontsize=12)
plt.title("Top 15 Features by Mean SHAP Value", fontsize=14, fontweight="bold")
plt.tight_layout()
plt.savefig("../data/processed/shap_bar.png", dpi=150, bbox_inches="tight")
plt.close()
print("Saved: data/processed/shap_bar.png")


# ─────────────────────────────────────────────────────────────────────────────
# 2. SHAP — Single Prediction Waterfall
# ─────────────────────────────────────────────────────────────────────────────
print("\n── SHAP: Single Prediction Explanation ──────────────────────────────")

# Pick the highest-confidence phishing example
phish_idx = np.argmax(classic.predict_proba(X_test) * (np.array(y_test) == 1))
sample = X_test[phish_idx:phish_idx+1]

shap_exp = shap.Explanation(
    values=phish_shap[phish_idx],
    base_values=explainer.expected_value[1],
    data=sample[0],
    feature_names=FEATURE_NAMES,
)

plt.figure()
shap.waterfall_plot(shap_exp, show=False, max_display=15)
plt.title("SHAP Waterfall — Single Phishing Email", fontsize=12)
plt.tight_layout()
plt.savefig("../data/processed/shap_waterfall.png", dpi=150, bbox_inches="tight")
plt.close()
print("Saved: data/processed/shap_waterfall.png")


# ─────────────────────────────────────────────────────────────────────────────
# 3. LIME — Word-Level Text Explanation
# ─────────────────────────────────────────────────────────────────────────────
print("\n── LIME: Word-Level Explanation ─────────────────────────────────────")

def roberta_predict_fn(text_list):
    results = []
    for t in text_list:
        p = roberta.predict(t).score
        results.append([1 - p, p])
    return np.array(results)

lime_explainer = LIMETextExplainer(predict_fn=roberta_predict_fn, num_features=15, num_samples=500)

# Explain a phishing email
phish_texts = [t for t, y in zip(texts, y_test) if y == 1]
sample_text = phish_texts[0]

lime_exp = lime_explainer.explain(sample_text)
print("Top phishing words (LIME):")
for word, weight in sorted(lime_exp.word_weights, key=lambda x: -x[1])[:10]:
    bar = "█" * int(abs(weight) * 30)
    sign = "+" if weight > 0 else "-"
    print(f"  {sign}{bar} '{word}' ({weight:+.3f})")


# ─────────────────────────────────────────────────────────────────────────────
# 4. False Positive Analysis
# ─────────────────────────────────────────────────────────────────────────────
print("\n── False Positive Analysis ──────────────────────────────────────────")

probs = classic.predict_proba(X_test)
preds = (probs >= 0.5).astype(int)

fp_mask = (np.array(y_test) == 0) & (preds == 1)
fp_indices = np.where(fp_mask)[0]
print(f"False positives: {len(fp_indices)}")

if len(fp_indices) > 0:
    fp_shap = phish_shap[fp_indices]
    top_fp_features = np.abs(fp_shap).mean(axis=0).argsort()[::-1][:5]
    print("Top features causing false positives:")
    for i in top_fp_features:
        print(f"  {FEATURE_NAMES[i]}: mean SHAP = {fp_shap[:, i].mean():+.4f}")

print("\n✅  XAI analysis complete.")
print("    Visualisations saved to data/processed/")
print("    Use these plots in your dissertation Chapter 4 (Evaluation).")
