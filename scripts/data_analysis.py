#!/usr/bin/env python3
# scripts/data_analysis.py
"""
NeuralGuard — Exploratory Data Analysis (EDA) Script

Analyses the training datasets and produces:
  1. Class distribution plots
  2. Email length distributions
  3. URL statistics
  4. Feature correlation heatmap
  5. Top phishing keywords (TF-IDF)
  6. Dataset quality report

Run: python scripts/data_analysis.py
"""

import sys, os
sys.path.insert(0, os.path.abspath(".."))

import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")   # non-interactive backend
import matplotlib.pyplot as plt
import matplotlib.cm as cm
from collections import Counter
from pathlib import Path

OUTPUT_DIR = Path("../data/processed/eda_plots")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

print("\n📊 NeuralGuard — Exploratory Data Analysis")
print("=" * 55)


# ── Load data ─────────────────────────────────────────────────────────────────
def load_dataset() -> pd.DataFrame:
    train_path = Path("../data/processed/train_emails.csv")
    if train_path.exists():
        df = pd.read_csv(train_path)
        print(f"Loaded training set: {len(df):,} samples")
        return df

    # Generate synthetic data for demo if real data not yet available
    print("⚠  Training data not found — generating synthetic demo data...")
    rng = np.random.default_rng(42)

    rows = []
    for i in range(500):
        is_phish = i < 250
        if is_phish:
            body = " ".join(rng.choice(
                ["URGENT", "verify", "immediately", "suspended", "click", "account", "now"],
                size=rng.integers(20, 80)
            ))
        else:
            body = " ".join(rng.choice(
                ["meeting", "please", "thank", "project", "update", "schedule", "review"],
                size=rng.integers(30, 100)
            ))
        rows.append({"text": body, "label": int(is_phish),
                     "subject": "URGENT test" if is_phish else "Project update"})

    return pd.DataFrame(rows)


df = load_dataset()


# ── 1. Class distribution ─────────────────────────────────────────────────────
print("\n── 1. Class Distribution ─────────────────────────────────────────────")
phish_n = (df["label"] == 1).sum()
legit_n = (df["label"] == 0).sum()
total   = len(df)
print(f"  Phishing:   {phish_n:>6,} ({phish_n/total*100:.1f}%)")
print(f"  Legitimate: {legit_n:>6,} ({legit_n/total*100:.1f}%)")
print(f"  Total:      {total:>6,}")
print(f"  Balance:    {'Balanced ✅' if abs(phish_n - legit_n) / total < 0.05 else 'Imbalanced ⚠️'}")

fig, ax = plt.subplots(figsize=(5, 3))
bars = ax.bar(["Phishing", "Legitimate"], [phish_n, legit_n],
              color=["#ff3d6b", "#00c896"], edgecolor="none")
for bar, count in zip(bars, [phish_n, legit_n]):
    ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 20,
            f"{count:,}", ha="center", fontsize=9)
ax.set_title("Class Distribution", fontweight="bold")
ax.set_facecolor("#0c0f1e"); fig.patch.set_facecolor("#05060f")
ax.tick_params(colors="white"); ax.title.set_color("white")
for spine in ax.spines.values(): spine.set_color("#1a2440")
plt.tight_layout()
plt.savefig(OUTPUT_DIR / "class_distribution.png", dpi=120, facecolor=fig.get_facecolor())
plt.close()
print("  Saved: class_distribution.png")


# ── 2. Email length distribution ──────────────────────────────────────────────
print("\n── 2. Email Length Distribution ──────────────────────────────────────")
df["word_count"] = df["text"].fillna("").str.split().str.len()

for label, name, color in [(1, "Phishing", "#ff3d6b"), (0, "Legitimate", "#00c896")]:
    subset = df[df["label"] == label]["word_count"]
    print(f"  {name}: median={subset.median():.0f} words, "
          f"mean={subset.mean():.0f}, max={subset.max()}")

fig, ax = plt.subplots(figsize=(7, 3))
for label, name, color in [(1, "Phishing", "#ff3d6b"), (0, "Legitimate", "#00c896")]:
    subset = df[df["label"] == label]["word_count"].clip(0, 500)
    ax.hist(subset, bins=40, alpha=0.6, label=name, color=color)
ax.set_xlabel("Word Count", color="white")
ax.set_ylabel("Count", color="white")
ax.set_title("Email Length Distribution", fontweight="bold", color="white")
ax.legend(); ax.set_facecolor("#0c0f1e"); fig.patch.set_facecolor("#05060f")
ax.tick_params(colors="white")
for spine in ax.spines.values(): spine.set_color("#1a2440")
plt.tight_layout()
plt.savefig(OUTPUT_DIR / "length_distribution.png", dpi=120, facecolor=fig.get_facecolor())
plt.close()
print("  Saved: length_distribution.png")


# ── 3. Top phishing keywords ──────────────────────────────────────────────────
print("\n── 3. Top Phishing Keywords (TF-IDF) ─────────────────────────────────")
from sklearn.feature_extraction.text import TfidfVectorizer

phish_texts = df[df["label"] == 1]["text"].fillna("").tolist()
legit_texts  = df[df["label"] == 0]["text"].fillna("").tolist()

if phish_texts and legit_texts:
    all_texts  = phish_texts + legit_texts
    all_labels = [1] * len(phish_texts) + [0] * len(legit_texts)

    vec   = TfidfVectorizer(max_features=500, stop_words="english", ngram_range=(1,2))
    tfidf = vec.fit_transform(all_texts)
    names = vec.get_feature_names_out()

    phish_mean = tfidf[: len(phish_texts)].mean(axis=0).A1
    legit_mean  = tfidf[len(phish_texts):].mean(axis=0).A1
    diff        = phish_mean - legit_mean

    top_phish = [(names[i], diff[i]) for i in diff.argsort()[::-1][:10]]
    print("  Top phishing keywords (highest TF-IDF diff):")
    for kw, score in top_phish:
        print(f"    {kw:<25} +{score:.4f}")


# ── 4. Feature correlation (sample) ──────────────────────────────────────────
print("\n── 4. Feature Correlation Summary ────────────────────────────────────")
try:
    from backend.features.feature_engineering import FeatureEngineer, FEATURE_NAMES
    from backend.features.email_parser import EmailParser

    fe     = FeatureEngineer()
    parser = EmailParser()
    sample = df.sample(min(200, len(df)), random_state=42)

    X, y = [], []
    for _, row in sample.iterrows():
        feat = fe.extract(body=str(row.get("text", "")))
        X.append(feat)
        y.append(int(row["label"]))

    X = np.array(X)
    y = np.array(y)

    # Correlation of each feature with label
    correlations = [np.corrcoef(X[:, i], y)[0, 1] for i in range(42)]
    top_corr     = sorted(zip(FEATURE_NAMES, correlations), key=lambda x: -abs(x[1]))[:8]
    print("  Top features correlated with phishing label:")
    for name, corr in top_corr:
        sign = "+" if corr > 0 else ""
        print(f"    {name:<35} r={sign}{corr:.3f}")

except Exception as e:
    print(f"  Skipped (models not trained): {e}")


# ── 5. Summary report ─────────────────────────────────────────────────────────
print("\n── Dataset Quality Report ───────────────────────────────────────────")
print(f"  Total samples:        {total:>7,}")
print(f"  Phishing:             {phish_n:>7,} ({phish_n/total*100:.1f}%)")
print(f"  Legitimate:           {legit_n:>7,} ({legit_n/total*100:.1f}%)")
print(f"  Avg word count:       {df['word_count'].mean():>7.0f}")
print(f"  Empty emails:         {(df['word_count'] == 0).sum():>7,}")
print(f"  Very short (<10 words):{(df['word_count'] < 10).sum():>6,}")

print(f"\n  EDA plots saved to: {OUTPUT_DIR.absolute()}/")
print("\n✅  EDA complete. Review plots before starting model training.")
