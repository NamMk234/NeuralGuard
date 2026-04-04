#!/usr/bin/env python3
# scripts/download_datasets.py
"""
NeuralGuard — Dataset Download & Preparation Script

Downloads and prepares all training datasets:
  1. Enron Email Dataset       (legitimate emails)
  2. PhishTank URL feed        (phishing URLs — requires free API key)
  3. SpamAssassin corpus       (spam/ham emails)
  4. CEAS 2008 Spam corpus     (additional phishing samples)

Nazario Phishing Corpus:
  ⚠ Manual download required (terms of use):
  https://monkey.org/~jose/phishing/

Brand ImageNet for logo training:
  ⚠ Use torchvision datasets or manually collect brand logos.

Run: python scripts/download_datasets.py
"""

import os
import sys
import json
import zipfile
import tarfile
import hashlib
import urllib.request
from pathlib import Path

DATA_DIR = Path("data/raw")
DATA_DIR.mkdir(parents=True, exist_ok=True)

PROCESSED_DIR = Path("data/processed")
PROCESSED_DIR.mkdir(parents=True, exist_ok=True)


# ── Helpers ───────────────────────────────────────────────────────────────────

def download(url: str, dest: Path, description: str = ""):
    if dest.exists():
        print(f"  ✅ Already downloaded: {dest.name}")
        return
    print(f"  ⬇  Downloading {description or dest.name}...")
    try:
        urllib.request.urlretrieve(url, dest, _progress_hook)
        print(f"\n  ✅ Saved: {dest}")
    except Exception as e:
        print(f"\n  ❌ Failed: {e}")


def _progress_hook(count, block_size, total_size):
    if total_size > 0:
        pct = min(count * block_size * 100 // total_size, 100)
        print(f"\r     {pct}%", end="", flush=True)


def print_section(title: str):
    print(f"\n{'─'*55}")
    print(f"  {title}")
    print(f"{'─'*55}")


# ── 1. Enron Email Dataset ────────────────────────────────────────────────────

def download_enron():
    print_section("1. Enron Email Dataset (legitimate emails)")

    # Enron is hosted on CMU — use the cleaned version
    enron_url  = "https://www.cs.cmu.edu/~./enron/enron_mail_20150507.tar.gz"
    enron_dest = DATA_DIR / "enron_mail_20150507.tar.gz"

    print("  The Enron dataset is ~432MB. This may take a few minutes.")
    print(f"  Destination: {enron_dest}")
    print()
    print("  ⚠  CMU server may be slow or unavailable.")
    print("  Alternative: https://www.kaggle.com/datasets/wcukierski/enron-email-dataset")
    print()

    choice = input("  Download now? [y/N]: ").strip().lower()
    if choice == "y":
        download(enron_url, enron_dest, "Enron corpus")
    else:
        print("  Skipped. Manually download and place at data/raw/enron_mail_20150507.tar.gz")


# ── 2. PhishTank URLs ─────────────────────────────────────────────────────────

def download_phishtank():
    print_section("2. PhishTank Phishing URLs")

    print("  PhishTank requires a free API key.")
    print("  Register at: https://www.phishtank.com/developer_info.php")
    print()

    api_key = input("  Enter your PhishTank API key (or press Enter to skip): ").strip()

    if not api_key:
        print("  Skipped. Download manually from https://data.phishtank.com/data/")
        print("  Save as: data/raw/phishtank_urls.csv")
        return

    url  = f"http://data.phishtank.com/data/{api_key}/online-valid.csv"
    dest = DATA_DIR / "phishtank_urls.csv"
    download(url, dest, "PhishTank verified phishing URLs")


# ── 3. SpamAssassin Corpus ────────────────────────────────────────────────────

def download_spamassassin():
    print_section("3. SpamAssassin Public Corpus")

    base_url = "https://spamassassin.apache.org/old/publiccorpus/"
    files = [
        ("20030228_easy_ham.tar.bz2",  "Easy ham (legitimate)"),
        ("20030228_hard_ham.tar.bz2",  "Hard ham (tricky legitimate)"),
        ("20030228_spam.tar.bz2",      "Spam emails"),
        ("20030228_spam_2.tar.bz2",    "More spam emails"),
    ]

    for filename, description in files:
        dest = DATA_DIR / filename
        download(f"{base_url}{filename}", dest, description)


# ── 4. CEAS 2008 Dataset ──────────────────────────────────────────────────────

def download_ceas():
    print_section("4. CEAS 2008 Spam Dataset")
    print("  CEAS 2008 dataset requires manual download.")
    print("  Source: http://www.ceas.cc/2008/")
    print("  Alternative: Kaggle — search 'CEAS 2008 spam'")
    print("  Save CSV as: data/raw/ceas_emails.csv (columns: text, label)")


# ── 5. Nazario Phishing Corpus ────────────────────────────────────────────────

def explain_nazario():
    print_section("5. Nazario Phishing Corpus ⚠ Manual Download Required")
    print()
    print("  The Nazario corpus is the primary phishing training source.")
    print("  It requires manual download due to terms of use:")
    print()
    print("    URL:    https://monkey.org/~jose/phishing/")
    print("    Format: .mbox files → convert to CSV")
    print()
    print("  After downloading, convert with:")
    print("    python scripts/convert_mbox_to_csv.py \\")
    print("      --input  data/raw/phishing3.mbox \\")
    print("      --output data/raw/nazario_phishing.csv")
    print()
    print("  Required columns: text (email body), label (always 1)")


# ── 6. Create train/val/test splits ──────────────────────────────────────────

def create_splits():
    print_section("6. Creating Train/Val/Test Splits")

    nazario_path = DATA_DIR / "nazario_phishing.csv"
    enron_path   = DATA_DIR / "enron_legitimate.csv"

    if not nazario_path.exists() or not enron_path.exists():
        print("  ⚠  Skipping splits — datasets not downloaded yet.")
        print(f"     Need: {nazario_path}")
        print(f"     Need: {enron_path}")
        return

    try:
        import pandas as pd
        from sklearn.model_selection import train_test_split

        phish = pd.read_csv(nazario_path).sample(n=11500, random_state=42)
        legit = pd.read_csv(enron_path).sample(n=11500, random_state=42)
        phish["label"] = 1
        legit["label"] = 0

        df = pd.concat([phish, legit]).sample(frac=1, random_state=42)

        train, temp = train_test_split(df, test_size=0.4, stratify=df["label"], random_state=42)
        val, test   = train_test_split(temp, test_size=0.5, stratify=temp["label"], random_state=42)

        train.to_csv(PROCESSED_DIR / "train_emails.csv", index=False)
        val.to_csv(  PROCESSED_DIR / "val_emails.csv",   index=False)
        test.to_csv( PROCESSED_DIR / "test_emails.csv",  index=False)

        print(f"  ✅ Train: {len(train):,} | Val: {len(val):,} | Test: {len(test):,}")
        print(f"  Saved to: {PROCESSED_DIR}/")

    except ImportError:
        print("  ⚠  pandas/sklearn not installed. Run 'pip install -r requirements.txt' first.")


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    print("\n🛡️  NeuralGuard Dataset Preparation")
    print("=" * 55)
    print(f"  Output directory: {DATA_DIR.absolute()}")

    download_enron()
    download_phishtank()
    download_spamassassin()
    download_ceas()
    explain_nazario()
    create_splits()

    print("\n" + "=" * 55)
    print("  Dataset preparation complete.")
    print()
    print("  Expected files in data/raw/:")
    for f in [
        "nazario_phishing.csv   ← MANUAL download required",
        "enron_legitimate.csv   ← from Enron corpus",
        "phishtank_urls.csv     ← from PhishTank API",
        "spamassassin_ham.csv   ← from SpamAssassin",
    ]:
        path = DATA_DIR / f.split()[0]
        status = "✅" if path.exists() else "⬜"
        print(f"    {status} {f}")
    print()
    print("  Next: python notebooks/01_deberta_training.py")


if __name__ == "__main__":
    main()
