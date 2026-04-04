#!/usr/bin/env python3
# scripts/generate_adversarial.py
"""
NeuralGuard — Adversarial Test Set Generator

Creates a curated adversarial phishing dataset for robustness evaluation:
  1. Applies augmentation techniques (homoglyphs, synonyms, zero-width chars)
  2. Generates a balanced set of easy/medium/hard phishing samples
  3. Includes conversation hijacking and pretexting patterns
  4. Outputs a CSV ready for evaluation notebooks

Usage:
    python scripts/generate_adversarial.py
    python scripts/generate_adversarial.py --n-per-technique 50 --output data/raw/adversarial_v2.csv
"""

import sys, os, argparse, csv
sys.path.insert(0, os.path.abspath(".."))

import random
from pathlib import Path
from dataclasses import dataclass

random.seed(42)

SEED_PHISHING_EMAILS = [
    {
        "subject": "URGENT: Your PayPal account has been limited",
        "sender":  "service@paypal-security.net",
        "body":    "Dear Customer, your PayPal account has been temporarily limited due to unusual activity. Please verify your identity immediately at: http://paypa1-verify.xyz/restore",
        "urls":    ["http://paypa1-verify.xyz/restore"],
    },
    {
        "subject": "Microsoft account security alert",
        "sender":  "account-security@microsoft-alerts.net",
        "body":    "We detected suspicious sign-in activity on your Microsoft account. Verify your account now to prevent loss of access: http://microsoft-secure-login.xyz/verify",
        "urls":    ["http://microsoft-secure-login.xyz/verify"],
    },
    {
        "subject": "Your bank account requires verification",
        "sender":  "support@barclays-security-centre.com",
        "body":    "Your online banking access has been restricted. Please verify your identity within 48 hours or your account will be permanently closed. Click here: http://barclays-id-verify.ru/secure",
        "urls":    ["http://barclays-id-verify.ru/secure"],
    },
    {
        "subject": "DocuSign: You have a document ready for signature",
        "sender":  "noreply@docusign-secure.xyz",
        "body":    "A document has been shared with you and requires your signature. Please review and sign here: http://docusign-portal.xyz/sign/d/8a3f2",
        "urls":    ["http://docusign-portal.xyz/sign/d/8a3f2"],
    },
    {
        "subject": "DHL: Your parcel requires action",
        "sender":  "tracking@dhl-delivery-service.xyz",
        "body":    "Your DHL parcel could not be delivered. A customs fee of £2.99 is required. Pay here to release your package: http://dhl-customs-pay.xyz/pay",
        "urls":    ["http://dhl-customs-pay.xyz/pay"],
    },
]

TECHNIQUES_APPLIED = [
    "original",
    "homoglyph",
    "synonym",
    "noise",
    "zero_width",
    "url_variation",
    "combined",
]


def generate_adversarial_dataset(
    n_per_technique: int = 20,
    output_path: str = "../data/raw/adversarial_gpt4.csv",
):
    """Generate adversarial phishing samples using augmentation pipeline."""

    sys.path.insert(0, os.path.abspath(".."))
    from backend.features.adversarial_augmentation import AdversarialAugmenter

    augmenter = AdversarialAugmenter(augmentation_prob=1.0, seed=42)
    rows = []

    print(f"Generating adversarial dataset ({n_per_technique} per technique × {len(TECHNIQUES_APPLIED)} techniques)...")

    for technique in TECHNIQUES_APPLIED:
        for i in range(n_per_technique):
            seed_email = random.choice(SEED_PHISHING_EMAILS)
            text       = f"Subject: {seed_email['subject']}\n\n{seed_email['body']}"

            if technique == "original":
                aug_text   = text
                aug_subject = seed_email["subject"]
                aug_sender  = seed_email["sender"]
            elif technique == "combined":
                # Apply 2 techniques in sequence
                result1 = augmenter.augment_single(text, 1, technique="homoglyph")
                result2 = augmenter.augment_single(result1.augmented, 1, technique="synonym")
                aug_text    = result2.augmented
                aug_subject = seed_email["subject"]
                aug_sender  = seed_email["sender"]
            else:
                result  = augmenter.augment_single(text, 1, technique=technique)
                aug_text    = result.augmented
                aug_subject = seed_email["subject"]
                aug_sender  = seed_email["sender"]

            rows.append({
                "subject":   aug_subject,
                "sender":    aug_sender,
                "body":      aug_text[:2000],
                "urls":      "|".join(seed_email.get("urls", [])),
                "label":     1,
                "technique": technique,
                "difficulty": _assess_difficulty(technique),
                "seed_id":   SEED_PHISHING_EMAILS.index(seed_email),
            })

    # Save
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(f"\n✅  Generated {len(rows)} adversarial samples")
    print(f"   Saved to: {output_path}")
    print(f"\n   Breakdown:")
    from collections import Counter
    counts = Counter(r["technique"] for r in rows)
    for tech, count in counts.items():
        diff = _assess_difficulty(tech)
        print(f"     {tech:<18} {count:>3} samples  [{diff}]")

    return output_path


def _assess_difficulty(technique: str) -> str:
    """Estimated detection difficulty for each technique."""
    difficulty_map = {
        "original":   "Easy   — standard phishing keywords",
        "synonym":    "Easy   — words changed, patterns remain",
        "noise":      "Medium — slight structural changes",
        "url_variation":"Medium — URL tracking params added",
        "homoglyph":  "Hard   — unicode lookalike characters",
        "zero_width": "Hard   — invisible zero-width separators",
        "combined":   "Expert — multiple evasion techniques",
    }
    return difficulty_map.get(technique, "Unknown")


def evaluate_against_model(adversarial_path: str):
    """Evaluate the model's catch rate on the adversarial set."""
    from backend.models.roberta_model import RoBERTaPhishingModel

    try:
        model = RoBERTaPhishingModel(model_path="../weights/roberta_phishing_v1")
    except Exception:
        print("⚠  Model weights not found — skipping evaluation")
        return

    import pandas as pd
    df   = pd.read_csv(adversarial_path)
    preds, labels = [], []

    print("\nEvaluating adversarial catch rate...")
    for _, row in df.iterrows():
        combined = f"Subject: {row['subject']}\n\n{row['body']}"
        score    = model.predict(combined).score
        preds.append(1 if score >= 0.5 else 0)
        labels.append(int(row["label"]))

    df["predicted"] = preds
    df["caught"]    = (df["predicted"] == df["label"])

    print(f"\n  Overall catch rate: {df['caught'].mean()*100:.1f}%")
    print(f"\n  By technique:")
    for tech, group in df.groupby("technique"):
        catch_rate = group["caught"].mean()
        bar = "█" * int(catch_rate * 20)
        print(f"    {tech:<18} {bar:<20} {catch_rate*100:>5.1f}%")

    df.to_csv(adversarial_path.replace(".csv", "_evaluated.csv"), index=False)
    print(f"\n  Evaluated results saved.")


def main():
    parser = argparse.ArgumentParser(description="Generate adversarial phishing test set")
    parser.add_argument("--n-per-technique", type=int, default=20)
    parser.add_argument("--output",          type=str, default="../data/raw/adversarial_gpt4.csv")
    parser.add_argument("--evaluate",        action="store_true", help="Also run model evaluation")
    args = parser.parse_args()

    output = generate_adversarial_dataset(
        n_per_technique=args.n_per_technique,
        output_path=args.output,
    )

    if args.evaluate:
        evaluate_against_model(str(output))


if __name__ == "__main__":
    main()
