#!/usr/bin/env python3
# scripts/convert_mbox_to_csv.py
"""
Convert .mbox email archive to NeuralGuard training CSV.

Input:  .mbox file (standard Unix mailbox format)
Output: CSV with columns: text, subject, sender, body, label

Usage:
    python scripts/convert_mbox_to_csv.py \
        --input  data/raw/phishing3.mbox \
        --output data/raw/nazario_phishing.csv \
        --label  1

    python scripts/convert_mbox_to_csv.py \
        --input  data/raw/enron_ham.mbox \
        --output data/raw/enron_legitimate.csv \
        --label  0
"""

import mailbox
import email
import csv
import re
import sys
import argparse
from pathlib import Path
from email.header import decode_header


def decode_str(value: str) -> str:
    """Decode RFC 2047 encoded email header."""
    if not value:
        return ""
    parts = decode_header(value)
    decoded = []
    for part, enc in parts:
        if isinstance(part, bytes):
            decoded.append(part.decode(enc or "utf-8", errors="replace"))
        else:
            decoded.append(str(part))
    return " ".join(decoded)


def extract_body(msg: email.message.Message) -> tuple[str, str]:
    """Extract plain text and HTML body from MIME message."""
    body_text, body_html = "", ""
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype == "text/plain" and not body_text:
            payload = part.get_payload(decode=True)
            if payload:
                charset  = part.get_content_charset("utf-8") or "utf-8"
                body_text = payload.decode(charset, errors="replace")
        elif ctype == "text/html" and not body_html:
            payload = part.get_payload(decode=True)
            if payload:
                charset   = part.get_content_charset("utf-8") or "utf-8"
                body_html = payload.decode(charset, errors="replace")
    return body_text, body_html


def extract_urls(text: str) -> list[str]:
    """Extract URLs from email text."""
    return re.findall(r"https?://[^\s\"'<>]+", text)


def convert_mbox(
    input_path: str,
    output_path: str,
    label: int = 1,
    max_emails: int = 50_000,
    min_body_len: int = 10,
) -> int:
    """
    Convert .mbox to CSV.

    Args:
        input_path:   Path to .mbox file
        output_path:  Path to output .csv
        label:        1=phishing, 0=legitimate
        max_emails:   Maximum number of emails to process
        min_body_len: Skip emails with body shorter than this

    Returns:
        Number of emails successfully converted
    """
    input_path  = Path(input_path)
    output_path = Path(output_path)

    if not input_path.exists():
        print(f"❌ Input file not found: {input_path}")
        sys.exit(1)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    mbox    = mailbox.mbox(str(input_path))
    count   = 0
    skipped = 0

    print(f"Converting: {input_path.name} → {output_path.name}")
    print(f"Label: {label} ({'phishing' if label == 1 else 'legitimate'})")
    print(f"Max emails: {max_emails:,}")

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["text", "subject", "sender", "body", "html_body", "urls", "label"])
        writer.writeheader()

        for i, msg in enumerate(mbox):
            if count >= max_emails:
                break

            try:
                subject = decode_str(msg.get("Subject", ""))
                sender  = decode_str(msg.get("From", ""))
                body_text, body_html = extract_body(msg)

                # Skip if body too short
                if len(body_text.strip()) < min_body_len:
                    skipped += 1
                    continue

                # Build combined text for model input
                combined = f"Subject: {subject}\n\nFrom: {sender}\n\n{body_text}"
                urls     = extract_urls(body_text + " " + body_html)

                writer.writerow({
                    "text":      combined[:50_000],
                    "subject":   subject[:1000],
                    "sender":    sender[:500],
                    "body":      body_text[:20_000],
                    "html_body": body_html[:50_000],
                    "urls":      "|".join(urls[:20]),
                    "label":     label,
                })
                count += 1

                if count % 1000 == 0:
                    print(f"  Progress: {count:,} emails converted...")

            except Exception as e:
                skipped += 1
                continue

    print(f"\n✅ Conversion complete:")
    print(f"   Converted: {count:,} emails")
    print(f"   Skipped:   {skipped:,} emails (too short / parse errors)")
    print(f"   Output:    {output_path}")
    return count


def main():
    parser = argparse.ArgumentParser(description="Convert .mbox to NeuralGuard CSV")
    parser.add_argument("--input",      required=True, help="Input .mbox file path")
    parser.add_argument("--output",     required=True, help="Output .csv file path")
    parser.add_argument("--label",      type=int, default=1, choices=[0, 1],
                        help="Label: 1=phishing (default), 0=legitimate")
    parser.add_argument("--max",        type=int, default=50_000, help="Max emails to process")
    parser.add_argument("--min-body",   type=int, default=10, help="Min body length to include")
    args = parser.parse_args()

    convert_mbox(
        input_path=args.input,
        output_path=args.output,
        label=args.label,
        max_emails=args.max,
        min_body_len=args.min_body,
    )


if __name__ == "__main__":
    main()
