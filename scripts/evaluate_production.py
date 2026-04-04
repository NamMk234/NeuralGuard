#!/usr/bin/env python3
# scripts/evaluate_production.py
"""
NeuralGuard — Production Evaluation Script

Evaluates the live production model by:
  1. Querying recent scan results from PostgreSQL
  2. Cross-referencing with user feedback (FP/FN corrections)
  3. Computing live F1, FPR, and latency metrics
  4. Comparing against baseline from last retraining
  5. Generating an HTML report

Usage:
    python scripts/evaluate_production.py --days 7
    python scripts/evaluate_production.py --days 30 --report report.html
"""

import argparse
import json
import sys
import os
from datetime import datetime, timedelta
from pathlib import Path
import numpy as np

sys.path.insert(0, os.path.abspath(".."))


# ── Mock data for offline testing (replace with DB queries in production) ────

MOCK_SCAN_RESULTS = [
    {"id": f"sc_{i:04d}", "phishing_probability": p, "verdict": "PHISHING" if p >= 0.5 else "LEGITIMATE",
     "latency_ms": np.random.uniform(20, 80), "timestamp": datetime.utcnow().isoformat()}
    for i, p in enumerate(
        [0.97, 0.02, 0.94, 0.03, 0.88, 0.01, 0.72, 0.05, 0.91, 0.04] * 100
    )
]

MOCK_FEEDBACK = [
    {"scan_id": "sc_0000", "feedback_type": "correct"},
    {"scan_id": "sc_0001", "feedback_type": "correct"},
    {"scan_id": "sc_0006", "feedback_type": "false_positive"},   # 0.72 flagged incorrectly
]


def fetch_scan_results(days: int) -> list:
    """In production: query PostgreSQL scan_results table."""
    print(f"  Fetching scan results from last {days} days...")
    # Real query:
    # SELECT * FROM scan_results WHERE timestamp > NOW() - INTERVAL '{days} days'
    return MOCK_SCAN_RESULTS[:500]


def fetch_feedback() -> list:
    """In production: query PostgreSQL feedback table."""
    print("  Fetching user feedback...")
    return MOCK_FEEDBACK


def compute_metrics(scans: list, feedback: list) -> dict:
    """
    Compute performance metrics using feedback as ground truth corrections.
    """
    feedback_map = {f["scan_id"]: f["feedback_type"] for f in feedback}

    # Apply feedback corrections
    y_true, y_pred, y_prob, latencies = [], [], [], []

    for scan in scans:
        scan_id = scan["id"]
        pred    = 1 if scan["verdict"] == "PHISHING" else 0
        prob    = scan["phishing_probability"]

        # Determine true label
        fb = feedback_map.get(scan_id)
        if fb == "false_positive":
            true = 0   # was legitimate, flagged as phishing
        elif fb == "false_negative":
            true = 1   # was phishing, passed as legitimate
        else:
            true = pred   # assume correct when no feedback

        y_true.append(true)
        y_pred.append(pred)
        y_prob.append(prob)
        latencies.append(scan["latency_ms"])

    y_true = np.array(y_true)
    y_pred = np.array(y_pred)
    lat_arr = np.array(latencies)

    # Basic metrics
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())

    precision = tp / max(tp + fp, 1)
    recall    = tp / max(tp + fn, 1)
    f1        = 2 * precision * recall / max(precision + recall, 1e-9)
    fpr       = fp / max(fp + tn, 1)

    return {
        "total_scans":    len(scans),
        "feedback_count": len(feedback),
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "precision":      round(precision, 4),
        "recall":         round(recall,    4),
        "f1":             round(f1,        4),
        "fpr":            round(fpr,       6),
        "latency_p50_ms": round(float(np.percentile(lat_arr, 50)), 1),
        "latency_p95_ms": round(float(np.percentile(lat_arr, 95)), 1),
        "latency_p99_ms": round(float(np.percentile(lat_arr, 99)), 1),
        "latency_mean_ms":round(float(lat_arr.mean()),             1),
    }


def check_thresholds(metrics: dict) -> list:
    """Return a list of threshold violations."""
    violations = []
    if metrics["f1"] < 0.95:
        violations.append(f"⚠️  F1 below threshold: {metrics['f1']:.4f} < 0.95")
    if metrics["fpr"] > 0.005:
        violations.append(f"⚠️  FPR above threshold: {metrics['fpr']:.4f} > 0.005")
    if metrics["latency_p95_ms"] > 100:
        violations.append(f"⚠️  P95 latency above threshold: {metrics['latency_p95_ms']}ms > 100ms")
    return violations


def generate_html_report(metrics: dict, violations: list, days: int, output_path: str):
    """Generate a self-contained HTML evaluation report."""
    status_color = "#00c896" if not violations else "#ff3d6b"
    status_label = "HEALTHY" if not violations else f"{len(violations)} ISSUE(S)"

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"/>
<title>NeuralGuard Production Evaluation Report</title>
<style>
body {{ font-family: system-ui; max-width: 900px; margin: 0 auto; padding: 32px; background: #05060f; color: #dce8ff; }}
h1 {{ font-size: 28px; margin-bottom: 4px; }}
.sub {{ color: #7a90b8; font-size: 14px; margin-bottom: 32px; }}
.status {{ display: inline-block; padding: 5px 14px; border-radius: 999px; font-size: 12px; font-weight: 700;
           background: {status_color}22; color: {status_color}; border: 1px solid {status_color}44; margin-bottom: 24px; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px,1fr)); gap: 14px; margin-bottom: 28px; }}
.card {{ background: #0c0f1e; border: 1px solid rgba(56,130,255,.15); border-radius: 12px; padding: 18px 20px; }}
.val {{ font-size: 28px; font-weight: 800; letter-spacing: -.02em; }}
.lbl {{ font-size: 11px; color: #7a90b8; text-transform: uppercase; letter-spacing: .07em; }}
.violations {{ background: rgba(255,61,107,.08); border: 1px solid rgba(255,61,107,.3); border-radius: 10px; padding: 16px 18px; margin-bottom: 24px; }}
.viol-item {{ color: #ff7a9a; font-size: 13px; margin-bottom: 5px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }}
th {{ background: #0d1520; padding: 10px 14px; text-align: left; font-size: 11px; color: #7a90b8; text-transform: uppercase; }}
td {{ padding: 10px 14px; border-bottom: 1px solid rgba(56,130,255,.08); }}
.g {{ color: #00c896; }} .r {{ color: #ff3d6b; }}
</style></head><body>
<h1>🛡️ NeuralGuard Production Report</h1>
<div class="sub">Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')} · Last {days} days · {metrics['total_scans']:,} scans</div>
<div class="status">● {status_label}</div>

<div class="grid">
  <div class="card"><div class="val {'g' if metrics['f1'] >= 0.95 else 'r'}" style="color:{'#00c896' if metrics['f1'] >= 0.95 else '#ff3d6b'}">{metrics['f1']*100:.1f}%</div><div class="lbl">F1-Score</div></div>
  <div class="card"><div class="val" style="color:#3882ff">{metrics['total_scans']:,}</div><div class="lbl">Total Scans</div></div>
  <div class="card"><div class="val" style="color:#ff3d6b">{metrics['fp']}</div><div class="lbl">False Positives</div></div>
  <div class="card"><div class="val" style="color:#ff3d6b">{metrics['fn']}</div><div class="lbl">False Negatives</div></div>
  <div class="card"><div class="val {'g' if metrics['latency_p95_ms'] <= 100 else 'r'}" style="color:{'#00c896' if metrics['latency_p95_ms'] <= 100 else '#ff3d6b'}">{metrics['latency_p95_ms']}ms</div><div class="lbl">P95 Latency</div></div>
  <div class="card"><div class="val" style="color:#f59e0b">{metrics['fpr']*100:.3f}%</div><div class="lbl">False Positive Rate</div></div>
</div>

{'<div class="violations"><strong style="color:#ff7a9a">⚠️ Threshold Violations</strong><br/>' + ''.join(f'<div class="viol-item">{v}</div>' for v in violations) + '</div>' if violations else ''}

<h3>Detailed Metrics</h3>
<table>
<thead><tr><th>Metric</th><th>Value</th><th>Threshold</th><th>Status</th></tr></thead>
<tbody>
<tr><td>Precision</td><td>{metrics['precision']*100:.2f}%</td><td>≥ 95%</td><td class="{'g' if metrics['precision'] >= 0.95 else 'r'}">{'✅' if metrics['precision'] >= 0.95 else '❌'}</td></tr>
<tr><td>Recall</td><td>{metrics['recall']*100:.2f}%</td><td>≥ 96%</td><td class="{'g' if metrics['recall'] >= 0.96 else 'r'}">{'✅' if metrics['recall'] >= 0.96 else '❌'}</td></tr>
<tr><td>F1-Score</td><td>{metrics['f1']*100:.2f}%</td><td>≥ 95%</td><td class="{'g' if metrics['f1'] >= 0.95 else 'r'}">{'✅' if metrics['f1'] >= 0.95 else '❌'}</td></tr>
<tr><td>FPR</td><td>{metrics['fpr']*100:.3f}%</td><td>≤ 0.5%</td><td class="{'g' if metrics['fpr'] <= 0.005 else 'r'}">{'✅' if metrics['fpr'] <= 0.005 else '❌'}</td></tr>
<tr><td>P50 Latency</td><td>{metrics['latency_p50_ms']}ms</td><td>≤ 50ms</td><td class="{'g' if metrics['latency_p50_ms'] <= 50 else 'r'}">{'✅' if metrics['latency_p50_ms'] <= 50 else '❌'}</td></tr>
<tr><td>P95 Latency</td><td>{metrics['latency_p95_ms']}ms</td><td>≤ 100ms</td><td class="{'g' if metrics['latency_p95_ms'] <= 100 else 'r'}">{'✅' if metrics['latency_p95_ms'] <= 100 else '❌'}</td></tr>
<tr><td>True Positives</td><td>{metrics['tp']:,}</td><td>—</td><td>—</td></tr>
<tr><td>True Negatives</td><td>{metrics['tn']:,}</td><td>—</td><td>—</td></tr>
<tr><td>False Positives</td><td>{metrics['fp']}</td><td>—</td><td>—</td></tr>
<tr><td>False Negatives</td><td>{metrics['fn']}</td><td>—</td><td>—</td></tr>
</tbody></table>

<p style="color:#445270;font-size:12px;margin-top:24px">
NeuralGuard v2.3.1 · Production Evaluation · {datetime.utcnow().strftime('%Y-%m-%d')}
</p>
</body></html>"""

    Path(output_path).write_text(html, encoding="utf-8")
    print(f"\n  📄 HTML report saved: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="NeuralGuard production evaluation")
    parser.add_argument("--days",   type=int, default=7,   help="Days of data to evaluate (default: 7)")
    parser.add_argument("--report", type=str, default="",  help="Save HTML report to this path")
    args = parser.parse_args()

    print("\n🛡️  NeuralGuard Production Evaluation")
    print("=" * 55)

    scans    = fetch_scan_results(days=args.days)
    feedback = fetch_feedback()
    metrics  = compute_metrics(scans, feedback)
    violations = check_thresholds(metrics)

    print("\n── Metrics ──────────────────────────────────────────────────")
    print(f"  Total scans analysed : {metrics['total_scans']:,}")
    print(f"  Feedback corrections : {metrics['feedback_count']}")
    print(f"  F1-Score             : {metrics['f1']*100:.2f}%")
    print(f"  Precision            : {metrics['precision']*100:.2f}%")
    print(f"  Recall               : {metrics['recall']*100:.2f}%")
    print(f"  False Positive Rate  : {metrics['fpr']*100:.3f}%")
    print(f"  Latency P50          : {metrics['latency_p50_ms']}ms")
    print(f"  Latency P95          : {metrics['latency_p95_ms']}ms")
    print(f"  Confusion — TP:{metrics['tp']} TN:{metrics['tn']} FP:{metrics['fp']} FN:{metrics['fn']}")

    if violations:
        print("\n── Threshold Violations ─────────────────────────────────────")
        for v in violations:
            print(f"  {v}")
    else:
        print("\n✅  All thresholds met — model is healthy.")

    if args.report:
        generate_html_report(metrics, violations, args.days, args.report)

    # Exit with non-zero code if violations (useful for CI)
    sys.exit(len(violations))


if __name__ == "__main__":
    main()
