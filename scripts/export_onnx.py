#!/usr/bin/env python3
# scripts/export_onnx.py
"""
NeuralGuard — ONNX Model Export Script

Exports trained PyTorch models to optimised ONNX format for production deployment.
ONNX Runtime provides 2–4× faster CPU inference and removes the PyTorch dependency
from the production server.

Prerequisites:
    pip install optimum[onnxruntime] onnxruntime

Usage:
    python scripts/export_onnx.py
    python scripts/export_onnx.py --models roberta urltran --quantize
    python scripts/export_onnx.py --benchmark

Output:
    weights/onnx/roberta.onnx        (or roberta_int8.onnx if quantized)
    weights/onnx/urltran.onnx
    weights/onnx/distilbert.onnx
    weights/onnx/export_report.json
"""

import sys, os, json, time, argparse
sys.path.insert(0, os.path.abspath(".."))

from pathlib import Path
import torch
import numpy as np

ONNX_DIR = Path("../weights/onnx")
ONNX_DIR.mkdir(parents=True, exist_ok=True)


def export_all(quantize: bool = True, benchmark: bool = False):
    """Export all supported models to ONNX format."""
    from backend.models.quantized_model import ONNXExporter, ONNXRunner

    exporter = ONNXExporter()
    report   = {"timestamp": time.strftime("%Y-%m-%d %H:%M:%S"), "models": {}}

    # ── RoBERTa ───────────────────────────────────────────────────────────────
    roberta_src = Path("../weights/roberta_phishing_v1")
    if roberta_src.exists():
        print("\n── Exporting RoBERTa ─────────────────────────────────────────────")
        try:
            t0   = time.perf_counter()
            path = exporter.export_roberta(
                str(roberta_src),
                str(ONNX_DIR / "roberta.onnx"),
                quantize=quantize,
            )
            elapsed = round((time.perf_counter() - t0) * 1000)
            size_mb = round(Path(path).stat().st_size / 1024 / 1024, 1)
            print(f"  ✅  Exported: {path}  ({size_mb}MB, {elapsed}ms)")
            report["models"]["roberta"] = {"path": path, "size_mb": size_mb, "export_ms": elapsed}

            if benchmark:
                runner    = ONNXRunner(path, str(roberta_src))
                bench     = runner.benchmark("URGENT verify your PayPal account NOW", n=100)
                print(f"  ⚡  Benchmark: P50={bench['p50_ms']}ms P95={bench['p95_ms']}ms")
                report["models"]["roberta"]["benchmark"] = bench

        except Exception as e:
            print(f"  ❌  RoBERTa export failed: {e}")
    else:
        print(f"\n⚠  RoBERTa weights not found at {roberta_src} — train first")

    # ── URLTran ───────────────────────────────────────────────────────────────
    urltran_src = Path("../weights/urltran_v1.pt")
    if urltran_src.exists():
        print("\n── Exporting URLTran ─────────────────────────────────────────────")
        try:
            t0   = time.perf_counter()
            path = exporter.export_urltran(
                str(urltran_src),
                str(ONNX_DIR / "urltran.onnx"),
                quantize=quantize,
            )
            elapsed = round((time.perf_counter() - t0) * 1000)
            size_mb = round(Path(path).stat().st_size / 1024 / 1024, 1)
            print(f"  ✅  Exported: {path}  ({size_mb}MB, {elapsed}ms)")
            report["models"]["urltran"] = {"path": path, "size_mb": size_mb, "export_ms": elapsed}
        except Exception as e:
            print(f"  ❌  URLTran export failed: {e}")
    else:
        print(f"\n⚠  URLTran weights not found at {urltran_src} — train first")

    # ── DistilBERT ────────────────────────────────────────────────────────────
    distilbert_src = Path("../weights/distilbert_phishing_v1")
    if distilbert_src.exists():
        print("\n── Exporting DistilBERT ──────────────────────────────────────────")
        try:
            t0   = time.perf_counter()
            # Reuse RoBERTa exporter with DistilBERT model
            path = exporter.export_roberta(
                str(distilbert_src),
                str(ONNX_DIR / "distilbert.onnx"),
                quantize=quantize,
            )
            elapsed = round((time.perf_counter() - t0) * 1000)
            size_mb = round(Path(path).stat().st_size / 1024 / 1024, 1)
            print(f"  ✅  Exported: {path}  ({size_mb}MB, {elapsed}ms)")
            report["models"]["distilbert"] = {"path": path, "size_mb": size_mb, "export_ms": elapsed}
        except Exception as e:
            print(f"  ❌  DistilBERT export failed: {e}")

    # ── Save report ───────────────────────────────────────────────────────────
    report_path = ONNX_DIR / "export_report.json"
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n── Export Summary ────────────────────────────────────────────────")
    for name, info in report["models"].items():
        print(f"  {name:<15} → {info['path']}  ({info['size_mb']}MB)")
    print(f"\n  Report saved: {report_path}")

    return report


def verify_outputs(report: dict):
    """Verify ONNX models produce correct outputs."""
    from backend.models.quantized_model import ONNXRunner
    print("\n── Verifying ONNX outputs ────────────────────────────────────────")

    PHISHING_TEXT  = "URGENT: verify your PayPal account now http://paypa1.xyz"
    LEGIT_TEXT     = "Your GitHub pull request was merged by alex into main."

    for name, info in report.get("models", {}).items():
        path = info.get("path", "")
        if not Path(path).exists():
            continue
        try:
            if "urltran" in name:
                print(f"  {name}: URLTran (URL-only model, no text tokeniser)")
                continue

            weights_dir = str(Path("../weights") / f"{name}_phishing_v1")
            runner = ONNXRunner(path, weights_dir)

            phish_score = runner.predict_text(PHISHING_TEXT).score
            legit_score = runner.predict_text(LEGIT_TEXT).score

            ok = phish_score > 0.5 and legit_score < 0.5
            status = "✅" if ok else "⚠️ "
            print(f"  {name:<15} {status} phishing={phish_score:.3f}  legit={legit_score:.3f}")

        except Exception as e:
            print(f"  {name:<15} ❌  Verification failed: {e}")


def main():
    parser = argparse.ArgumentParser(description="Export NeuralGuard models to ONNX")
    parser.add_argument("--models",    nargs="+", choices=["roberta","urltran","distilbert","all"], default=["all"])
    parser.add_argument("--quantize",  action="store_true", default=True, help="Apply INT8 quantisation")
    parser.add_argument("--no-quantize", dest="quantize", action="store_false")
    parser.add_argument("--benchmark", action="store_true", help="Run latency benchmark after export")
    parser.add_argument("--verify",    action="store_true", default=True, help="Verify outputs after export")
    args = parser.parse_args()

    print("\n🛡️  NeuralGuard — ONNX Model Export")
    print("=" * 55)
    print(f"  Output dir: {ONNX_DIR.absolute()}")
    print(f"  Quantize:   {'INT8 (faster CPU)' if args.quantize else 'FP32 (higher accuracy)'}")
    print(f"  Benchmark:  {args.benchmark}")

    report = export_all(quantize=args.quantize, benchmark=args.benchmark)

    if args.verify:
        verify_outputs(report)

    print("\n✅  ONNX export complete.")
    print("   Update ROBERTA_MODEL_PATH in .env to point to ONNX models for 2-4× faster inference.")


if __name__ == "__main__":
    main()
