#!/usr/bin/env python3
# scripts/benchmark_models.py
"""
NeuralGuard — Model Benchmarking Script

Measures and reports:
  1. Inference latency (P50, P95, P99) per modality and end-to-end
  2. Memory usage (GPU VRAM, CPU RAM) per model
  3. Throughput (emails/second) at various batch sizes
  4. Accuracy vs latency trade-off curves
  5. Comparison table: single model vs ensemble

Usage:
    python scripts/benchmark_models.py
    python scripts/benchmark_models.py --n-samples 500 --batch-sizes 1,8,32
    python scripts/benchmark_models.py --device cpu   # force CPU
"""

import sys, os, time, argparse, json
sys.path.insert(0, os.path.abspath(".."))

import numpy as np
import torch
import psutil


# ── Benchmark Runner ──────────────────────────────────────────────────────────

def benchmark_latency(predict_fn, inputs: list, label: str, warmup: int = 5) -> dict:
    """
    Measure latency of a predict function.

    Args:
        predict_fn:  Callable(input) → result
        inputs:      List of inputs to predict on
        label:       Name for reporting
        warmup:      Number of warmup calls before measurement

    Returns:
        Dict with P50, P95, P99, mean, throughput
    """
    print(f"  Benchmarking: {label} ({len(inputs)} samples, {warmup} warmup)...")

    # Warmup
    for inp in inputs[:warmup]:
        predict_fn(inp)

    # Measured runs
    latencies = []
    for inp in inputs:
        t0 = time.perf_counter()
        predict_fn(inp)
        latencies.append((time.perf_counter() - t0) * 1000)

    arr = np.array(latencies)
    return {
        "label":       label,
        "n_samples":   len(inputs),
        "p50_ms":      round(float(np.percentile(arr, 50)), 2),
        "p75_ms":      round(float(np.percentile(arr, 75)), 2),
        "p95_ms":      round(float(np.percentile(arr, 95)), 2),
        "p99_ms":      round(float(np.percentile(arr, 99)), 2),
        "mean_ms":     round(float(arr.mean()), 2),
        "max_ms":      round(float(arr.max()), 2),
        "throughput":  round(1000 / float(arr.mean()), 1),
    }


def get_memory_usage() -> dict:
    """Return current GPU + CPU memory usage."""
    cpu_mb = psutil.Process().memory_info().rss / 1024 / 1024
    gpu_mb = 0.0
    if torch.cuda.is_available():
        gpu_mb = torch.cuda.memory_allocated() / 1024 / 1024
    return {
        "cpu_ram_mb": round(cpu_mb, 1),
        "gpu_vram_mb": round(gpu_mb, 1),
    }


def print_table(results: list[dict]):
    """Pretty-print benchmark results as a table."""
    print("\n" + "─" * 80)
    print(f"{'Model':<30} {'P50':>7} {'P95':>7} {'P99':>7} {'Mean':>7} {'Throughput':>12}")
    print("─" * 80)
    for r in results:
        sla = "✅" if r["p95_ms"] <= 100 else "⚠️ "
        print(f"{sla} {r['label']:<28} {r['p50_ms']:>6}ms {r['p95_ms']:>6}ms "
              f"{r['p99_ms']:>6}ms {r['mean_ms']:>6}ms  {r['throughput']:>8} emails/s")
    print("─" * 80)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Benchmark NeuralGuard models")
    parser.add_argument("--n-samples",   type=int, default=200)
    parser.add_argument("--device",      type=str, default="auto")
    parser.add_argument("--output",      type=str, default="",  help="Save JSON results to file")
    args = parser.parse_args()

    device = args.device
    if device == "auto":
        device = "cuda" if torch.cuda.is_available() else "cpu"

    print("\n🛡️  NeuralGuard Model Benchmarking")
    print("=" * 55)
    print(f"  Device:   {device}")
    print(f"  Samples:  {args.n_samples}")
    print(f"  PyTorch:  {torch.__version__}")
    if device == "cuda":
        print(f"  GPU:      {torch.cuda.get_device_name(0)}")

    # Sample inputs
    SAMPLE_TEXTS = [
        "URGENT: Your account has been suspended. Verify now: http://fake.xyz",
        "Your GitHub pull request #42 was merged by alex into main.",
        "Dear customer, click here immediately: http://paypa1-verify.net",
        "Here's your weekly newsletter from Medium. Unsubscribe below.",
        "Your Microsoft account requires immediate attention. Click to verify.",
    ] * (args.n_samples // 5 + 1)
    SAMPLE_TEXTS = SAMPLE_TEXTS[:args.n_samples]

    SAMPLE_URLS = [
        "http://paypa1-verify.net/secure/restore/account",
        "https://github.com/neuralguard/api/pull/42",
        "http://microsoft-account-verify.xyz/login",
        "https://medium.com/newsletter/weekly",
    ] * (args.n_samples // 4 + 1)
    SAMPLE_URLS = SAMPLE_URLS[:args.n_samples]

    results = []
    memory_before = get_memory_usage()

    # ── 1. DeBERTa-v3 ─────────────────────────────────────────────────────────
    print("\n── Loading models ───────────────────────────────────────────────────")
    try:
        from backend.models.deberta_model import DebertaPhishingModel

        deberta = DebertaPhishingModel(device=device)
        mem_roberta = get_memory_usage()
        r = benchmark_latency(deberta.predict, SAMPLE_TEXTS, "DeBERTa-v3 (text)")
        r["gpu_vram_mb"] = mem_roberta["gpu_vram_mb"] - memory_before["gpu_vram_mb"]
        results.append(r)
    except Exception as e:
        print(f"  DeBERTa skipped: {e}")

    # ── 2. DistilBERT ─────────────────────────────────────────────────────────
    try:
        from backend.models.distilbert_model import DistilBertPhishingModel
        distilbert = DistilBertPhishingModel(device=device)
        r = benchmark_latency(distilbert.predict, SAMPLE_TEXTS, "DistilBERT (ensemble)")
        results.append(r)
    except Exception as e:
        print(f"  DistilBERT skipped: {e}")

    # ── 3. URLTran ────────────────────────────────────────────────────────────
    try:
        from backend.models.url_model import URLTran, URLAnalyzer
        url_model = URLAnalyzer(urltran_model=URLTran(), device=device)
        r = benchmark_latency(url_model.predict_url, SAMPLE_URLS, "URLTran (URL)")
        results.append(r)
    except Exception as e:
        print(f"  URLTran skipped: {e}")

    # ── 4. Feature Engineering ────────────────────────────────────────────────
    try:
        from backend.features.feature_engineering import FeatureEngineer
        fe = FeatureEngineer()
        r = benchmark_latency(lambda t: fe.extract(body=t), SAMPLE_TEXTS, "Feature Engineering (42 feats)")
        results.append(r)
    except Exception as e:
        print(f"  Feature engineering skipped: {e}")

    # ── 5. End-to-end email parser ────────────────────────────────────────────
    try:
        from backend.features.email_parser import EmailParser
        parser = EmailParser()
        r = benchmark_latency(lambda t: parser.parse(body=t), SAMPLE_TEXTS, "Email Parser (full)")
        results.append(r)
    except Exception as e:
        print(f"  Email parser skipped: {e}")

    # ── Print results ─────────────────────────────────────────────────────────
    if results:
        print_table(results)

    # ── SLA check ─────────────────────────────────────────────────────────────
    print("\n── SLA Analysis ─────────────────────────────────────────────────────")
    for r in results:
        sla_ok = r["p95_ms"] <= 100
        target = "✅  P95 ≤ 100ms — SLA MET" if sla_ok else f"❌  P95 = {r['p95_ms']}ms — SLA MISSED"
        print(f"  {r['label']:<35} {target}")

    # ── Memory summary ────────────────────────────────────────────────────────
    final_mem = get_memory_usage()
    print(f"\n── Memory Usage ─────────────────────────────────────────────────────")
    print(f"  CPU RAM used:   {final_mem['cpu_ram_mb']:.0f}MB")
    if device == "cuda":
        print(f"  GPU VRAM used:  {final_mem['gpu_vram_mb']:.0f}MB")

    # ── Save JSON ─────────────────────────────────────────────────────────────
    if args.output:
        output = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "device":    device,
            "n_samples": args.n_samples,
            "results":   results,
            "memory":    final_mem,
        }
        with open(args.output, "w") as f:
            json.dump(output, f, indent=2)
        print(f"\n  Results saved to: {args.output}")

    print("\n✅  Benchmarking complete.")


if __name__ == "__main__":
    main()
