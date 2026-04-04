# backend/models/quantized_model.py
"""
ONNX Export & Quantized Inference for NeuralGuard.

Exports trained PyTorch models to ONNX format for:
  - 2–4× faster CPU inference (ONNX Runtime optimisations)
  - Deployment without PyTorch dependency
  - Edge/browser deployment (ONNX.js)
  - Reduced memory footprint (INT8 quantisation)

Supported exports:
  - RoBERTa → ONNX (optimised for sequence classification)
  - URLTran  → ONNX (character-level transformer)
  - DistilBERT → ONNX

Usage:
    exporter = ONNXExporter()
    exporter.export_roberta("./weights/roberta_phishing_v1", "./weights/onnx/roberta.onnx")
    exporter.export_urltran("./weights/urltran_v1.pt",      "./weights/onnx/urltran.onnx")

    # Use exported model
    runner = ONNXRunner("./weights/onnx/roberta.onnx")
    score = runner.predict_text("URGENT: verify your account now")
"""

import torch
import numpy as np
import logging
import os
import time
from pathlib import Path
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class ONNXPrediction:
    score:      float
    confidence: float
    latency_ms: float


class ONNXExporter:
    """
    Exports NeuralGuard PyTorch models to optimised ONNX format.
    Optionally applies INT8 dynamic quantisation for further speedup.
    """

    def __init__(self, opset_version: int = 14):
        self.opset = opset_version

    def export_roberta(
        self,
        model_path:   str,
        output_path:  str,
        quantize:     bool = True,
        max_length:   int  = 256,
    ) -> str:
        """
        Export RoBERTa phishing classifier to ONNX.

        Args:
            model_path:  Path to fine-tuned HuggingFace model directory
            output_path: Where to save the .onnx file
            quantize:    Apply INT8 dynamic quantisation
            max_length:  Sequence length for export (determines input shape)

        Returns:
            Path to saved ONNX model
        """
        logger.info(f"Exporting RoBERTa to ONNX: {output_path}")
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)

        try:
            from transformers import RobertaTokenizer, RobertaForSequenceClassification
            from optimum.onnxruntime import ORTModelForSequenceClassification

            tokenizer = RobertaTokenizer.from_pretrained(model_path)
            model     = RobertaForSequenceClassification.from_pretrained(model_path)
            model.eval()

            # Dummy input for ONNX trace
            dummy_input  = tokenizer(
                "Sample phishing email text for ONNX export trace.",
                max_length=max_length, padding="max_length",
                truncation=True, return_tensors="pt",
            )
            input_names  = ["input_ids", "attention_mask"]
            output_names = ["logits"]
            dynamic_axes = {
                "input_ids":      {0: "batch", 1: "sequence"},
                "attention_mask": {0: "batch", 1: "sequence"},
                "logits":         {0: "batch"},
            }

            torch.onnx.export(
                model,
                (dummy_input["input_ids"], dummy_input["attention_mask"]),
                output_path,
                opset_version=self.opset,
                input_names=input_names,
                output_names=output_names,
                dynamic_axes=dynamic_axes,
                do_constant_folding=True,
            )

            if quantize:
                quant_path = output_path.replace(".onnx", "_int8.onnx")
                self._quantize_dynamic(output_path, quant_path)
                logger.info(f"INT8 quantised model: {quant_path}")
                return quant_path

            logger.info(f"RoBERTa ONNX export complete: {output_path}")
            return output_path

        except ImportError as e:
            logger.error(f"Export requires: pip install optimum[onnxruntime] — {e}")
            raise

    def export_urltran(
        self,
        weights_path: str,
        output_path:  str,
        quantize:     bool = True,
        max_url_len:  int  = 512,
    ) -> str:
        """Export URLTran character-level transformer to ONNX."""
        logger.info(f"Exporting URLTran to ONNX: {output_path}")
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)

        from ..models.url_model import URLTran

        model = URLTran(max_url_len=max_url_len)
        model.load_state_dict(torch.load(weights_path, map_location="cpu"))
        model.eval()

        dummy_tokens = torch.zeros(1, max_url_len, dtype=torch.long)

        torch.onnx.export(
            model,
            dummy_tokens,
            output_path,
            opset_version=self.opset,
            input_names=["url_tokens"],
            output_names=["logits"],
            dynamic_axes={"url_tokens": {0: "batch"}, "logits": {0: "batch"}},
            do_constant_folding=True,
        )

        if quantize:
            quant_path = output_path.replace(".onnx", "_int8.onnx")
            self._quantize_dynamic(output_path, quant_path)
            return quant_path

        return output_path

    def _quantize_dynamic(self, input_path: str, output_path: str):
        """Apply INT8 dynamic quantisation to an ONNX model."""
        try:
            from onnxruntime.quantization import quantize_dynamic, QuantType
            quantize_dynamic(
                input_path,
                output_path,
                weight_type=QuantType.QInt8,
                optimize_model=True,
            )
        except ImportError:
            logger.warning("onnxruntime.quantization not available — skipping quantisation")

    def benchmark_speedup(
        self, pytorch_predict_fn, onnx_runner, test_inputs: list, n_runs: int = 50
    ) -> dict:
        """Measure speedup of ONNX vs PyTorch inference."""
        # PyTorch baseline
        t0 = time.perf_counter()
        for inp in test_inputs[:n_runs]:
            pytorch_predict_fn(inp)
        pt_ms = (time.perf_counter() - t0) * 1000 / n_runs

        # ONNX
        t0 = time.perf_counter()
        for inp in test_inputs[:n_runs]:
            onnx_runner.predict_text(inp)
        onnx_ms = (time.perf_counter() - t0) * 1000 / n_runs

        speedup = pt_ms / max(onnx_ms, 0.001)
        return {
            "pytorch_p50_ms": round(pt_ms, 2),
            "onnx_p50_ms":    round(onnx_ms, 2),
            "speedup":        round(speedup, 2),
            "faster":         speedup > 1.0,
        }


class ONNXRunner:
    """
    Fast inference using ONNX Runtime.
    Drop-in replacement for PyTorch models at inference time.
    """

    def __init__(self, model_path: str, tokenizer_path: Optional[str] = None):
        try:
            import onnxruntime as ort
            providers = ["CUDAExecutionProvider", "CPUExecutionProvider"]
            self.session   = ort.InferenceSession(model_path, providers=providers)
            self.input_names  = [inp.name for inp in self.session.get_inputs()]
            self.output_names = [out.name for out in self.session.get_outputs()]
            logger.info(f"ONNX model loaded: {model_path}")
            logger.info(f"  Provider: {self.session.get_providers()[0]}")
        except ImportError:
            raise ImportError("Install onnxruntime: pip install onnxruntime-gpu")

        if tokenizer_path:
            from transformers import AutoTokenizer
            self.tokenizer = AutoTokenizer.from_pretrained(tokenizer_path)
        else:
            self.tokenizer = None

    def predict_text(self, text: str, max_length: int = 256) -> ONNXPrediction:
        """Run inference on a text string (RoBERTa/DistilBERT models)."""
        if self.tokenizer is None:
            raise ValueError("Tokenizer required for text prediction. Pass tokenizer_path.")

        start = time.perf_counter()
        inputs = self.tokenizer(
            text,
            max_length=max_length,
            padding="max_length",
            truncation=True,
            return_tensors="np",
        )
        feed = {
            k: v for k, v in inputs.items()
            if k in self.input_names
        }
        logits = self.session.run(self.output_names, feed)[0]
        probs  = self._softmax(logits[0])
        ms     = (time.perf_counter() - start) * 1000

        return ONNXPrediction(
            score=float(probs[1]),
            confidence=float(max(probs)),
            latency_ms=round(ms, 2),
        )

    def predict_url_tokens(self, tokens: np.ndarray) -> ONNXPrediction:
        """Run inference on pre-tokenised URL tokens (URLTran model)."""
        start = time.perf_counter()
        logits = self.session.run(self.output_names, {self.input_names[0]: tokens})[0]
        probs  = self._softmax(logits[0])
        ms     = (time.perf_counter() - start) * 1000
        return ONNXPrediction(
            score=float(probs[1]),
            confidence=float(max(probs)),
            latency_ms=round(ms, 2),
        )

    @staticmethod
    def _softmax(x: np.ndarray) -> np.ndarray:
        e = np.exp(x - x.max())
        return e / e.sum()

    def benchmark(self, sample_text: str = "URGENT verify now", n: int = 100) -> dict:
        """Measure P50/P95/P99 latency over n runs."""
        latencies = []
        for _ in range(n):
            pred = self.predict_text(sample_text)
            latencies.append(pred.latency_ms)
        arr = np.array(latencies)
        return {
            "p50_ms":  round(float(np.percentile(arr, 50)), 2),
            "p95_ms":  round(float(np.percentile(arr, 95)), 2),
            "p99_ms":  round(float(np.percentile(arr, 99)), 2),
            "mean_ms": round(float(arr.mean()), 2),
        }
