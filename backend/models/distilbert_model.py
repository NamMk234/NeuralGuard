# backend/models/distilbert_model.py
"""
DistilBERT Ensemble Component — Fast Transformer for Ensemble Diversity.

DistilBERT is 40% smaller and 60% faster than BERT, with 97% of performance.
Used as the third component in the ensemble alongside RF and XGBoost.

Role in ensemble:
  - Provides neural diversity vs RoBERTa (different architecture, different errors)
  - Faster inference makes it ideal for the time-sensitive ensemble path
  - Fine-tuned on same Nazario + Enron corpus as RoBERTa

Key difference from RoBERTa:
  - DistilBERT: 6 layers, 66M params, ~15ms inference
  - RoBERTa:    12 layers, 125M params, ~40ms inference
  - Together they catch complementary error patterns
"""

import torch
import torch.nn as nn
import torch.nn.functional as F
from transformers import (
    DistilBertTokenizer,
    DistilBertForSequenceClassification,
    AdamW,
    get_cosine_schedule_with_warmup,
)
from torch.utils.data import DataLoader
import time
import logging
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class DistilBertPrediction:
    score:      float         # phishing probability [0, 1]
    confidence: float
    latency_ms: float


class DistilBertPhishingModel:
    """
    Fine-tuned DistilBERT for phishing classification.

    Training differences from RoBERTa:
      - Uses cosine LR schedule with warmup (vs linear)
      - Higher learning rate (3e-5 vs 2e-5) — DistilBERT trains faster
      - Standard cross-entropy loss (Focal Loss is less needed — model is better calibrated)
      - Fewer epochs needed (2 vs 3)
    """

    MODEL_NAME = "distilbert-base-uncased"

    def __init__(self, model_path: str = None, device: str = None):
        self.device    = device or ("cuda" if torch.cuda.is_available() else "cpu")
        self.tokenizer = DistilBertTokenizer.from_pretrained(self.MODEL_NAME)

        if model_path:
            self.model = DistilBertForSequenceClassification.from_pretrained(model_path)
        else:
            self.model = DistilBertForSequenceClassification.from_pretrained(
                self.MODEL_NAME, num_labels=2
            )

        self.model.to(self.device)
        self.model.eval()
        logger.info(f"DistilBERT model loaded on {self.device}")

    @torch.no_grad()
    def predict(self, text: str) -> DistilBertPrediction:
        start = time.perf_counter()

        inputs = self.tokenizer(
            text,
            max_length=256,
            padding="max_length",
            truncation=True,
            return_tensors="pt",
        ).to(self.device)

        logits     = self.model(**inputs).logits
        probs      = F.softmax(logits, dim=-1)
        phish_prob = probs[0][1].item()

        return DistilBertPrediction(
            score=phish_prob,
            confidence=max(probs[0]).item(),
            latency_ms=round((time.perf_counter() - start) * 1000, 2),
        )

    async def predict_async(self, text_features: dict) -> DistilBertPrediction:
        import asyncio
        text = text_features.get("combined_text", "")
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, self.predict, text)

    def train(
        self,
        train_texts:    list[str],
        train_labels:   list[int],
        val_texts:      list[str],
        val_labels:     list[int],
        epochs:         int   = 2,
        batch_size:     int   = 32,
        learning_rate:  float = 3e-5,
        warmup_ratio:   float = 0.06,
        save_path:      str   = "./weights/distilbert_phishing_v1",
    ):
        """
        Training loop with cosine LR schedule.
        DistilBERT typically converges in 2 epochs at batch_size=32.
        """
        from sklearn.metrics import f1_score
        from transformers import default_data_collator

        # Build datasets
        class SimpleDataset(torch.utils.data.Dataset):
            def __init__(self, texts, labels, tokenizer):
                encodings = tokenizer(texts, truncation=True, padding="max_length",
                                      max_length=256, return_tensors="pt")
                self.input_ids      = encodings["input_ids"]
                self.attention_mask = encodings["attention_mask"]
                self.labels         = torch.tensor(labels, dtype=torch.long)

            def __len__(self): return len(self.labels)
            def __getitem__(self, i):
                return {
                    "input_ids":      self.input_ids[i],
                    "attention_mask": self.attention_mask[i],
                    "labels":         self.labels[i],
                }

        train_ds = SimpleDataset(train_texts, train_labels, self.tokenizer)
        val_ds   = SimpleDataset(val_texts,   val_labels,   self.tokenizer)

        train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True,  num_workers=2)
        val_loader   = DataLoader(val_ds,   batch_size=batch_size, shuffle=False, num_workers=2)

        total_steps   = len(train_loader) * epochs
        warmup_steps  = int(total_steps * warmup_ratio)

        optimizer = AdamW(self.model.parameters(), lr=learning_rate, eps=1e-8)
        scheduler = get_cosine_schedule_with_warmup(
            optimizer,
            num_warmup_steps=warmup_steps,
            num_training_steps=total_steps,
        )

        self.model.train()
        best_f1 = 0.0

        for epoch in range(epochs):
            total_loss = 0.0
            for batch in train_loader:
                optimizer.zero_grad()
                outputs = self.model(
                    input_ids=batch["input_ids"].to(self.device),
                    attention_mask=batch["attention_mask"].to(self.device),
                    labels=batch["labels"].to(self.device),
                )
                outputs.loss.backward()
                torch.nn.utils.clip_grad_norm_(self.model.parameters(), 1.0)
                optimizer.step()
                scheduler.step()
                total_loss += outputs.loss.item()

            # Validation
            self.model.eval()
            all_preds, all_labels = [], []
            with torch.no_grad():
                for batch in val_loader:
                    logits = self.model(
                        input_ids=batch["input_ids"].to(self.device),
                        attention_mask=batch["attention_mask"].to(self.device),
                    ).logits
                    preds = torch.argmax(logits, dim=1).cpu().tolist()
                    all_preds.extend(preds)
                    all_labels.extend(batch["labels"].tolist())

            f1 = f1_score(all_labels, all_preds)
            avg_loss = total_loss / len(train_loader)
            logger.info(f"Epoch {epoch+1}/{epochs} | Loss: {avg_loss:.4f} | F1: {f1:.4f}")

            if f1 > best_f1:
                best_f1 = f1
                self.model.save_pretrained(save_path)
                self.tokenizer.save_pretrained(save_path)
                logger.info(f"  ✅ DistilBERT checkpoint saved (F1={f1:.4f})")

            self.model.train()

        logger.info(f"DistilBERT training complete. Best F1: {best_f1:.4f}")
        return best_f1

    def benchmark(self, n_samples: int = 100) -> dict:
        """Measure inference speed across n_samples."""
        sample_text = "URGENT: Your account has been suspended. Verify now: http://fake.xyz"
        latencies = []

        for _ in range(n_samples):
            pred = self.predict(sample_text)
            latencies.append(pred.latency_ms)

        import numpy as np
        arr = np.array(latencies)
        return {
            "p50_ms":  round(float(np.percentile(arr, 50)), 2),
            "p95_ms":  round(float(np.percentile(arr, 95)), 2),
            "p99_ms":  round(float(np.percentile(arr, 99)), 2),
            "mean_ms": round(float(arr.mean()), 2),
            "device":  self.device,
        }
