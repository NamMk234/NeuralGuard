"""
DeBERTa Text Encoder — Advanced transformer phishing classification.

This module intentionally mirrors the public interface used by the rest of the app:
  - `predict(text) -> TextPrediction`
  - `predict_async(text_features: dict) -> TextPrediction`

The rest of NeuralGuard (API routes, explainer, UI) expects the text model to return
phishing probability in `.score` in the range [0, 1].
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Optional

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, Dataset

from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

logger = logging.getLogger(__name__)


# transformers.AdamW was deprecated/removed in some versions; keep a safe fallback.
try:
    from transformers import AdamW  # type: ignore
except Exception:  # pragma: no cover
    from torch.optim import AdamW  # type: ignore


class FocalLoss(nn.Module):
    """
    Focal Loss handles class imbalance in phishing datasets by down-weighting easy examples.
    gamma=2.0 is a common recommendation.
    """

    def __init__(self, gamma: float = 2.0, alpha: float = 0.25):
        super().__init__()
        self.gamma = gamma
        self.alpha = alpha

    def forward(self, logits: torch.Tensor, targets: torch.Tensor) -> torch.Tensor:
        # logits: [B, 2]
        # targets: [B] in {0,1}
        probs = torch.sigmoid(logits[:, 1])
        bce = F.binary_cross_entropy_with_logits(logits[:, 1], targets.float(), reduction="none")
        pt = torch.where(targets == 1, probs, 1 - probs)
        focal = self.alpha * (1 - pt) ** self.gamma * bce
        return focal.mean()


class PhishingEmailDataset(Dataset):
    """
    Dataset for transformer fine-tuning.
    label: 1 = phishing, 0 = legitimate
    """

    def __init__(self, texts: list[str], labels: list[int], tokenizer, max_length: int = 256):
        self.texts = texts
        self.labels = labels
        self.tokenizer = tokenizer
        self.max_length = max_length

    def __len__(self):
        return len(self.texts)

    def __getitem__(self, idx):
        encoding = self.tokenizer(
            self.texts[idx],
            max_length=self.max_length,
            padding="max_length",
            truncation=True,
            return_tensors="pt",
        )
        return {
            "input_ids": encoding["input_ids"].squeeze(),
            "attention_mask": encoding["attention_mask"].squeeze(),
            "labels": torch.tensor(self.labels[idx], dtype=torch.long),
        }


@dataclass
class TextPrediction:
    score: float  # phishing probability [0, 1]
    confidence: float
    latency_ms: float
    logits: Optional[list] = None


class DebertaPhishingModel:
    """
    Fine-tuned DeBERTa transformer for binary phishing classification.

    Default base model: `microsoft/deberta-v3-base`.
    If `model_path` points to a saved checkpoint (from `.save_pretrained()`),
    that checkpoint is loaded instead.
    """

    MODEL_NAME = "microsoft/deberta-v3-base"

    def __init__(self, model_path: Optional[str] = None, device: Optional[str] = None):
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")

        self.tokenizer = AutoTokenizer.from_pretrained(self.MODEL_NAME, use_fast=True)

        if model_path:
            self.model = AutoModelForSequenceClassification.from_pretrained(model_path)
        else:
            self.model = AutoModelForSequenceClassification.from_pretrained(
                self.MODEL_NAME, num_labels=2
            )

        self.model.to(self.device)
        self.model.eval()
        logger.info(f"DeBERTa model loaded on {self.device}")

    def predict(self, text: str) -> TextPrediction:
        start = time.perf_counter()

        inputs = self.tokenizer(
            text,
            max_length=256,
            padding="max_length",
            truncation=True,
            return_tensors="pt",
        )
        inputs = {k: v.to(self.device) for k, v in inputs.items()}

        with torch.no_grad():
            logits = self.model(**inputs).logits
            probs = F.softmax(logits, dim=-1)
            phish_prob = probs[0][1].item()

        latency_ms = (time.perf_counter() - start) * 1000
        return TextPrediction(
            score=phish_prob,
            confidence=max(probs[0]).item(),
            latency_ms=round(latency_ms, 2),
        )

    async def predict_async(self, text_features: dict) -> TextPrediction:
        """
        Async wrapper used by the FastAPI route to run inference concurrently.
        Expects `text_features` to contain `combined_text` (same as RoBERTa model).
        """

        import asyncio

        text = text_features.get("combined_text", "")
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, self.predict, text)

    def train(
        self,
        train_texts: list[str],
        train_labels: list[int],
        val_texts: list[str],
        val_labels: list[int],
        epochs: int = 3,
        batch_size: int = 16,
        learning_rate: float = 2e-5,
        warmup_steps: int = 500,
        weight_decay: float = 0.01,
        label_smoothing: float = 0.1,  # kept for API parity; not used directly
        save_path: str = "./weights/deberta_phishing_v1",
    ) -> None:
        """
        Fine-tune training loop (mirrors RoBERTa baseline but adapted for DeBERTa).
        """

        train_dataset = PhishingEmailDataset(train_texts, train_labels, self.tokenizer)
        val_dataset = PhishingEmailDataset(val_texts, val_labels, self.tokenizer)

        train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)
        val_loader = DataLoader(val_dataset, batch_size=batch_size, shuffle=False)

        optimizer = AdamW(
            self.model.parameters(),
            lr=learning_rate,
            weight_decay=weight_decay,
            eps=1e-8,
        )

        total_steps = len(train_loader) * epochs
        scheduler = get_linear_schedule_with_warmup(
            optimizer, num_warmup_steps=warmup_steps, num_training_steps=total_steps
        )

        focal_loss = FocalLoss(gamma=2.0, alpha=0.25)

        self.model.train()
        best_val_f1 = 0.0

        for epoch in range(epochs):
            total_loss = 0.0

            for batch in train_loader:
                optimizer.zero_grad()

                input_ids = batch["input_ids"].to(self.device)
                attention_mask = batch["attention_mask"].to(self.device)
                labels = batch["labels"].to(self.device)

                logits = self.model(input_ids=input_ids, attention_mask=attention_mask).logits

                # Mixup in logit space for robustness
                lam = torch.distributions.Beta(0.2, 0.2).sample().item()
                idx = torch.randperm(input_ids.size(0))
                mixed_logits = lam * logits + (1 - lam) * logits[idx]

                loss = focal_loss(mixed_logits, labels)
                loss.backward()

                torch.nn.utils.clip_grad_norm_(self.model.parameters(), 1.0)
                optimizer.step()
                scheduler.step()

                total_loss += loss.item()

            avg_loss = total_loss / max(1, len(train_loader))
            val_f1 = self._evaluate(val_loader)
            logger.info(f"DeBERTa Epoch {epoch + 1}/{epochs} | Loss: {avg_loss:.4f} | Val F1: {val_f1:.4f}")

            if val_f1 > best_val_f1:
                best_val_f1 = val_f1
                self.model.save_pretrained(save_path)
                self.tokenizer.save_pretrained(save_path)
                logger.info(f"  ✅ Best DeBERTa checkpoint saved (F1={val_f1:.4f})")

        logger.info(f"DeBERTa training complete. Best F1: {best_val_f1:.4f}")

    def _evaluate(self, val_loader: DataLoader) -> float:
        from sklearn.metrics import f1_score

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

        self.model.train()
        return f1_score(all_labels, all_preds, average="binary")

