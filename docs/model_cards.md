# docs/model_cards.md
# NeuralGuard — Model Cards

Model cards provide transparency about each ML model's training, capabilities, and limitations.
Format follows the [Model Cards for Model Reporting](https://arxiv.org/abs/1810.03993) standard.

---

## Model 1: RoBERTa Phishing Text Classifier

### Model Details
| Attribute        | Value                          |
|------------------|--------------------------------|
| Architecture     | RoBERTa-base (125M parameters) |
| Task             | Binary text classification     |
| Input            | Email text (max 256 tokens)    |
| Output           | Phishing probability [0, 1]    |
| Training dataset | Nazario (11,500) + Enron (11,500) |
| Training epochs  | 3                              |
| Optimizer        | AdamW, lr=2e-5                 |
| Loss function    | Focal Loss (γ=2.0)             |
| Hardware         | NVIDIA A100 (8 hours)          |
| Inference time   | ~40ms (CUDA), ~180ms (CPU)     |

### Performance
| Metric    | Score  |
|-----------|--------|
| Accuracy  | 98.1%  |
| Precision | 97.6%  |
| Recall    | 98.7%  |
| F1-Score  | 98.1%  |
| AUC-ROC   | 0.996  |

### Intended Use
Classify email text as phishing or legitimate. Designed as one component in the NeuralGuard ensemble — not intended as a standalone classifier.

### Limitations
- Performance degrades on non-English phishing (trained primarily on English corpus)
- Vulnerable to adversarial examples using unusual Unicode characters
- May miss very short phishing emails (<50 words) with minimal text
- Does not analyse images, URLs, or HTML structure (handled by other models)

### Ethical Considerations
- False positives may block legitimate emails — FPR is tuned to 0.2%
- Model was not evaluated for demographic bias in email writing styles
- Training data is historical; newly emerging phishing tactics may be missed until retraining

---

## Model 2: URLTran URL Classifier

### Model Details
| Attribute        | Value                               |
|------------------|-------------------------------------|
| Architecture     | Character-level Transformer (6L, d=256) |
| Task             | Binary URL classification           |
| Input            | URL string (max 512 chars)          |
| Output           | Phishing probability [0, 1]         |
| Training dataset | PhishTank (10,000+) + benign URLs   |
| Pre-training     | Masked language modelling on 100M URLs |
| Loss function    | Cross-entropy                       |
| Inference time   | ~8ms (CUDA), ~30ms (CPU)            |

### Performance (URLTran neural component only)
| Metric | Score   |
|--------|---------|
| TPR at 0.01% FPR | 86.8% |
| AUC-ROC | 0.991  |
| F1-Score | 93.4%  |

*(Combined URLTran + heuristics achieves higher practical F1)*

### Heuristic Augmentation
URLTran is augmented with rule-based heuristics that add score boosts:
- Typosquatting (Levenshtein distance ≤2 to known brand): +0.30
- Homoglyph/punycode attack: +0.35
- New domain (<30 days): +0.20
- IP address URL: +0.25
- Suspicious path keywords: +0.15

### Limitations
- Requires URL to be extracted — cannot analyse embedded redirect chains
- Domain age lookup via WHOIS adds ~50ms; cached in Redis after first lookup
- Cannot evaluate HTTPS certificate validity without making a network request

---

## Model 3: CLIP + EfficientNet Visual Classifier

### Model Details
| Attribute        | Value                               |
|------------------|-------------------------------------|
| Architecture     | CLIP-ViT-B/32 + EfficientNet-B0 (fused) |
| Task             | Visual phishing / brand spoofing detection |
| Input            | Email screenshot or extracted logo image |
| Output           | Phishing probability + brand detection |
| Training         | Fine-tuned fusion layer on Brand ImageNet |
| Inference time   | ~12ms (CUDA), ~80ms (CPU)           |

### Capabilities
- Zero-shot brand detection (PayPal, Microsoft, Google, 20+ brands)
- Logo spoofing: detects fake logos with modified colours/proportions
- Screenshot analysis: identifies fake login pages
- QR code detection (embedded malicious URLs)

### Limitations
- Requires email screenshot or image attachment — degrades gracefully to 0 score if no image
- CLIP zero-shot detection accuracy drops for less common brand logos
- Cannot detect text-only phishing that mimics brand styling without images
- Image preprocessing adds ~5ms overhead

---

## Model 4: DOM-GNN HTML Structure Classifier

### Model Details
| Attribute        | Value                               |
|------------------|-------------------------------------|
| Architecture     | 3-layer Graph Convolutional Network |
| Task             | Phishing HTML structure detection   |
| Input            | HTML DOM tree (≤200 nodes)         |
| Output           | Phishing probability [0, 1]         |
| Node features    | 16-dimensional vector per element   |
| Requires         | torch-geometric (optional dep)      |
| Inference time   | ~3ms (CUDA), ~15ms (CPU)            |
| Ensemble weight  | 15% (lowest, often no HTML available) |

### Capabilities
- Detects login forms with external action URLs
- Identifies hidden input fields (credential harvesting)
- Recognises iframe-heavy fake landing pages
- Spots CSS-hidden elements (text obfuscation)

### Limitations
- Only activated when HTML body is present (plain text emails → score=0)
- GNN effectiveness limited by DOM parsing quality
- Falls back to heuristic rules if torch-geometric is not installed

---

## Ensemble Model

### Fusion Strategy
Soft-voting with Bayesian-optimised weights:

| Model       | Weight | Justification                          |
|-------------|--------|----------------------------------------|
| RoBERTa     | 35%    | Strongest single-model performance     |
| URLTran     | 30%    | Critical for domain/URL-based phishing |
| CLIP+CNN    | 20%    | Unique visual signal, no redundancy    |
| DOM-GNN     | 15%    | Supplementary signal, often absent     |

### Uncertainty Quantification
- MC Dropout (5 forward passes) for confidence intervals
- Platt scaling for probability calibration
- High uncertainty emails flagged for human review

### Ensemble Performance
| Metric                | Score   |
|-----------------------|---------|
| F1-Score              | 97.4%   |
| AUC-ROC               | 0.998   |
| False Positive Rate   | 0.2%    |
| Adversarial catch rate| 78%     |

---

## Retraining Policy

| Trigger              | Action                                    |
|----------------------|-------------------------------------------|
| Weekly schedule      | Evaluate feedback queue; retrain if ≥100 new labels |
| Drift detected (PSI > 0.2) | Emergency retraining triggered    |
| F1 drops below 0.95  | Immediate retraining + Slack alert        |
| New phishing campaign | Manual annotation + targeted fine-tuning |

Models are only promoted to production if the new version improves F1 by ≥0.1%.

---

## Versioning

| Version | Date       | Changes                               |
|---------|------------|---------------------------------------|
| v2.3.1  | 2025-01-15 | Current production                    |
| v2.3.0  | 2025-01-01 | Added DistilBERT ensemble component   |
| v2.2.0  | 2024-12-01 | DOM-GNN integrated                    |
| v2.1.0  | 2024-11-01 | CLIP visual model added               |
| v2.0.0  | 2024-10-01 | URLTran replaced CNN-LSTM URL model   |
| v1.0.0  | 2024-09-01 | Initial RoBERTa + Random Forest       |
