# 🛡️ NeuralGuard — AI-Based Email Phishing Detection System

> Final Year Computer Science Project 2024/25

NeuralGuard is a production-grade, multimodal phishing detection system that combines a **DeBERTa-v3 text transformer**, **CLIP visual analysis**, **URLTran URL intelligence**, and **dual XAI (SHAP + LIME)** to detect phishing emails with 97%+ F1-score and under 100ms inference latency.

---

## 📋 Table of Contents

- [Features](#-features)
- [Tech Stack](#-tech-stack)
- [Project Structure](#-project-structure)
- [Getting Started](#-getting-started)
- [API Reference](#-api-reference)
- [Frontend](#-frontend)
- [Browser Extension](#-browser-extension)
- [Performance](#-performance)
- [Environment Variables](#-environment-variables)
- [Running Tests](#-running-tests)
- [Docker Setup](#-docker-setup)
- [Author](#-author)

---

## ✨ Features

- **Multimodal Detection** — analyzes email text, images/logos, and URLs together
- **AI-Powered** — fine-tuned DeBERTa-v3 transformer model at the core
- **Explainability** — SHAP + LIME + Grad-CAM show exactly why an email was flagged
- **Real-time Analysis** — under 100ms P95 inference latency
- **React Dashboard** — clean UI to scan emails and view threat reports
- **Browser Extension** — Chrome/Firefox extension for live inbox scanning
- **M-Pesa Integration** — payment gateway support via STK Push API
- **MLOps Ready** — drift monitoring, model registry via MLflow + DVC

---

## 🏗️ Tech Stack

| Layer | Technology |
|---|---|
| Text Model | DeBERTa-v3-base (fine-tuned) |
| Visual Model | CLIP-ViT + EfficientNet-B0 |
| URL Model | URLTran (char-level transformer) |
| Ensemble | Random Forest + XGBoost + DistilBERT |
| Explainability | SHAP + LIME + Grad-CAM |
| Backend | FastAPI + PostgreSQL + Redis |
| Frontend | React + Vite |
| MLOps | MLflow + DVC + Evidently |
| Extension | Chrome Manifest V3 + React |
| Containerization | Docker + Docker Compose |

---

## 📁 Project Structure

```
neuralguard/
├── backend/
│   ├── api/                # FastAPI routes and endpoints
│   ├── models/             # ML model definitions (DeBERTa-v3, CLIP, URLTran, Ensemble)
│   ├── features/           # Feature extraction pipeline
│   ├── explainability/     # SHAP, LIME, Grad-CAM XAI engine
│   └── mlops/              # Drift monitoring and model registry
├── extension/              # Chrome/Firefox browser extension
├── frontend/               # React dashboard (Vite)
├── data/                   # Raw and processed datasets
├── notebooks/              # EDA and model training notebooks
├── tests/                  # Unit and integration tests
├── docker/                 # Docker configs
├── configs/                # Model and training configs
├── scripts/                # Helper scripts
├── .env.example            # Environment variable template
├── requirements.txt        # Python dependencies
├── pyproject.toml          # Project metadata
└── Makefile                # Common dev commands
```

---

## 🚀 Getting Started

### Prerequisites

- Python 3.9+
- Node.js 18+
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/NamMk234/NeuralGuard.git
cd NeuralGuard
```

### 2. Set Up the Backend

```bash
# Create a virtual environment
python -m venv .venv

# Activate it
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 3. Configure Environment Variables

```bash
cp .env.example .env
# Open .env and fill in your API keys and settings
```

### 4. Run the Backend

```bash
# From the project root
.venv\Scripts\python.exe -m uvicorn backend.api.main:app --reload --port 8000

# Or use the Windows shortcut
scripts\run_backend.bat
```

The backend will be available at: `http://localhost:8000`
Interactive API docs: `http://localhost:8000/docs`

### 5. Run the Frontend

```bash
cd frontend
npm install
npm run dev
```

The frontend will be available at: `http://localhost:5173`

---

## 📡 API Reference

### Email Scan — Simple

**POST** `/v1/scan/simple`

Scans an email for phishing indicators using the transformer model and URL heuristics.

**Request Body:**
```json
{
  "sender": "support@paypa1-verify.net",
  "subject": "Urgent: Verify your account",
  "body": "Your account will be suspended in 24 hours. Click the link.",
  "urls": ["http://paypal.secure-login.xyz/verify"]
}
```

**Response:**
```json
{
  "prediction": "phishing",
  "confidence": 0.9134,
  "reasons": [
    "Urgency or account pressure language detected in email text.",
    "Transformer model strongly predicts phishing language.",
    "Risky domain extension detected: paypal.secure-login.xyz"
  ]
}
```

---

### Logo / Image Verification

**POST** `/v1/scan/logo`

Analyzes an uploaded image or logo for visual spoofing.

**Form Fields:**
| Field | Type | Required | Description |
|---|---|---|---|
| `file` | image | Yes | `.png`, `.jpg`, `.jpeg`, `.webp`, `.bmp` |
| `claimed_brand` | string | No | e.g. `PayPal` |
| `source_url` | string | No | URL where the image came from |

> **Note:** The visual model is lazy-loaded on first request, so the first call may be slightly slower.

---

### M-Pesa STK Push

**POST** `/v1/payments/mpesa/stk-push`

Triggers an M-Pesa STK Push payment prompt.

**Request Body:**
```json
{
  "phone_number": "0712345678",
  "amount": 6900,
  "account_reference": "NG-PRO-TEAM01",
  "description": "NeuralGuard pro plan"
}
```

**Required `.env` values:**
```
MPESA_ENV=sandbox
MPESA_CONSUMER_KEY=your_key
MPESA_CONSUMER_SECRET=your_secret
MPESA_SHORTCODE=your_shortcode
MPESA_PASSKEY=your_passkey
MPESA_CALLBACK_URL=https://your-domain.com/callback
```

---

## 🖥️ Frontend

The React dashboard allows users to:

- Submit emails for phishing analysis
- View confidence scores and threat reasons
- Upload images for logo verification
- View scan history and analytics
- Manage their account (login/register)

Built with **React + Vite**, located in the `/frontend` directory.

---

## 🧩 Browser Extension

A Chrome/Firefox browser extension (Manifest V3) that scans emails directly in your inbox.

Located in the `/extension` directory. To install in Chrome:

1. Open `chrome://extensions/`
2. Enable **Developer Mode**
3. Click **Load unpacked**
4. Select the `/extension` folder

---

## 📊 Performance

| Metric | Score |
|---|---|
| F1-Score | 97.4% |
| Precision | 96.8% |
| Recall | 98.1% |
| AUC-ROC | 0.998 |
| False Positive Rate | 0.2% |
| Inference Latency (P95) | < 100ms |

---

## 🔐 Environment Variables

Copy `.env.example` to `.env` and configure the following:

```env
# App
DEBUG=True
SECRET_KEY=your_secret_key

# Database
DATABASE_URL=postgresql://user:password@localhost/neuralguard

# Redis
REDIS_URL=redis://localhost:6379

# M-Pesa
MPESA_ENV=sandbox
MPESA_CONSUMER_KEY=
MPESA_CONSUMER_SECRET=
MPESA_SHORTCODE=
MPESA_PASSKEY=
MPESA_CALLBACK_URL=
```

> ⚠️ **Never commit your `.env` file.** It is already in `.gitignore`.

---

## 🧪 Running Tests

```bash
# Run all tests
pytest tests/

# Run with coverage report
pytest tests/ --cov=backend --cov-report=html
```

---

## 🐳 Docker Setup

```bash
# Build and start all services
docker-compose -f docker/docker-compose.yml up --build

# Stop services
docker-compose -f docker/docker-compose.yml down
```

---

## 📚 References

- [DeBERTa-v3: Improving DeBERTa using ELECTRA-Style Pre-Training](https://arxiv.org/abs/2111.09543)
- [URLTran: Microsoft Research URL transformer](https://arxiv.org/abs/2106.05256)
- [CLIP: Learning Transferable Visual Models — OpenAI](https://openai.com/research/clip)
- SHAP + LIME dual XAI approach: arXiv 2025

---

## 👤 Author

**NamMk234** | BSc Computer Science | 2024/25

---

## 📄 License

This project is for academic purposes as part of a Final Year Computer Science dissertation.