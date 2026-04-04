# NeuralGuard — Technical Documentation

> AI-Based Email Phishing Detection System | Final Year Project 2024/25

---

## Table of Contents

1. [System Overview](#1-system-overview)
2. [Architecture](#2-architecture)
3. [Backend](#3-backend)
4. [Frontend](#4-frontend)
5. [Browser Extension](#5-browser-extension)
6. [ML Models](#6-ml-models)
7. [Explainability (XAI)](#7-explainability-xai)
8. [Database Schema](#8-database-schema)
9. [Authentication](#9-authentication)
10. [MLOps Pipeline](#10-mlops-pipeline)
11. [Testing Strategy](#11-testing-strategy)
12. [Deployment](#12-deployment)

---

## 1. System Overview

NeuralGuard is a multimodal phishing detection platform built as a Final Year Computer Science project. It provides real-time analysis of emails using a combination of transformer-based NLP, computer vision, and URL intelligence — returning a phishing verdict along with human-readable explanations.

**Key goals:**
- High detection accuracy (97%+ F1-score)
- Fast inference (< 100ms P95 latency)
- Explainable AI outputs (not just a black-box score)
- Full-stack deployment with React frontend and browser extension

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────┐
│                    Client Layer                      │
│   React Dashboard   │   Browser Extension (MV3)     │
└────────────┬────────┴────────────────┬──────────────┘
             │ HTTP/REST               │ HTTP/REST
┌────────────▼─────────────────────────▼──────────────┐
│                  FastAPI Backend                      │
│  /v1/scan/simple  │  /v1/scan/logo  │  /v1/payments  │
└────────────┬──────┴────────┬────────┴───────┬────────┘
             │               │                │
    ┌────────▼──────┐ ┌──────▼──────┐ ┌──────▼──────┐
    │  ML Pipeline  │ │Visual Model │ │  M-Pesa API │
    │  DeBERTa-v3   │ │ CLIP-ViT +  │ │  STK Push   │
    │  URLTran      │ │ EfficientNet│ └─────────────┘
    │  Ensemble     │ └─────────────┘
    └───────┬───────┘
            │
    ┌───────▼──────────────────┐
    │    XAI Engine            │
    │  SHAP + LIME + Grad-CAM  │
    └───────┬──────────────────┘
            │
    ┌───────▼───────────────────────┐
    │  Data Layer                   │
    │  PostgreSQL  │  Redis Cache   │
    └───────────────────────────────┘
```

---

## 3. Backend

### Technology
- **Framework:** FastAPI (Python)
- **Server:** Uvicorn (ASGI)
- **Database:** PostgreSQL via SQLAlchemy ORM
- **Cache:** Redis
- **Port:** 8000

### Directory Structure

```
backend/
├── api/
│   ├── main.py           # FastAPI app entry point
│   ├── routes/           # Route definitions per feature
│   └── dependencies.py   # Shared dependencies (auth, DB session)
├── models/
│   ├── text_model.py     # DeBERTa-v3 fine-tuned classifier
│   ├── visual_model.py   # CLIP-ViT + EfficientNet-B0
│   ├── url_model.py      # URLTran character-level transformer
│   └── ensemble.py       # Ensemble combiner (RF + XGBoost + DistilBERT)
├── features/
│   └── extractor.py      # Feature extraction pipeline
├── explainability/
│   ├── shap_engine.py    # SHAP explanation generator
│   ├── lime_engine.py    # LIME explanation generator
│   └── gradcam.py        # Grad-CAM for visual model
└── mlops/
    ├── drift.py          # Evidently drift monitoring
    └── registry.py       # MLflow model registry
```

### Running the Backend

```bash
# Development (with auto-reload)
uvicorn backend.api.main:app --reload --port 8000

# Production
uvicorn backend.api.main:app --host 0.0.0.0 --port 8000 --workers 4
```

### API Endpoints Summary

| Method | Endpoint | Description |
|---|---|---|
| POST | `/v1/scan/simple` | Scan email text + URLs |
| POST | `/v1/scan/logo` | Scan image/logo for spoofing |
| POST | `/v1/payments/mpesa/stk-push` | Trigger M-Pesa payment |
| POST | `/v1/auth/login` | User login |
| POST | `/v1/auth/register` | User registration |
| GET | `/docs` | Interactive Swagger UI |
| GET | `/health` | Health check |

---

## 4. Frontend

### Technology
- **Framework:** React 18 + Vite
- **Language:** JavaScript (JSX)
- **Styling:** CSS variables + inline styles
- **Port:** 5173

### Directory Structure

```
frontend/
├── src/
│   ├── components/
│   │   ├── LoginPage.jsx       # Auth page (login + register)
│   │   └── ...                 # Other UI components
│   ├── api/
│   │   └── client.js           # API request helpers
│   ├── App.jsx                 # Root component + routing
│   └── main.jsx                # Entry point
├── index.html
├── vite.config.js
└── package.json
```

### Key Components

**LoginPage.jsx**
Handles both login and registration with:
- Tab-based mode switching (Sign In / Register)
- Password strength meter (Weak → Strong)
- Password confirmation matching
- Show/hide password toggle
- Error handling with user-friendly messages
- DEBUG mode notice for development

### Running the Frontend

```bash
cd frontend
npm install       # First time only
npm run dev       # Start dev server
npm run build     # Production build
npm run preview   # Preview production build
```

---

## 5. Browser Extension

### Technology
- Chrome Manifest V3
- React (bundled)
- Communicates with the FastAPI backend

### Installation (Development)

1. Open `chrome://extensions/` in Chrome
2. Toggle **Developer Mode** on
3. Click **Load unpacked**
4. Select the `/extension` folder from the project root

### How It Works

The extension injects a content script into webmail pages (Gmail, Outlook, etc.), extracts email content, sends it to the NeuralGuard backend at `http://localhost:8000/v1/scan/simple`, and displays the verdict in a popup overlay.

---

## 6. ML Models

### 6.1 Text Model — DeBERTa-v3

- **Base:** `microsoft/deberta-v3-base`
- **Task:** Binary classification (phishing / legitimate)
- **Fine-tuned on:** Combined phishing email datasets
- **Input:** Email subject + body concatenated
- **Output:** Probability score [0, 1]

### 6.2 Visual Model — CLIP-ViT + EfficientNet-B0

- Detects logo spoofing and brand impersonation in email images
- CLIP provides zero-shot brand similarity scoring
- EfficientNet-B0 provides a fine-grained binary classifier
- Lazy-loaded on first request to save memory

### 6.3 URL Model — URLTran

- Character-level transformer for URL analysis
- Detects suspicious patterns: typosquatting, homoglyphs, unusual TLDs
- Input: Raw URL string
- Output: Risk score [0, 1]

### 6.4 Ensemble Model

Combines outputs from all three models using:
- Random Forest
- XGBoost
- DistilBERT meta-learner

Final prediction is a weighted ensemble of all signals.

---

## 7. Explainability (XAI)

NeuralGuard uses three XAI methods to explain its predictions:

### SHAP (SHapley Additive exPlanations)
- Assigns importance scores to each word/token in the email
- Shows which words pushed the prediction towards phishing
- Used for the text model

### LIME (Local Interpretable Model-agnostic Explanations)
- Perturbs the input and observes output changes
- Produces local feature importance
- Used as a cross-validation of SHAP results

### Grad-CAM
- Gradient-weighted Class Activation Mapping
- Highlights image regions that triggered the visual model
- Used for the logo/image analysis endpoint

---

## 8. Database Schema

### Users Table
```sql
CREATE TABLE users (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email       VARCHAR(255) UNIQUE NOT NULL,
    name        VARCHAR(255),
    password    VARCHAR(255) NOT NULL,
    created_at  TIMESTAMP DEFAULT NOW()
);
```

### Scans Table
```sql
CREATE TABLE scans (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID REFERENCES users(id),
    sender      TEXT,
    subject     TEXT,
    prediction  VARCHAR(20),   -- 'phishing' | 'legitimate'
    confidence  FLOAT,
    reasons     JSONB,
    created_at  TIMESTAMP DEFAULT NOW()
);
```

---

## 9. Authentication

NeuralGuard uses JWT-based authentication.

- `POST /v1/auth/register` — creates a new user account
- `POST /v1/auth/login` — returns a JWT access token
- Protected routes require `Authorization: Bearer <token>` header

**DEBUG Mode:** When `DEBUG=True` in `.env`, any credentials are accepted (development only).

---

## 10. MLOps Pipeline

### MLflow
- Tracks experiments, metrics, and model versions
- Model registry for promoting models to production

### DVC (Data Version Control)
- Tracks dataset versions alongside code
- Ensures reproducible training runs

### Evidently
- Monitors data drift in production
- Alerts when incoming email patterns shift significantly from training distribution

---

## 11. Testing Strategy

```
tests/
├── unit/               # Unit tests for individual functions
├── integration/        # API endpoint tests
└── model/              # Model accuracy and performance tests
```

```bash
# Run all tests
pytest tests/

# With coverage
pytest tests/ --cov=backend --cov-report=html

# Run specific test file
pytest tests/integration/test_scan.py
```

---

## 12. Deployment

### Docker Compose (Recommended)

```bash
docker-compose -f docker/docker-compose.yml up --build
```

This starts:
- FastAPI backend on port 8000
- PostgreSQL database on port 5432
- Redis cache on port 6379

### Manual Deployment

1. Set `DEBUG=False` in `.env`
2. Set a strong `SECRET_KEY`
3. Run with multiple workers: `uvicorn backend.api.main:app --workers 4`
4. Use a reverse proxy (Nginx) in front of Uvicorn
5. Build the frontend: `npm run build` and serve the `/dist` folder

---

## Language Breakdown

| Language | Usage |
|---|---|
| Python 62.3% | Backend, ML models, scripts |
| JavaScript 28.4% | Frontend (React), browser extension |
| CSS 5.6% | Frontend styling |
| HTML 1.5% | Extension popup, templates |
| Makefile / Shell 2.1% | Dev automation scripts |

---

*NeuralGuard — Final Year Computer Science Project 2024/25*