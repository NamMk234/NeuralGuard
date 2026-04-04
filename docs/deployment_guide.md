# docs/deployment_guide.md
# NeuralGuard — Deployment Guide

---

## Local Development (Quickstart)

```bash
# 1. Run setup script (Python + Node + Docker)
chmod +x scripts/setup.sh && ./scripts/setup.sh

# 2. Start Docker services
docker compose -f docker/docker-compose.yml up -d postgres redis mlflow

# 3. Run DB migrations
cd backend && python -m alembic upgrade head && cd ..

# 4. Download datasets and train models
python scripts/download_datasets.py
python notebooks/01_roberta_training.py
python notebooks/02_url_visual_training.py

# 5. Start API (auto-reloads on code change)
uvicorn backend.api.main:app --reload --port 8000

# 6. Start frontend dashboard
cd frontend && npm run dev    # http://localhost:3000

# 7. View MLflow experiments
# http://localhost:5000
```

---

## Production Deployment (Docker Compose)

```bash
# 1. Set production environment variables
cp .env.example .env
# Edit .env: set DEBUG=False, strong SECRET_KEY, real DB credentials

# 2. Build and start all services
docker compose -f docker/docker-compose.yml up -d --build

# 3. Run migrations
docker compose exec api python -m alembic upgrade head

# 4. Verify health
curl http://localhost/v1/health
```

Services started by Docker Compose:
| Service  | Port | Description                |
|----------|------|----------------------------|
| nginx    | 80   | Reverse proxy              |
| api      | 8000 | FastAPI backend             |
| frontend | 3000 | React dashboard            |
| postgres | 5432 | PostgreSQL database        |
| redis    | 6379 | Feature cache              |
| mlflow   | 5000 | Experiment tracking        |

---

## Chrome Extension Setup

```bash
# 1. Build the extension
cd extension
npm install
npm run build        # outputs to extension/dist/

# 2. Load in Chrome
# 1. Open chrome://extensions/
# 2. Enable "Developer mode" (top right)
# 3. Click "Load unpacked"
# 4. Select the extension/ folder (not dist/)

# 3. Configure API URL
# Click the NeuralGuard shield icon
# Go to Settings → set Backend URL to http://localhost:8000
```

---

## MLOps Pipeline Setup

### Start Prefect Server
```bash
prefect server start              # http://localhost:4200

# Deploy retraining flow
prefect deploy backend/mlops/retrain_pipeline.py:retraining_flow \
  --name neuralguard-retrain \
  --cron "0 2 * * 0"              # Every Sunday 02:00 UTC
```

### Manual Retraining
```bash
# Via API
curl -X POST http://localhost:8000/v1/admin/retrain \
  -H "Authorization: Bearer ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"reason": "Scheduled weekly retrain", "min_samples": 100}'

# Or directly
python backend/mlops/retrain_pipeline.py
```

---

## Model Weights

After training, weights live in `weights/`:
```
weights/
├── roberta_phishing_v1/      ← HuggingFace format (tokenizer + model)
│   ├── config.json
│   ├── tokenizer.json
│   └── pytorch_model.bin
├── distilbert_phishing_v1/   ← Same format
├── urltran_v1.pt             ← PyTorch state dict
├── dom_gnn_v1.pt             ← PyTorch state dict
└── classic_ensemble_v1.pkl   ← scikit-learn joblib
```

Weights are **excluded from git** (too large). Use DVC:
```bash
dvc add weights/
dvc push    # push to S3/GCS remote
dvc pull    # restore on new machine
```

---

## Environment Variables Reference

| Variable                    | Required | Default        | Description                    |
|-----------------------------|----------|----------------|--------------------------------|
| `DATABASE_URL`              | ✅       | —              | PostgreSQL async URL           |
| `REDIS_URL`                 | ✅       | —              | Redis URL                      |
| `SECRET_KEY`                | ✅       | —              | JWT signing key (32+ chars)    |
| `VIRUSTOTAL_API_KEY`        | ⬜       | —              | For URL reputation checks      |
| `ROBERTA_MODEL_PATH`        | ⬜       | `./weights/...`| Fine-tuned RoBERTa path        |
| `MLFLOW_TRACKING_URI`       | ⬜       | `localhost:5000`| MLflow server URL             |
| `DEBUG`                     | ⬜       | `False`        | Enable debug mode              |
| `SLACK_WEBHOOK_URL`         | ⬜       | —              | Slack notifications for drift  |

---

## Performance Tuning

### GPU Inference
```bash
# Check GPU availability
python -c "import torch; print(torch.cuda.is_available())"

# In docker-compose.yml, uncomment the GPU section:
# deploy:
#   resources:
#     reservations:
#       devices:
#         - driver: nvidia
#           count: all
#           capabilities: [gpu]
```

### Scaling API Workers
```bash
# For production, use multiple Uvicorn workers
uvicorn backend.api.main:app --workers 4 --port 8000

# Or via Gunicorn
gunicorn backend.api.main:app -w 4 -k uvicorn.workers.UvicornWorker
```

### Redis Cache Tuning
```bash
# Increase Redis memory limit (default: 256mb)
redis-cli config set maxmemory 512mb
redis-cli config set maxmemory-policy allkeys-lru
```

---

## Monitoring

### Check Live Metrics
```bash
# API health
curl http://localhost:8000/v1/health/models

# System stats (admin)
curl -H "Authorization: Bearer TOKEN" \
     http://localhost:8000/v1/admin/stats

# Production evaluation report (last 7 days)
python scripts/evaluate_production.py --days 7 --report report.html
```

### Prometheus Metrics
The API exposes Prometheus metrics at `/metrics` (if enabled).
```bash
# scrape config in prometheus.yml:
scrape_configs:
  - job_name: 'neuralguard'
    static_configs:
      - targets: ['localhost:8000']
```

---

## Troubleshooting

**Models not loading:**
```bash
# Check weights exist
ls -la weights/
# Check GPU memory
nvidia-smi
# Run on CPU instead
export CUDA_VISIBLE_DEVICES=""
```

**Database connection error:**
```bash
# Test connection
python -c "import asyncio; from backend.api.database import engine; asyncio.run(engine.dispose())"
# Run migrations manually
alembic upgrade head
```

**Extension not scanning:**
1. Check API is running: `curl http://localhost:8000/v1/health`
2. Check extension permissions in `chrome://extensions/`
3. Open DevTools → Console for error messages
4. Verify Backend URL in extension settings matches API port
