# docs/troubleshooting.md
# NeuralGuard — Troubleshooting Guide

Common issues and solutions for developers and users.

---

## Backend / API Issues

### Models fail to load at startup

**Symptom:** `RuntimeError: Pipeline not initialised` or long startup time

**Solutions:**
```bash
# Check weights exist
ls -la weights/
# Expected: roberta_phishing_v1/, urltran_v1.pt, dom_gnn_v1.pt, classic_ensemble_v1.pkl

# If missing, train models first
python notebooks/01_roberta_training.py
python notebooks/02_url_visual_training.py

# Or run in CPU mode (skip GPU check)
CUDA_VISIBLE_DEVICES="" uvicorn backend.api.main:app --reload
```

### `ImportError: No module named 'torch_geometric'`

**Symptom:** DOM-GNN model fails to import

**Solution:**
```bash
# torch_geometric is optional — install if you want GNN support
pip install torch-geometric

# Or ignore: system falls back to heuristic DOM analysis
# The ensemble still works without DOM-GNN (15% weight contribution)
```

### Database connection refused

**Symptom:** `asyncpg.exceptions.ConnectionRefusedError`

**Solutions:**
```bash
# Start PostgreSQL via Docker
docker compose -f docker/docker-compose.yml up -d postgres

# Check if running
docker ps | grep postgres

# Test connection manually
psql postgresql://postgres:password@localhost:5432/neuralguard -c "SELECT 1"

# Or use SQLite for development (edit .env)
DATABASE_URL=sqlite+aiosqlite:///./neuralguard_dev.db
```

### Redis connection failed

**Symptom:** Rate limiting or caching warnings in logs

**Solution:**
```bash
docker compose -f docker/docker-compose.yml up -d redis
# or
redis-server --daemonize yes
# Verify:
redis-cli ping  # → PONG
```

### API returns 429 Too Many Requests

**Cause:** Rate limiter triggered (60 req/min for /scan)

**Solutions:**
- Wait 60 seconds and retry
- Increase rate limit in `backend/api/middleware.py` (for development)
- Use the batch endpoint `/v1/scan/batch` for multiple emails

### ONNX export fails

**Symptom:** `ImportError: optimum not installed`

```bash
pip install optimum[onnxruntime] onnxruntime
# For GPU:
pip install onnxruntime-gpu
```

---

## Frontend Issues

### Dashboard shows "API offline"

1. Check backend is running: `curl http://localhost:8000/v1/health`
2. Check the port matches `VITE_API_URL` in `.env` (default: 8000)
3. Check CORS in `backend/api/main.py` includes `http://localhost:3000`

### WebSocket connection fails (Real-Time page)

**Symptom:** "disconnected" status, no streaming results

```bash
# Check WebSocket route is registered in main.py
grep -n "websocket" backend/api/main.py

# Test WebSocket manually
npm install -g wscat
wscat -c ws://localhost:8000/ws/scan
# Then send: {"action": "ping"}
# Expected: {"stage": "pong", "timestamp": "..."}
```

### React build fails

```bash
cd frontend
# Clear cache and rebuild
rm -rf node_modules dist .vite
npm install
npm run build
```

---

## Chrome Extension Issues

### Extension not scanning Gmail emails

1. **Check permissions:** Go to `chrome://extensions/` → NeuralGuard → Details → verify `mail.google.com` is in permissions
2. **Check API URL:** Click extension icon → Settings → verify Backend URL is correct
3. **Reload extension:** `chrome://extensions/` → NeuralGuard → click reload icon (↺)
4. **Check console:** Gmail page → F12 → Console → look for `[NeuralGuard]` messages

### Badge not appearing on emails

```javascript
// In Gmail console, check if content script loaded:
window.neuralGuard  // should not be undefined

// Check if scanning is enabled:
chrome.storage.local.get("scanning_enabled", console.log)
```

### Extension shows "Cannot connect"

```bash
# Make sure backend is running
curl http://localhost:8000/v1/health

# If using HTTPS in production, update extension manifest:
# "host_permissions": ["https://api.neuralguard.io/*"]
```

### Settings not saving

The extension uses `chrome.storage.local`. Check:
```javascript
// In extension background page console:
chrome.storage.local.get(null, console.log)  // view all stored values
```

---

## ML / Training Issues

### RoBERTa training OOM (out of memory)

**Symptom:** `CUDA out of memory`

```python
# In 01_roberta_training.py, reduce batch_size:
model.train(..., batch_size=8, ...)   # default 16

# Or use gradient accumulation:
# accumulate every 2 steps with batch_size=8 = effective 16
```

### Training loss not decreasing

**Check list:**
1. Verify class balance: `df["label"].value_counts()` should be roughly 50/50
2. Check learning rate: 2e-5 is standard for RoBERTa fine-tuning
3. Verify dataset quality: inspect first 10 samples manually
4. Try longer warmup: `warmup_steps=1000` instead of 500

### SHAP explanation is very slow

**Symptom:** `/v1/explain` takes > 5 seconds

```python
# Reduce LIME samples in xai_engine.py:
self.lime = LIMETextExplainer(predict_fn=..., num_samples=200)  # default 1000

# Or disable deep SHAP and use tree explainer only
```

### URLTran gives wrong predictions

**Check:**
```bash
# Verify model loaded correctly
python -c "
from backend.models.url_model import URLTran, URLAnalyzer
a = URLAnalyzer(urltran_model=URLTran())
print(a.predict_url('http://paypa1.xyz/login')['score'])  # should be > 0.3
"
```

---

## Docker Issues

### Docker Compose fails to start

```bash
# Check Docker is running
docker info

# Check for port conflicts
lsof -i :5432   # PostgreSQL
lsof -i :6379   # Redis
lsof -i :5000   # MLflow
lsof -i :8000   # API

# Kill conflicting processes or change ports in docker-compose.yml
```

### MLflow UI not accessible

```bash
# Check container status
docker compose logs mlflow

# MLflow needs PostgreSQL to be ready first:
docker compose up -d postgres
sleep 5
docker compose up -d mlflow
```

### Database migrations fail in Docker

```bash
# Run migrations inside the container
docker compose exec api python -m alembic upgrade head

# Or check DB URL in container
docker compose exec api env | grep DATABASE_URL
```

---

## Performance Issues

### Inference latency > 100ms

1. **Check GPU availability:** `python -c "import torch; print(torch.cuda.is_available())"`
2. **Enable Redis caching:** Repeat scans of same email should be <5ms
3. **Use ONNX models:** `python scripts/export_onnx.py --quantize` → 2–4× faster on CPU
4. **Reduce parallel models:** Disable DOM-GNN (15% ensemble weight) for speed

### High memory usage

```bash
# Check what's consuming RAM
python -c "
import torch
from backend.models.pipeline import NeuralGuardPipeline
import asyncio
p = NeuralGuardPipeline()
asyncio.run(p.initialize())
print(f'GPU: {torch.cuda.memory_allocated()/1e6:.0f}MB')
"

# RoBERTa:    ~500MB GPU
# CLIP:       ~600MB GPU
# URLTran:    ~50MB
# DOM-GNN:    ~30MB
# Total:      ~1.2GB GPU VRAM minimum
```

---

## Getting Help

1. **Check logs:** `tail -f logs/neuralguard.log`
2. **Run tests:** `make test` — failing tests identify the broken component
3. **Check health:** `curl http://localhost:8000/v1/health/models`
4. **GitHub Issues:** Open an issue with logs and reproduction steps
5. **Production eval:** `python scripts/evaluate_production.py --days 1`
