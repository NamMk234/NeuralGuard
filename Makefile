# Makefile — NeuralGuard common development commands
# Usage: make <target>
# Requires: Python venv activated, Docker running

.PHONY: help setup install test test-fast test-cov lint format clean \
        api frontend docker-up docker-down migrate train benchmark \
        eval-prod retrain extension-build docs

PYTHON  := python3
VENV    := .venv
PIP     := $(VENV)/bin/pip
PYTEST  := $(VENV)/bin/pytest
UVICORN := $(VENV)/bin/uvicorn


# ── Help ──────────────────────────────────────────────────────────────────────
help:  ## Show this help message
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'
	@echo ""


# ── Setup ─────────────────────────────────────────────────────────────────────
setup:  ## One-command setup (venv + deps + Docker + migrations)
	@chmod +x scripts/setup.sh && ./scripts/setup.sh

install:  ## Install Python dependencies into venv
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt

install-dev:  ## Install dev-only tools (ruff, black, mypy)
	$(PIP) install ruff black mypy pytest-asyncio httpx


# ── Testing ───────────────────────────────────────────────────────────────────
test:  ## Run full test suite with coverage
	$(PYTEST) tests/ -v --cov=backend --cov-report=term-missing --cov-report=html

test-fast:  ## Run tests excluding slow/GPU tests
	$(PYTEST) tests/ -v -m "not slow and not gpu" --tb=short

test-cov:  ## Run tests and open HTML coverage report
	$(PYTEST) tests/ --cov=backend --cov-report=html
	@python3 -m webbrowser htmlcov/index.html

test-unit:  ## Run only unit tests (no integration)
	$(PYTEST) tests/ -v -m "not integration" --tb=short

test-watch:  ## Watch for changes and re-run tests automatically
	$(VENV)/bin/ptw tests/ -- -v --tb=short


# ── Linting & Formatting ──────────────────────────────────────────────────────
lint:  ## Run ruff linter
	$(VENV)/bin/ruff check backend/ tests/ scripts/

lint-fix:  ## Run ruff linter with auto-fix
	$(VENV)/bin/ruff check --fix backend/ tests/

format:  ## Format code with black
	$(VENV)/bin/black backend/ tests/ scripts/

format-check:  ## Check formatting without modifying files
	$(VENV)/bin/black --check backend/ tests/

typecheck:  ## Run mypy type checking
	$(VENV)/bin/mypy backend/ --ignore-missing-imports


# ── Development Servers ───────────────────────────────────────────────────────
api:  ## Start FastAPI backend (auto-reload)
	$(UVICORN) backend.api.main:app --reload --port 8000 --host 0.0.0.0

api-prod:  ## Start FastAPI backend (production, 4 workers)
	$(UVICORN) backend.api.main:app --workers 4 --port 8000

frontend:  ## Start React development server
	cd frontend && npm run dev

mlflow:  ## Start MLflow tracking server
	$(VENV)/bin/mlflow server --host 0.0.0.0 --port 5000

prefect:  ## Start Prefect workflow server
	$(VENV)/bin/prefect server start


# ── Docker ────────────────────────────────────────────────────────────────────
docker-up:  ## Start all Docker services (postgres, redis, mlflow)
	docker compose -f docker/docker-compose.yml up -d

docker-up-all:  ## Start full stack including API and frontend
	docker compose -f docker/docker-compose.yml up -d --build

docker-down:  ## Stop all Docker services
	docker compose -f docker/docker-compose.yml down

docker-logs:  ## Follow Docker service logs
	docker compose -f docker/docker-compose.yml logs -f

docker-clean:  ## Stop services and remove volumes (⚠️ deletes data)
	docker compose -f docker/docker-compose.yml down -v


# ── Database ──────────────────────────────────────────────────────────────────
migrate:  ## Run database migrations
	cd backend && $(VENV)/bin/alembic upgrade head

migrate-down:  ## Rollback last migration
	cd backend && $(VENV)/bin/alembic downgrade -1

migrate-create:  ## Create a new migration (usage: make migrate-create MSG="add column")
	cd backend && $(VENV)/bin/alembic revision --autogenerate -m "$(MSG)"

migrate-status:  ## Show current migration state
	cd backend && $(VENV)/bin/alembic current


# ── ML Training ───────────────────────────────────────────────────────────────
download-data:  ## Download training datasets interactively
	$(PYTHON) scripts/download_datasets.py

train:  ## Train all models in sequence
	$(PYTHON) notebooks/01_roberta_training.py
	$(PYTHON) notebooks/02_url_visual_training.py
	$(PYTHON) notebooks/03_evaluation.py

train-roberta:  ## Train only RoBERTa text model
	$(PYTHON) notebooks/01_roberta_training.py

train-urltran:  ## Train only URLTran + classic ensemble
	$(PYTHON) notebooks/02_url_visual_training.py

train-dom-gnn:  ## Train DOM Graph Neural Network
	$(PYTHON) notebooks/05_dom_gnn_training.py

xai-analysis:  ## Run SHAP/LIME XAI analysis and generate plots
	$(PYTHON) notebooks/04_xai_analysis.py


# ── Evaluation & Benchmarking ─────────────────────────────────────────────────
benchmark:  ## Run model latency benchmarks
	$(PYTHON) scripts/benchmark_models.py

benchmark-full:  ## Run full benchmark suite (500 samples)
	$(PYTHON) scripts/benchmark_models.py --n-samples 500 --output benchmark_results.json

eval-prod:  ## Evaluate production model (last 7 days)
	$(PYTHON) scripts/evaluate_production.py --days 7

eval-prod-report:  ## Evaluate and generate HTML report
	$(PYTHON) scripts/evaluate_production.py --days 30 --report production_report.html
	@python3 -m webbrowser production_report.html

retrain:  ## Manually trigger model retraining
	$(PYTHON) backend/mlops/retrain_pipeline.py


# ── Extension ─────────────────────────────────────────────────────────────────
extension-build:  ## Build Chrome extension
	cd extension && npm install && npm run build
	@echo "Extension built. Load extension/ folder in chrome://extensions/"

extension-pack:  ## Pack extension as .crx for distribution
	cd extension && npm run pack


# ── Utilities ─────────────────────────────────────────────────────────────────
clean:  ## Remove build artifacts and caches
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc"     -delete 2>/dev/null || true
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "htmlcov"       -exec rm -rf {} + 2>/dev/null || true
	rm -f .coverage coverage.xml
	@echo "Cleaned."

clean-all: clean  ## Remove everything including venv and node_modules
	rm -rf .venv frontend/node_modules frontend/dist extension/node_modules

check:  ## Run lint + format-check + tests (CI equivalent)
	$(MAKE) lint
	$(MAKE) format-check
	$(MAKE) test-fast

ci:  ## Full CI pipeline (lint → format → test → coverage)
	$(MAKE) lint
	$(MAKE) format-check
	$(MAKE) typecheck
	$(MAKE) test

docs-serve:  ## Serve docs locally with mkdocs (if installed)
	$(VENV)/bin/mkdocs serve 2>/dev/null || \
		echo "mkdocs not installed. View docs/ as markdown files."


# ── Info ──────────────────────────────────────────────────────────────────────
info:  ## Show environment information
	@echo "Python:   $$($(PYTHON) --version)"
	@echo "Pip:      $$($(PIP) --version | cut -d' ' -f1-2)"
	@echo "PyTorch:  $$($(PYTHON) -c 'import torch; print(torch.__version__)' 2>/dev/null || echo 'not installed')"
	@echo "CUDA:     $$($(PYTHON) -c 'import torch; print(torch.cuda.is_available())' 2>/dev/null || echo 'unknown')"
	@echo "Docker:   $$(docker --version 2>/dev/null | cut -d' ' -f3 || echo 'not found')"
	@echo "Node:     $$(node --version 2>/dev/null || echo 'not found')"
