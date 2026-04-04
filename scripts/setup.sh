#!/usr/bin/env bash
# scripts/setup.sh
# NeuralGuard — One-Command Setup Script
#
# Usage:
#   chmod +x scripts/setup.sh
#   ./scripts/setup.sh
#
# What it does:
#   1. Checks system requirements (Python 3.11, Node 20, Docker)
#   2. Creates Python virtual environment
#   3. Installs all Python dependencies
#   4. Downloads spaCy language model
#   5. Creates .env from .env.example
#   6. Installs frontend dependencies
#   7. Starts Docker services (PostgreSQL, Redis, MLflow)
#   8. Runs database migrations
#   9. Prints next steps

set -e   # Exit on any error
set -o pipefail

# ── Colours ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'

info()    { echo -e "${BLUE}ℹ ${NC}$1"; }
success() { echo -e "${GREEN}✅ $1${NC}"; }
warn()    { echo -e "${YELLOW}⚠  $1${NC}"; }
error()   { echo -e "${RED}❌ $1${NC}"; exit 1; }
step()    { echo -e "\n${BOLD}── $1 ───────────────────────────────────────${NC}"; }

echo -e "${BOLD}"
echo "  ╔══════════════════════════════════════╗"
echo "  ║   🛡️  NeuralGuard Setup Script v1.0  ║"
echo "  ╚══════════════════════════════════════╝"
echo -e "${NC}"


# ── 1. Check Requirements ─────────────────────────────────────────────────────
step "Checking system requirements"

# Python 3.11+
if command -v python3.11 &>/dev/null; then
  PYTHON=python3.11
elif command -v python3 &>/dev/null && python3 -c "import sys; assert sys.version_info >= (3,11)" 2>/dev/null; then
  PYTHON=python3
else
  error "Python 3.11+ required. Install from https://python.org"
fi
success "Python: $($PYTHON --version)"

# Node 18+
if ! command -v node &>/dev/null; then
  warn "Node.js not found — frontend won't be set up. Install from https://nodejs.org"
  HAS_NODE=false
else
  NODE_VER=$(node -e "process.exit(parseInt(process.version.slice(1)) < 18 ? 1 : 0)" && echo "ok" || echo "old")
  if [ "$NODE_VER" = "ok" ]; then
    success "Node.js: $(node --version)"
    HAS_NODE=true
  else
    warn "Node.js 18+ recommended. Current: $(node --version)"
    HAS_NODE=true
  fi
fi

# Docker
if command -v docker &>/dev/null; then
  success "Docker: $(docker --version | cut -d' ' -f3)"
  HAS_DOCKER=true
else
  warn "Docker not found — you'll need to run PostgreSQL and Redis manually."
  HAS_DOCKER=false
fi

# Git
command -v git &>/dev/null && success "Git: $(git --version | cut -d' ' -f3)" || warn "Git not found"


# ── 2. Python Virtual Environment ─────────────────────────────────────────────
step "Setting up Python virtual environment"

if [ ! -d ".venv" ]; then
  $PYTHON -m venv .venv
  success "Created .venv"
else
  info ".venv already exists — skipping creation"
fi

# Activate
source .venv/bin/activate
success "Virtual environment activated"


# ── 3. Install Python Dependencies ────────────────────────────────────────────
step "Installing Python dependencies"

pip install --upgrade pip --quiet
info "Installing from requirements.txt (this may take 3–5 minutes)..."
pip install -r requirements.txt --quiet
success "Python dependencies installed"

# CPU-only torch if no CUDA
if ! python -c "import torch; assert torch.cuda.is_available()" 2>/dev/null; then
  warn "No CUDA GPU detected — models will run on CPU (slower for training)"
fi


# ── 4. Download Language Model ────────────────────────────────────────────────
step "Downloading spaCy English model"

python -m spacy download en_core_web_sm --quiet
success "spaCy model downloaded"


# ── 5. Environment Variables ──────────────────────────────────────────────────
step "Setting up environment variables"

if [ ! -f ".env" ]; then
  cp .env.example .env
  success ".env created from .env.example"
  warn "Edit .env with your API keys before running the server"
else
  info ".env already exists — skipping"
fi


# ── 6. Frontend Setup ─────────────────────────────────────────────────────────
if [ "$HAS_NODE" = true ]; then
  step "Installing frontend dependencies"
  cd frontend
  npm install --silent
  cd ..
  success "Frontend dependencies installed"
fi


# ── 7. Docker Services ────────────────────────────────────────────────────────
if [ "$HAS_DOCKER" = true ]; then
  step "Starting Docker services (PostgreSQL + Redis + MLflow)"
  docker compose -f docker/docker-compose.yml up -d postgres redis mlflow
  info "Waiting for PostgreSQL to be ready..."
  sleep 5
  success "Docker services started"
else
  warn "Skipping Docker services — start PostgreSQL and Redis manually"
fi


# ── 8. Database Migrations ────────────────────────────────────────────────────
step "Running database migrations"

if [ "$HAS_DOCKER" = true ]; then
  cd backend
  python -m alembic upgrade head 2>/dev/null && success "Migrations applied" || warn "Migration failed — check DATABASE_URL in .env"
  cd ..
else
  warn "Skipping migrations — no Docker. Run 'cd backend && python -m alembic upgrade head' manually."
fi


# ── 9. Create weights directory ───────────────────────────────────────────────
mkdir -p weights data/raw data/processed
success "Directories created: weights/, data/raw/, data/processed/"


# ── Done ──────────────────────────────────────────────────────────────────────
echo -e "\n${GREEN}${BOLD}"
echo "  ╔══════════════════════════════════════════════╗"
echo "  ║   ✅  NeuralGuard Setup Complete!            ║"
echo "  ╚══════════════════════════════════════════════╝"
echo -e "${NC}"

echo -e "${BOLD}Next steps:${NC}"
echo ""
echo -e "  ${BLUE}1. Download training datasets:${NC}"
echo "     python scripts/download_datasets.py"
echo ""
echo -e "  ${BLUE}2. Train the models (in order):${NC}"
echo "     python notebooks/01_roberta_training.py"
echo "     python notebooks/02_url_visual_training.py"
echo ""
echo -e "  ${BLUE}3. Start the backend API:${NC}"
echo "     uvicorn backend.api.main:app --reload --port 8000"
echo ""
if [ "$HAS_NODE" = true ]; then
echo -e "  ${BLUE}4. Start the frontend dashboard:${NC}"
echo "     cd frontend && npm run dev"
echo ""
fi
echo -e "  ${BLUE}5. Open the dashboard:${NC}"
echo "     http://localhost:3000"
echo ""
echo -e "  ${BLUE}6. View MLflow experiments:${NC}"
echo "     http://localhost:5000"
echo ""
echo -e "${YELLOW}📚 See README.md for full documentation.${NC}"
