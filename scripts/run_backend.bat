@echo off
setlocal

set "ROOT=%~dp0.."
pushd "%ROOT%"

if not exist ".venv\Scripts\python.exe" (
  echo [NeuralGuard] Missing virtual environment at .venv\Scripts\python.exe
  echo Create it first, then install dependencies:
  echo   python -m venv .venv
  echo   .venv\Scripts\pip.exe install -r requirements.txt
  popd
  exit /b 1
)

echo [NeuralGuard] Starting backend on http://localhost:8000
echo [NeuralGuard] Visual logo model loads on first /v1/scan/logo request and may take time.
".venv\Scripts\python.exe" -m uvicorn backend.api.main:app --reload --host 0.0.0.0 --port 8000

set "EXITCODE=%ERRORLEVEL%"
popd
exit /b %EXITCODE%
