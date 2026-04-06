@echo off
echo ========================================
echo   SENTINELTLS - COMPLETE SYSTEM LAUNCHER
echo ========================================
echo.

REM Check if virtual environment exists
if not exist ".venv\" (
    echo ERROR: Virtual environment not found!
    echo Please run: python -m venv .venv
    pause
    exit /b 1
)

echo [1/5] Activating virtual environment...
call .venv\Scripts\activate.bat
if errorlevel 1 (
    echo ERROR: Failed to activate virtual environment
    pause
    exit /b 1
)
echo ✓ Virtual environment activated
echo.

echo [2/5] Checking Ollama (optional)...
curl -s http://localhost:11434/api/tags >nul 2>&1
if errorlevel 1 (
    echo ⚠ Ollama not running (optional - system works without it)
    echo   To enable AI explanations, run: ollama serve
) else (
    echo ✓ Ollama is running - AI explanations enabled
)
echo.

echo [3/5] Starting Backend API...
start "SentinelTLS API" cmd /k "cd /d %~dp0 && call .venv\Scripts\activate.bat && python backend\api.py"
echo ✓ API starting on port 8000...
echo   Waiting 15 seconds for API to initialize...
timeout /t 15 /nobreak >nul
echo.

echo [4/5] Testing API connection...
python -c "import requests; r = requests.get('http://localhost:8000/health', timeout=10); print('✓ API Status:', r.json()['status'])" 2>nul
if errorlevel 1 (
    echo ⚠ API not responding yet, waiting 10 more seconds...
    timeout /t 10 /nobreak >nul
)
echo.

echo [5/5] Starting Frontend Dashboard...
start "SentinelTLS Dashboard" cmd /k "cd /d %~dp0 && call .venv\Scripts\activate.bat && streamlit run frontend\dashboard.py"
echo ✓ Dashboard starting on port 8501...
echo   Waiting 20 seconds for dashboard to initialize...
timeout /t 20 /nobreak >nul
echo.

echo ========================================
echo   SYSTEM STARTED SUCCESSFULLY!
echo ========================================
echo.
echo   API Server:     http://localhost:8000
echo   API Docs:       http://localhost:8000/docs
echo   Dashboard:      http://localhost:8501
echo.
echo Opening dashboard in browser...
start http://localhost:8501
echo.
echo ========================================
echo   IMPORTANT:
echo   - Keep both CMD windows open
echo   - Dashboard will load in 30-40 seconds
echo   - Press Ctrl+C in each window to stop
echo ========================================
echo.
pause
