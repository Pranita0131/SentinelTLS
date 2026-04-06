@echo off
echo ╔═══════════════════════════════════════════════════════════╗
echo ║         SentinelTLS - Hackathon Demo Launcher            ║
echo ║  Detect. Explain. Prevent — Without Decryption.          ║
echo ╚═══════════════════════════════════════════════════════════╝
echo.

cd /d "%~dp0"

echo [1/3] Checking API Server...
curl -s http://localhost:8000/health >nul 2>&1
if %errorlevel% equ 0 (
    echo     ✅ API Server is running on port 8000
    echo     📖 API Docs: http://localhost:8000/docs
) else (
    echo     ⚠️  API Server not running. Starting now...
    start "SentinelTLS API" cmd /k "python backend/api.py"
    timeout /t 5 /nobreak >nul
    echo     ✅ API Server started
)

echo.
echo [2/3] Opening API Documentation...
start http://localhost:8000/docs
timeout /t 2 /nobreak >nul

echo.
echo [3/3] Starting Dashboard...
echo     🌐 Dashboard will open at http://localhost:8501
echo.
start "SentinelTLS Dashboard" cmd /k "streamlit run frontend/dashboard.py"

echo.
echo ╔═══════════════════════════════════════════════════════════╗
echo ║                    DEMO READY!                            ║
echo ╠═══════════════════════════════════════════════════════════╣
echo ║  API Server:   http://localhost:8000                      ║
echo ║  API Docs:     http://localhost:8000/docs                 ║
echo ║  Dashboard:    http://localhost:8501                      ║
echo ╚═══════════════════════════════════════════════════════════╝
echo.
echo Press any key to exit...
pause >nul
