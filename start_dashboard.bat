@echo off
echo ========================================
echo Starting SentinelTLS Dashboard
echo ========================================
echo.
cd /d "%~dp0"
echo Current directory: %CD%
echo.
echo Starting Streamlit dashboard...
echo Dashboard will open in your browser automatically
echo.
python -m streamlit run frontend/dashboard.py
pause
