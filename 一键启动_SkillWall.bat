@echo off
chcp 65001 >nul
cd /d "%~dp0"

title SkillWall Zero-Trust Agent Gateway

echo ============================================================
echo   SkillWall - Agent/Skills Zero-Trust Security Console
echo ============================================================
echo.

if not exist ".env" (
    echo [INFO] .env not found - launching in local MOCK_MODE=true
    set "MOCK_MODE=true"
    echo [INFO] Default Demo Login: admin / skillwall-demo-pass
) else (
    echo [INFO] Detected local .env - launching with .env settings
)

echo [INFO] Service URL: http://127.0.0.1:8000
echo [INFO] Browser will open automatically in 2 seconds...
echo [INFO] Press Ctrl+C in this window to stop the server.
echo.

start "" /b cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:8000"

python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

echo.
echo [INFO] Server stopped.
pause
