@echo off
chcp 65001 >nul
cd /d "%~dp0"

title SkillWall Zero-Trust Agent Gateway (Zero-Server Local Mode)

echo ============================================================
echo   SkillWall - Agent/Skills Zero-Trust Security Console
echo   Zero-Server Local Mode: SQLite + InMemoryRedis + Mock MaaS
echo ============================================================
echo.
echo [INFO] This launcher forces local-only backends (no Huawei Cloud).
echo [INFO] Service URL: http://127.0.0.1:8000
echo [INFO] Demo Login : admin / (AUTH_PASSWORD in .env, default skillwall-demo-pass)
echo [INFO] Browser will open automatically in 2 seconds...
echo [INFO] Press Ctrl+C in this window to stop the server.
echo.

start "" /b cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:8000"

python scripts\dev_local.py

echo.
echo [INFO] Server stopped.
pause
