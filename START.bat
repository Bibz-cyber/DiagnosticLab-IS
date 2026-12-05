@echo off
setlocal
cd /d "%~dp0"

set "PYTHON=py -3"
where py >nul 2>nul || set "PYTHON=python"

if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment...
    %PYTHON% -m venv .venv || goto error
)

echo Installing dependencies...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt || goto error

echo Initializing database...
".venv\Scripts\python.exe" -m app.cli init-db || goto error

echo Seeding demo data...
".venv\Scripts\python.exe" -m app.cli seed || goto error

echo.
echo ============================================================
echo  Application: http://127.0.0.1:8000
echo.
echo  Patient: ivanov@example.com / Patient#2026
echo  Doctor:  doctor@lab.example / Doctor#2026
echo  Admin:   admin@lab.example  / Admin#2026
echo.
echo  Press Ctrl+C to stop the server.
echo ============================================================
echo.

if /i "%LAB_NO_RUN%"=="1" (
    echo Skipping server start: LAB_NO_RUN=1.
    goto end
)

".venv\Scripts\python.exe" run.py
goto end

:error
echo.
echo Failed to start the application. Check the messages above.
pause

:end
endlocal
