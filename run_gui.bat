@echo off
rem Launches the InsiderWatch desktop app. First run creates .venv and installs dependencies.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo First run: creating virtual environment and installing packages...
    py -m venv .venv || goto :error
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto :error
)
start "" ".venv\Scripts\pythonw.exe" -m insiderwatch gui
exit /b 0
:error
echo.
echo Setup failed. Check that Python 3.10+ is installed and available as "py".
pause
