@echo off
rem Builds the InsiderWatch program (no Python needed on the target PC).
rem   build_exe.bat          -> folder dist\InsiderWatch\ with InsiderWatch.exe (fast start)
rem   build_exe.bat onefile  -> single file dist\InsiderWatch.exe (slow start: unpacks on every run)
cd /d "%~dp0"
set MODE=--onedir
set EXE=dist\InsiderWatch\InsiderWatch.exe
if /i "%~1"=="onefile" (
    set MODE=--onefile
    set EXE=dist\InsiderWatch.exe
)
if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment and installing packages...
    py -m venv .venv || goto :error
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto :error
)
".venv\Scripts\python.exe" -m pip install pyinstaller || goto :error
".venv\Scripts\python.exe" -m PyInstaller --noconfirm %MODE% --windowed --name InsiderWatch ^
    --exclude-module tkinter --exclude-module pytest insiderwatch_app.py || goto :error
echo.
echo Running self-test of the built program...
for %%F in ("%EXE%") do set RESULT=%%~dpFselftest_result.txt
if exist "%RESULT%" del "%RESULT%"
start /wait "" "%EXE%" --selftest
if exist "%RESULT%" (
    echo Self-test result:
    type "%RESULT%"
) else (
    echo Self-test produced no result file - the program did not start correctly.
)
echo.
echo Built: %EXE%
pause
exit /b 0
:error
echo.
echo Build failed. See the messages above.
pause
