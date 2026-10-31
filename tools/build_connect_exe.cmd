@echo off
rem Builds frontend\public\HabitusConnect.exe, the download on the Account page (Windows only).
rem A clean virtual environment keeps the .exe small: only the agent's libraries go in.
rem Usage: tools\build_connect_exe.cmd [path\to\python.exe]   (log: build_connect_exe.log next to this file)
setlocal
cd /d "%~dp0.."
set "PY=%~1"
if "%PY%"=="" set "PY=python"
set "VENV=%TEMP%\habitus-connect-build"
call :main > "%~dp0build_connect_exe.log" 2>&1
echo exit=%errorlevel% >> "%~dp0build_connect_exe.log"
exit /b

:main
if not exist "%VENV%\Scripts\python.exe" "%PY%" -m venv "%VENV%" || exit /b 1
"%VENV%\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check psutil requests pyinstaller || exit /b 2
"%VENV%\Scripts\python.exe" -m PyInstaller --noconfirm --clean --onefile --noconsole --name HabitusConnect --paths src --distpath frontend\public --workpath "%VENV%\work" --specpath "%VENV%" tools\habitus_connect.py || exit /b 3
dir frontend\public\HabitusConnect.exe
exit /b 0
