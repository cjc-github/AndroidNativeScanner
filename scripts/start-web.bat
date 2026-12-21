@echo off
rem SOInsight Web console launcher - double-click to start the local server.
rem Prefers the project-local backend\.venv so dependencies never touch system Python.
setlocal
cd /d "%~dp0.."

set "VENV_DIR=%CD%\backend\.venv"
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"
if exist "%VENV_PY%" goto use_venv

set "PY="
set "PY_LAUNCH_ARGS="
where py >nul 2>nul
if not errorlevel 1 (
  set "PY=py"
  set "PY_LAUNCH_ARGS=-3"
) else (
  where python >nul 2>nul
  if not errorlevel 1 set "PY=python"
)
if not defined PY (
  echo Python was not found and local backend\.venv is missing. Run scripts\start.ps1 first. 1>&2
  pause
  exit /b 1
)
echo [start-web] Warning: local backend\.venv not found, using system Python. Run scripts\start.ps1 first. 1>&2
"%PY%" %PY_LAUNCH_ARGS% backend\server.py %*
if errorlevel 1 pause
exit /b

:use_venv
set "VIRTUAL_ENV=%VENV_DIR%"
set "PATH=%VENV_DIR%\Scripts;%PATH%"
set "PYTHONPATH=%CD%\backend\src"
set "PYTHONNOUSERSITE=1"
set "PIP_REQUIRE_VIRTUALENV=1"
set "PYTHONHOME="
"%VENV_PY%" backend\server.py %*
if errorlevel 1 pause
exit /b
