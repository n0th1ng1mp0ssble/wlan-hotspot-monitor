@echo off
setlocal
cd /d "%~dp0"
set PY_EXE=
where py >nul 2>nul && set PY_EXE=py -3
if not defined PY_EXE where python >nul 2>nul && set PY_EXE=python
if not defined PY_EXE (
  echo [ERROR] Python 3.10+ not found.
  pause
  exit /b 1
)
%PY_EXE% portal.py %*
if errorlevel 1 pause
