@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title Tapline Packager
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY (
  echo Python 3.11+ is required: https://www.python.org/downloads/
  pause
  exit /b 1
)
%PY% tools\packager.py %*
if errorlevel 1 pause
