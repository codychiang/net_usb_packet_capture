# `start.bat`

- SHA-256: `02ea9d25054a9816584d1ad4bb543d2cd5d0772c9d2d43b22ec14893c80cc047`
- EOL: `crlf`

````bat
@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title Tapline
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY (
  echo Python 3.11+ is required: https://www.python.org/downloads/
  pause
  exit /b 1
)
%PY% run.py %*
if errorlevel 1 pause

````
