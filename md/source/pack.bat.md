# `pack.bat`

- SHA-256: `84f0d6c3812c6dcd138f3d7d4f1a21e3c6b5f509681d1acbb99b22a98448ad2c`
- EOL: `crlf`

````bat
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

````
