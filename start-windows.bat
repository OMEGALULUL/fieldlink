@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul || (echo Python isn't installed. Get 3.12 or newer from python.org, choose "Install for all users", then run this again. & pause & exit /b 1)
if not exist .venv\ready (
  echo Setting up, this takes a minute the first time...
  py -3 -m venv .venv || (pause & exit /b 1)
  .venv\Scripts\python -m pip install --quiet --disable-pip-version-check -r requirements.txt || (echo The libraries couldn't be downloaded. Check the internet connection. & pause & exit /b 1)
  echo ok> .venv\ready
)
.venv\Scripts\python run.py %*
pause
