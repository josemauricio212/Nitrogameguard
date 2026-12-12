@echo off
cd /d "%~dp0"
python -m guard.gui
if errorlevel 1 pause
