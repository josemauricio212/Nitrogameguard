@echo off
setlocal
cd /d "%~dp0"
where pyw >nul 2>&1
if not errorlevel 1 (
  start "" pyw -3 -m nitroguard gui
  exit /b 0
)
py -3 -m nitroguard gui
if errorlevel 1 (
  echo Falha. Instale Python 3.11 ou mais recente de python.org, com Tcl/Tk e o launcher py.
  pause
)
