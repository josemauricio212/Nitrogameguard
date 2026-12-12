@echo off
setlocal
cd /d "%~dp0"
py -3 -m unittest discover -s tests -v
if errorlevel 1 goto fail
rem Use the isolated readiness CLI to avoid changing shared entrypoints.
py -3 -m nitroguard.readiness validate-windows
if errorlevel 1 goto fail
py -3 -m nitroguard.readiness gaming-probe --cycles 3
if errorlevel 1 goto fail
echo Diagnostic finished. Results are not a security certification.
pause
exit /b 0
:fail
echo Validation incomplete. Review the output. Do not disable any protection.
pause
exit /b 2
