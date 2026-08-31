@echo off
setlocal
set "SERVICE=KnightVPNService"
net session >nul 2>&1
if errorlevel 1 (
  echo ERROR: Run this file as Administrator.
  pause
  exit /b 1
)
net stop "%SERVICE%" /y >nul 2>&1
timeout /t 1 /nobreak >nul
sc delete "%SERVICE%"
echo KnightVPN Service removed.
