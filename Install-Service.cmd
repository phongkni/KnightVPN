@echo off
setlocal
set "SERVICE=KnightVPNService"
set "EXE=%~dp0src\KnightVPN.Service\bin\Release\KnightVPN.Service.exe"

net session >nul 2>&1
if errorlevel 1 (
  echo ERROR: Run this file as Administrator.
  pause
  exit /b 1
)

if not exist "%EXE%" (
  echo ERROR: KnightVPN.Service.exe was not found.
  echo Build Release ^| Any CPU first, or run Build-Release-AnyCPU.cmd.
  pause
  exit /b 1
)

sc query "%SERVICE%" >nul 2>&1
if not errorlevel 1 (
  echo Stopping existing KnightVPN Service...
  net stop "%SERVICE%" /y >nul 2>&1
  timeout /t 1 /nobreak >nul
  sc delete "%SERVICE%" >nul 2>&1
  timeout /t 2 /nobreak >nul
)

echo Installing KnightVPN Service...
sc create "%SERVICE%" binPath= "\"%EXE%\"" start= auto DisplayName= "KnightVPN Service"
if errorlevel 1 goto :fail
sc description "%SERVICE%" "KnightVPN privileged Kerio :4090 VPN engine"
sc failure "%SERVICE%" reset= 86400 actions= restart/5000/restart/15000/restart/30000
sc start "%SERVICE%"
if errorlevel 1 goto :fail

echo.
echo KnightVPN Service installed and started successfully.
sc query "%SERVICE%"
exit /b 0

:fail
echo.
echo ERROR: Could not install or start KnightVPN Service.
pause
exit /b 1
