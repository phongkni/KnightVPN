@echo off
setlocal
call "%~dp0Build-Release-AnyCPU.cmd"
if errorlevel 1 exit /b 1

set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" (
  echo ERROR: Inno Setup 6 ISCC.exe was not found.
  echo Install Inno Setup 6, then run this script again.
  pause
  exit /b 1
)

"%ISCC%" "%~dp0installer\KnightVPN.iss"
if errorlevel 1 (
  pause
  exit /b 1
)

echo.
echo Installer created under installer\output\
pause
endlocal
