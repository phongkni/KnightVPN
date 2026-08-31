@echo off
setlocal
if not exist "%~dp0vendor\wintun\bin\x86\wintun.dll" (
  echo Wintun DLL not prepared. Running Prepare-Wintun.cmd...
  call "%~dp0Prepare-Wintun.cmd"
  if errorlevel 1 exit /b 1
)
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
  echo ERROR: vswhere.exe not found. Install Visual Studio 2019.
  pause
  exit /b 1
)
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -version "[16.0,17.0)" -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\MSBuild.exe`) do set "MSBUILD=%%i"
if not defined MSBUILD (
  echo ERROR: Visual Studio 2019 MSBuild not found.
  pause
  exit /b 1
)
"%MSBUILD%" "%~dp0KnightVPN-4090-VS2019.sln" /m /t:Rebuild /p:Configuration=Release /p:Platform="Any CPU"
if errorlevel 1 (
  pause
  exit /b 1
)
echo.
echo Phase 15 Release build completed.
echo Client : src\KnightVPN.Client\bin\Release\KnightVPN.Client.exe
echo Service: src\KnightVPN.Service\bin\Release\KnightVPN.Service.exe
echo For a source test, run Install-Service.cmd as Administrator once.
endlocal
