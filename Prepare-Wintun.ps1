$ErrorActionPreference = 'Stop'

$Url = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
$ExpectedSha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Vendor = Join-Path $Root 'vendor\wintun'
$Temp = Join-Path $env:TEMP 'KnightVPN-Wintun-0.14.1'
$Zip = Join-Path $Temp 'wintun-0.14.1.zip'
$Extract = Join-Path $Temp 'extract'

New-Item -ItemType Directory -Force -Path $Temp | Out-Null
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $Extract

Write-Host 'Downloading official Wintun 0.14.1...'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Zip

$Actual = (Get-FileHash -Algorithm SHA256 $Zip).Hash.ToLowerInvariant()
if ($Actual -ne $ExpectedSha256) {
    throw "Wintun SHA-256 mismatch. Expected $ExpectedSha256, got $Actual"
}
Write-Host 'SHA-256 verified.'

Expand-Archive -Path $Zip -DestinationPath $Extract -Force
$Package = Join-Path $Extract 'wintun'
$Source = Join-Path $Package 'bin\x86\wintun.dll'
$DestDir = Join-Path $Vendor 'bin\x86'
if (-not (Test-Path $Source)) { throw "Missing $Source in official Wintun package." }
New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
Copy-Item -Force $Source (Join-Path $DestDir 'wintun.dll')

$License = Join-Path $Package 'LICENSE.txt'
if (Test-Path $License) { Copy-Item -Force $License (Join-Path $Vendor 'LICENSE.txt') }
$Header = Join-Path $Package 'include\wintun.h'
if (Test-Path $Header) { Copy-Item -Force $Header (Join-Path $Vendor 'wintun.h') }

Write-Host ''
Write-Host 'Wintun prepared successfully for the universal Any CPU build:'
Write-Host "  $Vendor\bin\x86\wintun.dll"
Write-Host ''
Write-Host 'KnightVPN Any CPU intentionally uses Prefer 32-bit.'
Write-Host 'The official x86 Wintun DLL contains the WoW64 bridge used on x64 and ARM64 Windows.'
