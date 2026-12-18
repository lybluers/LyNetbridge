#Requires -Version 5.1
# Package an already built GUI client. Never execute an arbitrary input binary.
[CmdletBinding()]
param(
    [string]$ClientDir = (Join-Path $PSScriptRoot 'build'),
    [string]$Version,
    [string]$MakeNSIS
)
$ErrorActionPreference = 'Stop'

if (!$MakeNSIS) {
    $cmd = Get-Command makensis.exe -CommandType Application -ErrorAction SilentlyContinue
    $MakeNSIS = if ($cmd) { $cmd.Source } else { Join-Path ${env:ProgramFiles(x86)} 'NSIS\makensis.exe' }
}
if (!(Test-Path -LiteralPath $MakeNSIS -PathType Leaf)) {
    throw 'NSIS 3 is required. Supply -MakeNSIS with the path to makensis.exe.'
}
if (!$Version) {
    $Version = 'dev'
    if ((Test-Path -LiteralPath "$PSScriptRoot\.git") -and (Get-Command git.exe -ErrorAction SilentlyContinue)) {
        $Version = & git.exe -C $PSScriptRoot describe --tags --always
        if ($LASTEXITCODE -ne 0) { throw 'Cannot determine version. Supply -Version.' }
    }
}
$Version = $Version -replace '^v(?=\d)', ''
if ($Version -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$') { throw 'Invalid version.' }
$fileVersion = '0.0.0.0'
if ($Version -match '^(\d+\.\d+\.\d+)(?:-|$)') { $fileVersion = "$($Matches[1]).0" }
$ClientDir = (Resolve-Path -LiteralPath $ClientDir).ProviderPath
$exe = Join-Path $ClientDir 'netbridge.exe'
$pe = [IO.File]::ReadAllBytes($exe)
$offset = [BitConverter]::ToInt32($pe, 60)
if ([BitConverter]::ToUInt32($pe, $offset) -ne 0x4550 -or
    [BitConverter]::ToUInt16($pe, $offset + 4) -ne 0x8664 -or
    [BitConverter]::ToUInt16($pe, $offset + 92) -ne 2) {
    throw 'Expected a Windows x64 GUI client.'
}
foreach ($item in 'wintun.dll', 'windivert\WinDivert.dll', 'windivert\WinDivert64.sys') {
    $expected = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot "deploy\$item")).Hash
    if ((Get-FileHash -LiteralPath (Join-Path $ClientDir $item)).Hash -ne $expected) {
        throw "Unexpected driver file: $item"
    }
}
$out = Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$setup = Join-Path $out "NetBridge-Setup-v$Version-windows-amd64.exe"
& $MakeNSIS /V3 /WX /INPUTCHARSET UTF8 "/DVERSION=$Version" "/DFILE_VERSION=$fileVersion" "/DPAYLOAD=$ClientDir" "/DSETUP_FILE=$setup" "$PSScriptRoot\deploy\windows\client.nsi"
if ($LASTEXITCODE -ne 0) { throw 'NSIS compilation failed.' }
$hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$setup.sha256", "$hash  $([IO.Path]::GetFileName($setup))`n", [Text.Encoding]::ASCII)
Write-Host "Setup: $setup"
Write-Host "SHA256: $hash"
