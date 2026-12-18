#Requires -Version 5.1
#Requires -RunAsAdministrator
# Opt-in test on a clean x64 Windows host. Leaves existing installs alone.
param(
    [Parameter(Mandatory=$true)][string]$Installer,
    [Parameter(Mandatory=$true)][string]$ClientDir
)
$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell' }
$installerPath = (Resolve-Path -LiteralPath $Installer).ProviderPath
$payload = (Resolve-Path -LiteralPath $ClientDir).ProviderPath
$program = Join-Path $env:ProgramFiles 'NetBridge'
$registry = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LyNetbridge'
$links = @(
    (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'NetBridge.lnk')
    (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'NetBridge.lnk')
)
$client = Join-Path $program 'netbridge.exe'
$remove = Join-Path $program 'Uninstall.exe'
$cfg = Join-Path $env:LOCALAPPDATA 'NetBridge\config.json'
$check = Join-Path $program ('keep-' + [guid]::NewGuid().ToString('N') + '.txt')
function Get-NetBridgeConfigDigest {
    if (Test-Path -LiteralPath $cfg) { return (Get-FileHash -LiteralPath $cfg).Hash }
    return 'absent'
}
function Invoke-NetBridgeSetupTest([string]$Path, [int]$Expected = 0) {
    $p = Start-Process -FilePath $Path -ArgumentList '/S' -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ne $Expected) { throw "Exit code $($p.ExitCode) from $Path (expected $Expected)" }
}
$before = Get-NetBridgeConfigDigest
foreach ($path in @($program, $registry) + $links) {
    if (Test-Path -LiteralPath $path) { throw "Refusing to touch pre-existing path $path" }
}
$installed = $false
try {
    Invoke-NetBridgeSetupTest $installerPath
    $installed = $true
    $record = Get-ItemProperty -LiteralPath $registry
    if ($record.InstallLocation -ne $program -or $record.UninstallString -ne ('"'+$remove+'"') -or
        $record.DisplayVersion -ne (Get-Item -LiteralPath $installerPath).VersionInfo.ProductVersion) {
        throw 'Unexpected application registration'
    }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($link in $links) {
        if (!(Test-Path -LiteralPath $link)) { throw "Missing $link" }
        $shortcut = $shell.CreateShortcut($link)
        if ($shortcut.TargetPath -ne $client -or $shortcut.WorkingDirectory -ne $program -or $shortcut.Arguments) {
            throw "Unexpected shortcut target for $link"
        }
    }
    Write-Host "PASS x64 installation $($record.DisplayVersion), registry and shortcuts"
    $files = @('netbridge.exe','wintun.dll','windivert\WinDivert.dll','windivert\WinDivert64.sys',
        'windivert\LICENSE','windivert\README','windivert\CHANGELOG','windivert\ORIGIN.md')
    foreach ($file in $files) {
        if ((Get-FileHash -LiteralPath (Join-Path $program $file)).Hash -ne
            (Get-FileHash -LiteralPath (Join-Path $payload $file)).Hash) { throw "File changed: $file" }
    }
    if (!(Test-Path -LiteralPath "$program\wintun-LICENSE.txt") -or !(Test-Path -LiteralPath "$program\NetBridge.ico") -or
        (Test-Path -LiteralPath "$program\netbridge-server.exe")) { throw 'Unexpected setup contents' }
    Write-Host 'PASS client and driver payload hashes'
    [IO.File]::WriteAllText($check, 'retain')
    Invoke-NetBridgeSetupTest $installerPath
    Write-Host 'PASS repeat installation'
    $lock = [IO.File]::Open($client, 'Open', 'Read', 'Read')
    try {
        Invoke-NetBridgeSetupTest $installerPath 32
        # NSIS hands uninstall off to a temporary copy. The parent returns 0
        # even if the child refuses to remove the busy client.
        Invoke-NetBridgeSetupTest $remove
        if (!(Test-Path -LiteralPath $registry) -or !(Test-Path -LiteralPath $client) -or
            !(Test-Path -LiteralPath $remove)) { throw 'Uninstaller ignored a busy client' }
    } finally { $lock.Dispose() }
    Write-Host 'PASS busy client refused for install and uninstall'
    $smoke = Join-Path $PSScriptRoot 'windows_smoke.py'
    @'
import runpy,sys,tempfile,subprocess
from pathlib import Path
from contextlib import ExitStack
s=runpy.run_path(sys.argv[1])
s['start'].__globals__['BUILD']=Path(sys.argv[2])
assert s['subsystem']('netbridge.exe') == 2
with tempfile.TemporaryDirectory() as d, ExitStack() as stack:
    addr=s['start_client'](stack,Path(d),'setup-verify')
    assert s['request'](addr)['fake']
print('PASS installed GUI binary with an isolated simulated network')
'@ | python.exe - $smoke $program
    if ($LASTEXITCODE -ne 0) { throw 'Installed client smoke test failed' }
} finally {
    if ($installed -and (Test-Path -LiteralPath $remove)) {
        Invoke-NetBridgeSetupTest $remove
        $limit = (Get-Date).AddSeconds(10)
        while ((Test-Path -LiteralPath $registry) -and (Get-Date) -lt $limit) {
            Start-Sleep -Milliseconds 100
        }
    }
}
foreach ($path in @($client, $remove, $registry, "$program\windivert", "$program\wintun.dll") + $links) {
    if (Test-Path -LiteralPath $path) { throw "Uninstaller left $path" }
}
if ([IO.File]::ReadAllText($check) -ne 'retain') { throw 'Unknown file was modified' }
if ((Get-NetBridgeConfigDigest) -ne $before) { throw 'User config changed' }
Remove-Item -LiteralPath $check
[IO.Directory]::Delete($program, $false)
Write-Host 'PASS uninstall, unknown file and local client configuration preserved'
