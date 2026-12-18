#Requires -Version 5.1
# 从 Windows 构建两个 amd64 平台的客户端和服务端，并执行本机 Go 测试。
param([string]$GoExe, [switch]$UbuntuServer, [ValidatePattern('^[a-zA-Z0-9_.+-]+$')][string]$Version)

$ErrorActionPreference = 'Stop'

if (-not $GoExe) {
    $goCommand = Get-Command go.exe -CommandType Application -ErrorAction SilentlyContinue
    if ($goCommand) {
        $GoExe = $goCommand.Source
    } else {
        $candidates = @(
            if ($env:GOROOT) { Join-Path $env:GOROOT 'bin\go.exe' }
            if ($env:ProgramFiles) { Join-Path $env:ProgramFiles 'Go\bin\go.exe' }
            'C:\Go\bin\go.exe'
            'D:\Sofware\go\bin\go.exe'
        )
        $GoExe = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    }
}
if (-not $GoExe -or -not (Test-Path -LiteralPath $GoExe -PathType Leaf)) {
    throw '找不到 go.exe，请指定 .\build.ps1 -GoExe "完整路径\go.exe"'
}
$GoExe = (Resolve-Path -LiteralPath $GoExe).ProviderPath

function Invoke-NetBridgeGo {
    param([string[]]$Arguments)
    & $GoExe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Go 命令失败，退出码 $LASTEXITCODE。参数 $($Arguments -join ' ')"
    }
}

$original = @{}
foreach ($name in 'GOOS', 'GOARCH', 'GOAMD64', 'CGO_ENABLED') {
    $original[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}

Push-Location -LiteralPath $PSScriptRoot
try {
    if (!$Version -and (Test-Path -LiteralPath '.git') -and (Get-Command git.exe -CommandType Application -ErrorAction SilentlyContinue)) {
        try {
            $description = & git.exe describe --tags --always 2>$null
            if ($LASTEXITCODE -eq 0 -and $description -match '^[a-zA-Z0-9_.+-]+$') {
                $version = $description
            }
        } catch {
            Write-Verbose '无法读取 Git 版本，使用 v2-dev'
        }
    }

    if (!$Version) { $Version = 'v2-dev' }
    New-Item -ItemType Directory -Force -Path build | Out-Null
    $ldflags = "-s -w -X main.version=$version"
    $env:GOARCH = 'amd64'
    $env:GOAMD64 = 'v1'
    $env:CGO_ENABLED = '0'
    Write-Host "Go 工具链  $GoExe"
    if ($UbuntuServer) {
        $package = 'NetBridge-Ubuntu'
        $dest = Join-Path $PSScriptRoot "build/$package"
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        $files = @('install-ubuntu.sh', 'netbridge-server.service')
        foreach ($file in $files) {
            $text = [IO.File]::ReadAllText((Join-Path $PSScriptRoot "deploy/$file"))
            [IO.File]::WriteAllText((Join-Path $dest $file), $text.Replace("`r`n", "`n"))
        }
        Invoke-NetBridgeGo -Arguments @('test', '-count=1', './internal/server', './internal/rendezvous')
        $env:GOOS = 'linux'
        foreach ($arch in 'amd64', 'arm64') {
            $env:GOARCH = $arch
            $file = "netbridge-server-linux-$arch"
            $files += $file
            Invoke-NetBridgeGo -Arguments @('build', '-trimpath', '-ldflags', $ldflags, '-o', "$dest/$file", './cmd/netbridge-server')
        }
        $entries = @($files | ForEach-Object { "$package/$_" })
        & tar.exe -czf "build/$package.tar.gz" -C build @entries
        if ($LASTEXITCODE -ne 0) { throw 'Ubuntu 服务端打包失败' }
        Write-Host "Ubuntu 服务端安装包  build/$package.tar.gz" -ForegroundColor Green
        return
    }
    foreach ($platform in 'windows', 'linux') {
        $env:GOOS = $platform
        $suffix = if ($platform -eq 'windows') { '.exe' } else { '-linux-amd64' }
        foreach ($project in 'netbridge', 'netbridge-server') {
            $output = "build/$project$suffix"
            Write-Host "构建 $output" -ForegroundColor Cyan
            $flags = $ldflags
            if ($platform -eq 'windows' -and $project -eq 'netbridge') {
                # 让 Windows 从启动时就按桌面程序加载，包含 UAC 重启的实例。
                $flags += ' -H=windowsgui'
            }
            Invoke-NetBridgeGo -Arguments @('build', '-trimpath', '-ldflags', $flags, '-o', $output, "./cmd/$project")
        }
    }
    Copy-Item -LiteralPath 'deploy/wintun.dll' -Destination 'build/wintun.dll' -Force

    New-Item -ItemType Directory -Force -Path 'build/windivert' | Out-Null
    foreach ($file in 'WinDivert.dll', 'WinDivert64.sys', 'README', 'LICENSE', 'CHANGELOG', 'ORIGIN.md') {
        $source = "deploy/windivert/$file"
        $target = "build/windivert/$file"
        # 已加载的驱动在重启前可能仍被占用，未变动时无需覆盖。
        if (!(Test-Path -LiteralPath $target) -or
            (Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $target).Hash) {
            Copy-Item -LiteralPath $source -Destination $target -Force
        }
    }
    $env:GOOS = 'windows'
    Write-Host '执行 Windows amd64 测试' -ForegroundColor Cyan
    Invoke-NetBridgeGo -Arguments @('test', '-count=1', './...')
    Write-Host '构建和测试完成，产物位于 build/' -ForegroundColor Green
} finally {
    foreach ($name in $original.Keys) {
        [Environment]::SetEnvironmentVariable($name, $original[$name], 'Process')
    }
    Pop-Location
}
