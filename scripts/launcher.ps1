[Console]::InputEncoding  = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$Host.UI.RawUI.WindowTitle = 'phishprobe 网址安全检测'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

$ExePath    = Join-Path $ProjectRoot 'target\release\phishprobe.exe'
$ReportDir  = Join-Path $ProjectRoot 'reports'
$CacheDir   = Join-Path $ProjectRoot '.phishprobe_cache'
New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null

function Get-ChromePath {
    foreach ($p in @(
        "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe",
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe"
    )) {
        if ($p -and (Test-Path -LiteralPath $p)) { return $p }
    }
    return $null
}

function Open-InBrowser([string]$FilePath) {
    if (-not (Test-Path -LiteralPath $FilePath)) { return }
    $chrome = Get-ChromePath
    if ($chrome) {
        Start-Process -FilePath $chrome -ArgumentList "`"$FilePath`""
    } else {
        Start-Process -FilePath $FilePath
    }
}

function Get-SystemProxyUrl {
    try {
        $reg = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
        if ($reg -and $reg.ProxyEnable -eq 1 -and -not [string]::IsNullOrWhiteSpace($reg.ProxyServer)) {
            $srv = $reg.ProxyServer.Trim()
            if ($srv -notmatch '^https?://') { $srv = "http://$srv" }
            return $srv
        }
    } catch {}
    return $null
}

function Ensure-Binary {
    if (Test-Path -LiteralPath $ExePath) { return $true }
    Write-Host '正在编译 phishprobe...' -ForegroundColor Yellow
    $env:RUSTUP_HOME = 'D:\rust\rustup'
    $env:CARGO_HOME  = 'D:\rust\cargo'
    $env:PATH        = "D:\rust\cargo\bin;$env:PATH"
    $proxy = Get-SystemProxyUrl
    if ($proxy) {
        $env:HTTP_PROXY  = $proxy
        $env:HTTPS_PROXY = $proxy
    }
    & cargo build --release
    return ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $ExePath))
}

function Read-TargetUrl {
    $clip = ''
    try {
        $rawClip = Get-Clipboard -Raw -ErrorAction SilentlyContinue
        if ($rawClip) {
            $firstLine = ($rawClip -split "`r?`n" | Select-Object -First 1).Trim()
            if ($firstLine -match '^(https?://|[a-zA-Z0-9-]+\.[a-zA-Z]{2,})') {
                $clip = $firstLine
            }
        }
    } catch {}

    Write-Host ''
    if ($clip) {
        $preview = if ($clip.Length -gt 64) { $clip.Substring(0, 64) + '...' } else { $clip }
        Write-Host "剪贴板: $preview" -ForegroundColor DarkGray
        $inputUrl = Read-Host '粘贴网址 (直接回车用剪贴板，q 返回)'
        if ([string]::IsNullOrWhiteSpace($inputUrl)) { return $clip }
    } else {
        $inputUrl = Read-Host '粘贴网址 (q 返回)'
    }
    $trimmed = $inputUrl.Trim().Trim('"')
    if ($trimmed -eq 'q' -or $trimmed -eq 'Q' -or [string]::IsNullOrWhiteSpace($trimmed)) {
        return $null
    }
    return $trimmed
}

if (-not (Ensure-Binary)) {
    Write-Host '编译失败，请检查 Rust 环境。' -ForegroundColor Red
    Read-Host '按回车退出' | Out-Null
    exit 1
}

while ($true) {
    Clear-Host
    Write-Host ''
    Write-Host '  phishprobe 网址安全检测' -ForegroundColor Cyan
    Write-Host '  ───────────────────────' -ForegroundColor DarkGray
    Write-Host '  1. 检测网址 (在线)' -ForegroundColor White
    Write-Host '  2. 快速预检 (离线)' -ForegroundColor White
    Write-Host '  3. 批量检测 (.txt)' -ForegroundColor White
    Write-Host '  4. 准确率评测' -ForegroundColor White
    Write-Host '  5. 更新恶意网址库' -ForegroundColor White
    Write-Host '  6. 打开历史报告' -ForegroundColor White
    Write-Host '  0. 退出' -ForegroundColor DarkGray
    Write-Host ''

    $choice = (Read-Host '选择 [0-6]').Trim()

    switch ($choice) {
        '1' {
            $url = Read-TargetUrl
            if (-not $url) { continue }
            $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
            $htmlFile = Join-Path $ReportDir "report_$ts.html"
            Write-Host ''
            & $ExePath --cache-dir $CacheDir scan $url --html $htmlFile
            if (Test-Path -LiteralPath $htmlFile) {
                Open-InBrowser $htmlFile
            }
            Write-Host ''
            Read-Host '按回车继续' | Out-Null
        }
        '2' {
            $url = Read-TargetUrl
            if (-not $url) { continue }
            $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
            $htmlFile = Join-Path $ReportDir "offline_$ts.html"
            Write-Host ''
            & $ExePath --cache-dir $CacheDir scan --offline $url --html $htmlFile
            if (Test-Path -LiteralPath $htmlFile) {
                Open-InBrowser $htmlFile
            }
            Write-Host ''
            Read-Host '按回车继续' | Out-Null
        }
        '3' {
            Write-Host ''
            $listPath = (Read-Host '拖入或输入 .txt 路径 (q 返回)').Trim().Trim('"')
            if ($listPath -eq 'q' -or $listPath -eq 'Q' -or [string]::IsNullOrWhiteSpace($listPath)) { continue }
            if (-not (Test-Path -LiteralPath $listPath)) {
                Write-Host "找不到文件: $listPath" -ForegroundColor Red
                Read-Host '按回车继续' | Out-Null
                continue
            }
            $modeAns = (Read-Host '离线模式? [y/N]').Trim()
            $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
            $htmlFile = Join-Path $ReportDir "batch_$ts.html"
            $argsList = @('--cache-dir', $CacheDir, 'batch', $listPath, '--concurrency', '16', '--html', $htmlFile)
            if ($modeAns -eq 'y' -or $modeAns -eq 'Y') { $argsList += '--offline' }
            Write-Host ''
            & $ExePath @argsList
            if (Test-Path -LiteralPath $htmlFile) {
                Open-InBrowser $htmlFile
            }
            Write-Host ''
            Read-Host '按回车继续' | Out-Null
        }
        '4' {
            Write-Host ''
            & $ExePath --cache-dir $CacheDir eval
            Write-Host ''
            Read-Host '按回车继续' | Out-Null
        }
        '5' {
            Write-Host ''
            $proxy = Get-SystemProxyUrl
            if ($proxy) {
                & $ExePath --cache-dir $CacheDir update-feeds --proxy $proxy
            } else {
                & $ExePath --cache-dir $CacheDir update-feeds
            }
            Write-Host ''
            Read-Host '按回车继续' | Out-Null
        }
        '6' {
            Start-Process explorer.exe $ReportDir
        }
        '0' {
            break
        }
        default {
            Start-Sleep -Milliseconds 500
        }
    }
    if ($choice -eq '0') { break }
}
