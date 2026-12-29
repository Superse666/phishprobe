# phishprobe Windows 交互式终端控制台启动器（支持源码目录与 Release 解压包即开即用）
[Console]::InputEncoding  = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$ScriptDir   = $PSScriptRoot
$ProjectRoot = Split-Path -Parent $ScriptDir
Set-Location -LiteralPath $ProjectRoot

function Resolve-WritableDataDirs {
    param([string]$Root)
    $portableMarker = Join-Path $Root '.portable'
    $isDevRepo = Test-Path -LiteralPath (Join-Path $Root 'Cargo.toml')
    $useLocal = $isDevRepo -or (Test-Path -LiteralPath $portableMarker)

    if (-not $useLocal) {
        # 试探当前目录是否可写（非系统只读目录如 Program Files 时默认使用就地目录以便绿色便携）
        try {
            $probe = Join-Path $Root (".phishprobe_write_probe_$PID")
            [System.IO.File]::WriteAllText($probe, 'ok')
            Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
            $useLocal = $true
        } catch {
            $useLocal = $false
        }
    }

    if ($useLocal) {
        $cache  = Join-Path $Root '.phishprobe_cache'
        $report = Join-Path $Root 'reports'
    } else {
        $base   = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'phishprobe' } else { Join-Path $env:USERPROFILE '.phishprobe' }
        $cache  = Join-Path $base 'cache'
        $report = Join-Path $base 'reports'
    }
    New-Item -ItemType Directory -Force -Path $cache  | Out-Null
    New-Item -ItemType Directory -Force -Path $report | Out-Null
    return @{ CacheDir = $cache; ReportDir = $report }
}

function Find-BinaryPath {
    param([string[]]$Candidates)
    foreach ($p in $Candidates) {
        if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
            return $p
        }
    }
    return $null
}

$DataDirs   = Resolve-WritableDataDirs -Root $ProjectRoot
$CacheDir   = $DataDirs.CacheDir
$ReportDir  = $DataDirs.ReportDir

$ExeCandidates = @(
    (Join-Path $ProjectRoot 'phishprobe.exe'),
    (Join-Path $ScriptDir 'phishprobe.exe'),
    (Join-Path $ProjectRoot 'target\release\phishprobe.exe'),
    (Join-Path $ProjectRoot 'target\debug\phishprobe.exe')
)
$DesktopCandidates = @(
    (Join-Path $ProjectRoot 'phishprobe-desktop.exe'),
    (Join-Path $ProjectRoot 'phishprobe桌面版.exe'),
    (Join-Path $ScriptDir 'phishprobe-desktop.exe'),
    (Join-Path $ProjectRoot 'target\release\phishprobe-desktop.exe'),
    (Join-Path $ProjectRoot 'target\debug\phishprobe-desktop.exe')
)

$ExePath        = Find-BinaryPath $ExeCandidates
$DesktopExePath = Find-BinaryPath $DesktopCandidates

# 检测 ANSI 虚拟终端支持（避免旧版 conhost.exe 输出原始转义序列）
function Test-VtSupport {
    if ($env:NO_COLOR) { return $false }
    if ($env:WT_SESSION -or $env:TERM_PROGRAM -or $PSVersionTable.PSVersion.Major -ge 7) {
        return $true
    }
    try {
        $reg = Get-ItemProperty 'HKCU:\Console' -Name 'VirtualTerminalLevel' -ErrorAction SilentlyContinue
        if ($reg -and $reg.VirtualTerminalLevel -eq 1) { return $true }
    } catch {}
    return $false
}

$UseAnsi = Test-VtSupport
$ESC = [char]27
if ($UseAnsi) {
    $C_RESET  = "$ESC[0m"
    $C_BOLD   = "$ESC[1m"
    $C_DIM    = "$ESC[38;5;244m"
    $C_BORDER = "$ESC[38;5;240m"
    $C_ACCENT = "$ESC[38;5;43m"
    $C_WHITE  = "$ESC[38;5;255m"
    $C_TEXT   = "$ESC[38;5;250m"
    $C_SAFE   = "$ESC[38;5;78m"
    $C_WARN   = "$ESC[38;5;214m"
    $C_DANGER = "$ESC[38;5;203m"
} else {
    $C_RESET = ''; $C_BOLD = ''; $C_DIM = ''; $C_BORDER = ''; $C_ACCENT = ''
    $C_WHITE = ''; $C_TEXT = ''; $C_SAFE = ''; $C_WARN = ''; $C_DANGER = ''
}

function Get-BoxInnerWidth {
    $cols = 80
    try {
        if ([Console]::WindowWidth -gt 0) { $cols = [Console]::WindowWidth }
    } catch {}
    $w = $cols - 6
    if ($w -lt 52) { $w = 52 }
    if ($w -gt 74) { $w = 74 }
    return $w
}

function Get-CharWidth([char]$ch) {
    $code = [int]$ch
    if (
        ($code -ge 0x2E80 -and $code -le 0x303F) -or
        ($code -ge 0x3040 -and $code -le 0x9FFF) -or
        ($code -ge 0xAC00 -and $code -le 0xD7A3) -or
        ($code -ge 0xF900 -and $code -le 0xFAFF) -or
        ($code -ge 0xFE10 -and $code -le 0xFE6F) -or
        ($code -ge 0xFF00 -and $code -le 0xFF60) -or
        ($code -ge 0xFFE0 -and $code -le 0xFFE6)
    ) {
        return 2
    }
    return 1
}

function Get-DisplayWidth([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return 0 }
    $plain = [regex]::Replace($Text, "\x1b\[[0-9;]*m", "")
    $w = 0
    foreach ($ch in $plain.ToCharArray()) {
        $w += (Get-CharWidth $ch)
    }
    return $w
}

function Truncate-DisplayPlain([string]$Text, [int]$MaxCols) {
    if ($MaxCols -le 1) { return '' }
    $w = 0
    $sb = [System.Text.StringBuilder]::new()
    foreach ($ch in $Text.ToCharArray()) {
        $cw = Get-CharWidth $ch
        if ($w + $cw -gt ($MaxCols - 1)) {
            [void]$sb.Append('…')
            break
        }
        [void]$sb.Append($ch)
        $w += $cw
    }
    return $sb.ToString()
}

function Pad-DisplayRight([string]$Text, [int]$TargetCols) {
    $width = Get-DisplayWidth $Text
    if ($width -gt $TargetCols) {
        $plain = [regex]::Replace($Text, "\x1b\[[0-9;]*m", "")
        $cut = Truncate-DisplayPlain $plain $TargetCols
        $padCut = $TargetCols - (Get-DisplayWidth $cut)
        if ($padCut -gt 0) { $cut += (' ' * $padCut) }
        return $cut
    }
    $pad = $TargetCols - $width
    if ($pad -gt 0) {
        return $Text + (' ' * $pad)
    }
    return $Text
}

function Write-BoxTop([int]$W) {
    Write-Host ("  ${C_BORDER}╭" + ('─' * $W) + "╮${C_RESET}")
}

function Write-BoxDivider([int]$W) {
    Write-Host ("  ${C_BORDER}├" + ('─' * $W) + "┤${C_RESET}")
}

function Write-BoxBottom([int]$W) {
    Write-Host ("  ${C_BORDER}╰" + ('─' * $W) + "╯${C_RESET}")
}

function Write-BoxLine([string]$InnerContent = '', [int]$W = 74) {
    $padded = Pad-DisplayRight $InnerContent $W
    Write-Host ("  ${C_BORDER}│${C_RESET}" + $padded + "${C_BORDER}│${C_RESET}")
}

function Open-HtmlReport([string]$FilePath) {
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { return }
    try {
        Invoke-Item -LiteralPath $FilePath
    } catch {
        Write-Host "  ${C_DIM}报告已保存：${FilePath}${C_RESET}"
    }
}

function Parse-WindowsProxyServer([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw)) { return $null }
    $trimmed = $Raw.Trim()
    if ($trimmed.Contains('=')) {
        $map = @{}
        foreach ($part in ($trimmed -split ';')) {
            $kv = $part.Trim() -split '=', 2
            if ($kv.Count -eq 2 -and -not [string]::IsNullOrWhiteSpace($kv[1])) {
                $map[$kv[0].Trim().ToLowerInvariant()] = $kv[1].Trim()
            }
        }
        foreach ($proto in @('https', 'http', 'socks')) {
            if ($map.ContainsKey($proto)) {
                $v = $map[$proto]
                if ($v -match '^[a-zA-Z][a-zA-Z0-9+.-]*://') { return $v }
                if ($proto -eq 'socks') { return "socks5://$v" }
                return "http://$v"
            }
        }
        return $null
    }
    if ($trimmed -match '^[a-zA-Z][a-zA-Z0-9+.-]*://') { return $trimmed }
    return "http://$trimmed"
}

function Get-SystemProxyUrl {
    foreach ($envName in @('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy')) {
        $val = [System.Environment]::GetEnvironmentVariable($envName)
        if (-not [string]::IsNullOrWhiteSpace($val)) {
            return $val.Trim()
        }
    }
    try {
        $reg = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
        if ($reg -and $reg.ProxyEnable -eq 1 -and -not [string]::IsNullOrWhiteSpace($reg.ProxyServer)) {
            return (Parse-WindowsProxyServer $reg.ProxyServer)
        }
    } catch {}
    return $null
}

function Get-FeedSummary {
    $feedFile = Join-Path $CacheDir 'urlhaus_online.txt'
    if (-not (Test-Path -LiteralPath $feedFile)) {
        return @{ Count = 0; Updated = '未初始化' }
    }
    try {
        $item = Get-Item -LiteralPath $feedFile
        $lines = (Get-Content -LiteralPath $feedFile | Where-Object { $_ -and -not $_.StartsWith('#') -and -not $_.StartsWith('!') }).Count
        return @{ Count = $lines; Updated = $item.LastWriteTime.ToString('MM-dd HH:mm') }
    } catch {
        return @{ Count = 0; Updated = '读取失败' }
    }
}

function Get-ReportCount {
    try {
        return (Get-ChildItem -LiteralPath $ReportDir -Filter '*.html' -File -ErrorAction SilentlyContinue).Count
    } catch {
        return 0
    }
}

function Get-EngineVersion([string]$BinPath) {
    if (-not $BinPath -or -not (Test-Path -LiteralPath $BinPath -PathType Leaf)) {
        return 'unknown'
    }
    try {
        $out = (& $BinPath --version 2>$null | Select-Object -First 1)
        if ($out -and $out -match '([0-9]+\.[0-9]+\.[0-9]+[^\s]*)') {
            return "v$($Matches[1])"
        }
    } catch {}
    return 'v0.3.0'
}

function Ensure-Binary {
    if ($script:ExePath -and (Test-Path -LiteralPath $script:ExePath -PathType Leaf)) {
        return $true
    }
    if (-not (Test-Path -LiteralPath (Join-Path $ProjectRoot 'Cargo.toml') -PathType Leaf)) {
        Write-Host ''
        Write-Host "  ${C_DANGER}未找到 phishprobe.exe。请确认解压包完整，或重新下载官方 Release 压缩包。${C_RESET}"
        return $false
    }

    Write-Host ''
    Write-Host "  ${C_ACCENT}●${C_RESET} 未检测到预编译二进制，正在编译 phishprobe Release 引擎与桌面程序..."
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        $cargoCandidates = @()
        if ($env:CARGO_HOME) { $cargoCandidates += (Join-Path $env:CARGO_HOME 'bin') }
        if ($env:USERPROFILE) { $cargoCandidates += (Join-Path $env:USERPROFILE '.cargo\bin') }
        foreach ($cand in $cargoCandidates) {
            if (Test-Path -LiteralPath (Join-Path $cand 'cargo.exe')) {
                $env:PATH = "$cand;$env:PATH"
                break
            }
        }
    }
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        Write-Host "  ${C_DANGER}未检测到 cargo，请先安装 Rust 工具链或直接下载预编译 Release 包。${C_RESET}"
        return $false
    }
    $proxy = Get-SystemProxyUrl
    if ($proxy) {
        $env:HTTP_PROXY  = $proxy
        $env:HTTPS_PROXY = $proxy
    }
    & cargo build --release
    if ($LASTEXITCODE -ne 0) { return $false }

    $script:ExePath        = Find-BinaryPath $ExeCandidates
    $script:DesktopExePath = Find-BinaryPath $DesktopCandidates
    return ($null -ne $script:ExePath)
}

function Write-SectionHeader([string]$Title, [string]$Sub) {
    $w = Get-BoxInnerWidth
    Write-Host ''
    Write-BoxTop $w
    Write-BoxLine "  ${C_ACCENT}●${C_RESET} ${C_BOLD}${C_WHITE}$Title${C_RESET}  ${C_DIM}$Sub${C_RESET}" $w
    Write-BoxBottom $w
    Write-Host ''
}

function Write-MenuRow([string]$Key, [string]$Title, [string]$Desc, [string]$Accent, [int]$W) {
    $titleCol = Pad-DisplayRight "${C_WHITE}$Title${C_RESET}" 16
    Write-BoxLine "  ${Accent}[$Key]${C_RESET}  $titleCol  ${C_DIM}$Desc${C_RESET}" $W
}

function Render-Dashboard([string]$VersionTag) {
    Clear-Host
    $w     = Get-BoxInnerWidth
    $feed  = Get-FeedSummary
    $rcnt  = Get-ReportCount
    $proxy = Get-SystemProxyUrl
    $proxyText = if ($proxy) { '系统代理' } else { '直连模式' }
    $feedText  = if ($feed.Count -gt 0) { "$($feed.Count.ToString('N0')) 条 ($($feed.Updated))" } else { '未初始化 (按 5 拉取)' }

    Write-Host ''
    Write-BoxTop $w
    Write-BoxLine "  ${C_ACCENT}${C_BOLD}phishprobe${C_RESET}  ${C_DIM}$VersionTag · 网址安全体检与 OWASP 2025 周边审计引擎${C_RESET}" $w
    Write-BoxDivider $w
    Write-BoxLine "  ${C_SAFE}●${C_RESET} ${C_TEXT}内核就绪${C_RESET}  ${C_DIM}│${C_RESET}  情报库 ${C_WHITE}$feedText${C_RESET}  ${C_DIM}│${C_RESET}  报告 ${C_WHITE}$rcnt${C_RESET}  ${C_DIM}│${C_RESET}  ${C_DIM}$proxyText${C_RESET}" $w
    Write-BoxDivider $w
    Write-BoxLine "  ${C_DIM}核心检测${C_RESET}" $w
    Write-MenuRow '1' '在线五维体检' '抗 SSRF + TLS/RDAP + 钓鱼 + OWASP 周边审计' $C_ACCENT $w
    Write-MenuRow '2' '离线极速预检' '零发包微秒级词法、同形字与高校/品牌仿冒' $C_ACCENT $w
    Write-MenuRow '3' '批量并发扫描' '导入 .txt 列表并发体检并统计 P50/P95 延迟' $C_ACCENT $w
    Write-BoxLine '' $w
    Write-BoxLine "  ${C_DIM}桌面工作台、评测与情报${C_RESET}" $w
    Write-MenuRow '4' '准确率基准评测' '运行内置脱敏基准验证 Precision/Recall/SSRF' $C_ACCENT $w
    Write-MenuRow '5' '更新恶意网址库' '免 Key 三源聚合 (OpenPhish / URLhaus / Phish)' $C_ACCENT $w
    Write-MenuRow '6' '启动图形桌面版' '无黑框独立 App 窗口 (深色默认 / 支持切浅色)' $C_SAFE $w
    Write-MenuRow '7' '打开历史报告' '浏览已自动归档的单页防 XSS HTML 报告目录' $C_ACCENT $w
    Write-BoxLine '' $w
    Write-MenuRow '0' '退出控制台' '结束当前会话' $C_DIM $w
    Write-BoxBottom $w
    Write-Host ''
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

    if ($clip) {
        $preview = if ($clip.Length -gt 64) { $clip.Substring(0, 64) + '...' } else { $clip }
        Write-Host "  ${C_DIM}剪贴板检测到链接：${C_RESET}${C_ACCENT}$preview${C_RESET}"
        $inputUrl = Read-Host '  输入网址 (直接回车使用剪贴板，q 返回)'
        if ([string]::IsNullOrWhiteSpace($inputUrl)) { return $clip }
    } else {
        $inputUrl = Read-Host '  粘贴待检测网址 (q 返回)'
    }
    $trimmed = $inputUrl.Trim().Trim('"')
    if ($trimmed -eq 'q' -or $trimmed -eq 'Q' -or [string]::IsNullOrWhiteSpace($trimmed)) {
        return $null
    }
    return $trimmed
}

if (-not (Ensure-Binary)) {
    Read-Host '  按回车退出' | Out-Null
    exit 1
}

$VersionTag = Get-EngineVersion $ExePath
$Host.UI.RawUI.WindowTitle = "phishprobe $VersionTag — 网址安全体检控制台"

while ($true) {
    Render-Dashboard $VersionTag
    $choice = (Read-Host "  ${C_ACCENT}▸${C_RESET} 请选择功能 [0-7]").Trim()

    switch ($choice) {
        '1' {
            Write-SectionHeader '在线五维并发体检' '抗 SSRF + 原生 TLS + RDAP + HTML + OWASP 2025'
            Write-Host "  ${C_DIM}提示：在线模式会直接请求目标（对方可见本机出口 IP），高度可疑链接建议先按 2 离线初筛。${C_RESET}"
            $url = Read-TargetUrl
            if (-not $url) { continue }
            $ts = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
            $htmlFile = Join-Path $ReportDir "report_$ts.html"
            Write-Host ''
            & $ExePath --cache-dir $CacheDir scan --html $htmlFile -- $url
            if (Test-Path -LiteralPath $htmlFile) {
                Open-HtmlReport $htmlFile
            }
            Write-Host ''
            Read-Host '  按回车返回主面板' | Out-Null
        }
        '2' {
            Write-SectionHeader '离线零发包极速预检' '不向目标发送任何网络请求，毫秒级初筛'
            $url = Read-TargetUrl
            if (-not $url) { continue }
            $ts = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
            $htmlFile = Join-Path $ReportDir "offline_$ts.html"
            Write-Host ''
            & $ExePath --cache-dir $CacheDir scan --offline --html $htmlFile -- $url
            if (Test-Path -LiteralPath $htmlFile) {
                Open-HtmlReport $htmlFile
            }
            Write-Host ''
            Read-Host '  按回车返回主面板' | Out-Null
        }
        '3' {
            Write-SectionHeader '批量并发扫描' '拖入或输入每行一条 URL 的文本文件'
            $listPath = (Read-Host '  输入 .txt 文件路径 (q 返回)').Trim().Trim('"')
            if ($listPath -eq 'q' -or $listPath -eq 'Q' -or [string]::IsNullOrWhiteSpace($listPath)) { continue }
            if (-not (Test-Path -LiteralPath $listPath -PathType Leaf)) {
                Write-Host "  ${C_DANGER}找不到文件：$listPath${C_RESET}"
                Read-Host '  按回车返回主面板' | Out-Null
                continue
            }
            $modeAns = (Read-Host '  是否使用离线零发包模式? [y/N]').Trim()
            $ts = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
            $htmlFile = Join-Path $ReportDir "batch_$ts.html"
            $argsList = @('--cache-dir', $CacheDir, 'batch', '--concurrency', '16', '--html', $htmlFile)
            if ($modeAns -eq 'y' -or $modeAns -eq 'Y') { $argsList += '--offline' }
            $argsList += '--'
            $argsList += $listPath
            Write-Host ''
            & $ExePath @argsList
            if (Test-Path -LiteralPath $htmlFile) {
                Open-HtmlReport $htmlFile
            }
            Write-Host ''
            Read-Host '  按回车返回主面板' | Out-Null
        }
        '4' {
            Write-SectionHeader '准确率基准评测' '内置脱敏样本 (正样本 / 钓鱼 / SSRF)'
            & $ExePath --cache-dir $CacheDir eval
            Write-Host ''
            Read-Host '  按回车返回主面板' | Out-Null
        }
        '5' {
            Write-SectionHeader '更新开源恶意网址库' 'OpenPhish + URLhaus 在线恶意域 + Phishing Filter'
            $proxy = Get-SystemProxyUrl
            if ($proxy) {
                Write-Host "  ${C_DIM}检测到系统代理：$proxy${C_RESET}"
                & $ExePath --cache-dir $CacheDir update-feeds --proxy $proxy
            } else {
                & $ExePath --cache-dir $CacheDir update-feeds
            }
            Write-Host ''
            Read-Host '  按回车返回主面板' | Out-Null
        }
        '6' {
            if ($DesktopExePath -and (Test-Path -LiteralPath $DesktopExePath -PathType Leaf)) {
                Start-Process -FilePath $DesktopExePath
                Write-Host "  ${C_SAFE}已启动 phishprobe 独立桌面程序。${C_RESET}"
            } else {
                Write-Host "  ${C_WARN}未找到 phishprobe-desktop.exe，正在回退浏览器工作台...${C_RESET}"
                $env:PHISHPROBE_CACHE_DIR = $CacheDir
                $env:PHISHPROBE_REPORT_DIR = $ReportDir
                $quotedCache = '"' + ($CacheDir -replace '"', '\"') + '"'
                $quotedReport = '"' + ($ReportDir -replace '"', '\"') + '"'
                Start-Process -FilePath $ExePath -ArgumentList @('--cache-dir', $quotedCache, 'ui', '--report-dir', $quotedReport)
            }
            Start-Sleep -Milliseconds 900
        }
        '7' {
            Invoke-Item -LiteralPath $ReportDir
        }
        '0' {
            break
        }
        default {
            Start-Sleep -Milliseconds 300
        }
    }
    if ($choice -eq '0') { break }
}
