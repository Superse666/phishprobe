# 一键编译 phishprobe CLI 与无黑框桌面程序，并安全同步根目录快捷可执行文件
$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $candidates = @()
    if ($env:CARGO_HOME) { $candidates += (Join-Path $env:CARGO_HOME 'bin') }
    if ($env:USERPROFILE) { $candidates += (Join-Path $env:USERPROFILE '.cargo\bin') }
    foreach ($cand in $candidates) {
        if (Test-Path -LiteralPath (Join-Path $cand 'cargo.exe')) {
            $env:PATH = "$cand;$env:PATH"
            break
        }
    }
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Error '未检测到 cargo，请先安装 Rust 工具链或配置 CARGO_HOME/PATH。'
    exit 1
}

$DesktopCopyPath = Join-Path $ProjectRoot 'phishprobe桌面版.exe'

function Test-FileLocked([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'ReadWrite', 'None')
        $fs.Close()
        return $false
    } catch {
        return $true
    }
}

$runningDesktop = Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessName -eq 'phishprobe-desktop' -or $_.ProcessName -eq 'phishprobe桌面版'
}
if ($runningDesktop -or (Test-FileLocked $DesktopCopyPath)) {
    Write-Host '检测到 phishprobe 桌面程序正在运行或 phishprobe桌面版.exe 正被占用。' -ForegroundColor Yellow
    Write-Host '请先关闭已打开的桌面版窗口（或在页面点击“退出后台服务”），然后重新运行 scripts/build.ps1。' -ForegroundColor Yellow
    exit 1
}

Write-Host '[1/4] 检查代码格式 (cargo fmt --check)...' -ForegroundColor Cyan
cargo fmt --check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '[2/4] 运行单元测试与集成测试...' -ForegroundColor Cyan
cargo test
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '[3/4] 运行 Clippy 静态检查...' -ForegroundColor Cyan
cargo clippy --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '[4/4] 编译 Release 双程序并同步根目录桌面版...' -ForegroundColor Cyan
cargo build --release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

try {
    Copy-Item -LiteralPath '.\target\release\phishprobe-desktop.exe' -Destination $DesktopCopyPath -Force
} catch {
    Write-Host "无法覆盖 $DesktopCopyPath（文件可能被占用或权限不足）：$($_.Exception.Message)" -ForegroundColor Red
    Write-Host '请关闭所有正在运行的 phishprobe 桌面窗口后重试。' -ForegroundColor Yellow
    exit 1
}

Get-Item '.\target\release\phishprobe.exe', '.\target\release\phishprobe-desktop.exe', $DesktopCopyPath |
    Select-Object Name, Length, LastWriteTime |
    Format-Table -AutoSize
