<div align="center">

<img src="https://cdn.jsdelivr.net/gh/Superse666/phishprobe@main/docs/assets/logo.webp" alt="phishprobe logo" width="116" height="116" />

<h1>phishprobe</h1>

<p><strong>单文件异步 URL 安全体检与中文反钓鱼取证引擎</strong></p>
<p><sub>Rust · Tokio · Anti-SSRF IP Pinning · Native rustls X.509 · MCP Server</sub></p>

[![Release](https://img.shields.io/github/v/release/Superse666/phishprobe?style=flat-square&color=0F766E&label=Release)](https://github.com/Superse666/phishprobe/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-1.85%2B-111315?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Binary Size](https://img.shields.io/badge/Single%20Binary-7.19%20MB-0F766E?style=flat-square)](https://github.com/Superse666/phishprobe/releases/tag/v0.1.0)
[![MCP](https://img.shields.io/badge/MCP-JSON--RPC%202.0-111315?style=flat-square)](#mcp-接入-ai-agent)
[![License](https://img.shields.io/github/license/Superse666/phishprobe?style=flat-square&color=4A5058)](LICENSE)

<p>
  <a href="#效果预览">效果预览</a> ·
  <a href="#核心差异化能力">核心能力</a> ·
  <a href="#本机实测指标">实测基准</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#mcp-接入-ai-agent">MCP 接入</a> ·
  <a href="docs/design.md">架构设计</a>
</p>

</div>

---

**`phishprobe`** 是基于 **Rust（`tokio` + `rustls`）** 构建的单文件异步 URL 安全体检与中文反钓鱼取证引擎，面向个人日常防钓鱼、批量链接审计以及 **AI Agent 安全前置拦截（MCP）**。

不同于动辄十余个 Docker 容器的重型取证平台，也不同于只看 URL 字符长度的过时分类脚本，`phishprobe` 编译为单一 `7.19 MB` 零依赖可执行程序，聚焦三件事：
1. **抗 SSRF / 抗 DNS Rebinding 安全底座**（自主 DNS 全记录校验 + IPv4-mapped IPv6 解包拦截 + IP Pinning + 逐跳重检）；
2. **中文与国内高校 / 高频业务场景反钓鱼规则库**（覆盖 `.edu.cn` 高校统一身份认证与 30+ 高频品牌，支持形近字归一化与编辑距离检测）；
3. **五维并发取证 + 可解释证据链 + 标准 MCP Server**（默认极简输出，`-v` 展开完整证据，自动生成防 XSS 单页 HTML 体检单）。

---

## 效果预览

### 终端极简检测（默认 3–6 行直给结论，加 `-v` 查看完整取证链）

<div align="center">
  <img src="https://cdn.jsdelivr.net/gh/Superse666/phishprobe@main/docs/assets/terminal-demo.svg" alt="phishprobe 终端运行效果" width="92%">
</div>

### 零依赖单页 HTML 体检报告（防存储型 XSS · 可解释证据链）

<div align="center">
  <img src="https://cdn.jsdelivr.net/gh/Superse666/phishprobe@main/docs/assets/report-preview.webp" alt="phishprobe 单页 HTML 体检报告预览" width="96%">
</div>

---

## 系统架构

```mermaid
flowchart TB
    Input["CLI 单条 / 批量列表 / MCP JSON-RPC"] --> Pre["预检阶段: Scheme 白名单 + 词法/IDN + 中文/高校品牌规则"]
    Pre --> SSRF["抗 SSRF 安全解析器 (DNS 全记录校验 -> IP Pinning)"]
    SSRF -->|命中私网/回环/云元数据/IPv4-mapped IPv6| Block["立即阻断: BLOCKED (0ms)"]
    SSRF -->|全部为合法公网 IP| Trace["安全多跳追踪器 (30x / Refresh / Meta / JS, 剔除 noscript, <=8跳, <=512KB)"]
    Trace --> Fanout["tokio::join! 五维并发取证"]
    Fanout --> TLS["原生 rustls 握手 + X.509 证书链深度审计"]
    Fanout --> RDAP["标准 RDAP 域名注册时长查询"]
    Fanout --> HTML["静态 HTML 凭据跨域提交与伪装检测"]
    Fanout --> Feeds["免费开源情报 (URLhaus 离线缓存 + 可选 VT)"]
    TLS & RDAP & HTML & Feeds --> Score["可解释证据链聚合评分 (0..100)"]
    Score --> Out["极简终端体检单 / JSON / 防 XSS 单页 HTML 报告 / MCP 响应"]
```

---

## 核心差异化能力

| 模块 | 实现位置 | 核心设计 |
| :--- | :--- | :--- |
| **抗 SSRF & DNS Rebinding** | [ssrf.rs](src/net/ssrf.rs) · [resolver.rs](src/net/resolver.rs) · [http_client.rs](src/net/http_client.rs) | 协议白名单仅放行 `http/https`；拦截 IPv4/IPv6 全私网、回环、云元数据（`169.254.169.254`）与 `::ffff:127.0.0.1` 映射绕过；全记录校验通过后执行 **IP Pinning**，每跳重定向重检 |
| **中文 & 高校反钓鱼引擎** | [brands_zh.toml](rules/brands_zh.toml) · [brand_zh.rs](src/analyzers/brand_zh.rs) | 内置 30+ 国内与国际高频被仿冒品牌及高校统一身份认证规则（支持 `--rules` 热加载）；支持二级后缀提取（`.edu.cn`/`.com.cn`）、IDN/Punycode 混排检测、视觉形近字归一化（`0↔o`/`1↔l`/`rn↔m`）与 Levenshtein 编辑距离 |
| **原生 `rustls` X.509 审计** | [tls_audit.rs](src/analyzers/tls_audit.rs) | 在 IP Pinning TCP 连接上通过自定义 `CertCaptureVerifier` 包装 `WebPkiServerVerifier`，同步校验信任链并提取 Subject CN、Issuer、SAN、签发/剩余天数与自签名状态 |
| **凭据收割嗅探 & 防 XSS 报告** | [html_audit.rs](src/analyzers/html_audit.rs) · [html.rs](src/report/html.rs) | 识别密码框 `<form action>` 跨域/向裸 IP 提交、页面标题品牌矛盾、隐蔽 iframe 与可执行附件投递；单页 HTML 报告零外部依赖并对所有动态字段做严格实体转义防存储型 XSS |
| **内置 MCP Server (`stdio`)** | [mcp.rs](src/mcp.rs) | 标准 JSON-RPC 2.0 协议，零重型框架依赖，暴露 `scan_url` 与 `analyze_url_offline` 两个工具，支持直接接入 Claude / Antigravity / Cursor |

---

## 本机实测指标

测试环境：Windows 11 · Rust 1.101.0 GNU Release（`LTO + Strip`）

| 指标项 | 实测结果 | 说明 |
| :--- | :---: | :--- |
| **成品单文件体积** | **`7.19 MB`** | [Release 直接下载](https://github.com/Superse666/phishprobe/releases/tag/v0.1.0)，零外部运行时依赖 |
| **离线基准评测（45 样本）** | **Precision `100.0%` · Recall `100.0%` · F1 `100.0%` · FPR `0.0%`** | `phishprobe eval` 实测（20 正样本 + 20 钓鱼样本 + 5 SSRF 样本） |
| **离线吞吐与延迟** | **`13,535 URLs/s`** · **`P50 = 27 μs`** · **`P95 = 168 μs`** | 单核离线零发包实测 |
| **抗 SSRF 阻断率** | **`5 / 5 (100.0%)`** | 覆盖 `127.0.0.1`、`10/8`、`169.254.169.254`、`[::ffff:127.0.0.1]`、`file://` |
| **在线五维并发实测** | **`605 ms`**（`https://www.baidu.com`） | 同步完成 IP Pinning、原生 TLS 证书链、RDAP 域龄（9,937 天）与 HTML 审计 |
| **自动化测试与静态检查** | **`11 / 11 Passed`** · **`0 clippy warnings`** | 含本地 mock 302 跳转 + 跨域密码表单 + XSS 转义 + MCP 往返集成测试 |

---

## 快速开始

### 方式一：直接下载成品（免装 Rust）
前往 [**Releases v0.1.0**](https://github.com/Superse666/phishprobe/releases/tag/v0.1.0) 下载 `phishprobe-v0.1.0-windows-x86_64.exe` 直接运行；或克隆仓库后双击根目录 **`一键启动.bat`**，支持自动读取剪贴板网址并在 Chrome 自动打开体检报告。

### 方式二：源码构建与常用命令
```bash
# 编译与验收
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release

# 1) 在线五维并发体检（默认极简输出；加 -v 看完整证据链；支持导出 HTML 报告）
phishprobe scan "https://www.baidu.com" --html report.html
phishprobe scan -v "https://www.baidu.com"

# 2) 离线零发包极速预检（微秒级，适合高敏链接初筛）
phishprobe scan --offline "https://login-ncepu-edu.verify-cn.top/authserver/login" --html phish_report.html

# 3) 批量并发扫描 URL 列表并统计 P50/P95 延迟与吞吐
phishprobe batch urls.txt --concurrency 16 --json batch.json --html batch.html

# 4) 运行内置 45 条脱敏评测基准
phishprobe eval

# 5) 免 API Key 刷新 URLhaus 开源恶意 URL 本地离线缓存
phishprobe update-feeds
```

<details>
<summary>点击展开：<code>-v</code> 详细取证输出示例</summary>

```text
$ phishprobe scan -v "https://www.baidu.com"
────────────────────────────────────────────────────────────────
结论: [安全] SAFE  风险分: 0/100  耗时: 605ms  模式: 五维在线并发
输入: https://www.baidu.com/
归属: 根域 baidu.com | IP 36.144.42.93
轨迹: 1 跳  HOP-01(200, 127ms)
证书: 有效 | GlobalSign nv-sa | 生效 2026-07-09 | 剩余 29 天
域龄: 9937 天 (注册 1999-10-11, MarkMonitor Information Technology)
────────────────────────────────────────────────────────────────
未命中风险特征，链接表现正常。
────────────────────────────────────────────────────────────────
```

</details>

---

## MCP 接入 AI Agent

在支持 stdio MCP 的客户端（如 **Antigravity / Claude Desktop / Cursor**）配置中加入：

```json
{
  "mcpServers": {
    "phishprobe": {
      "command": "path/to/phishprobe.exe",
      "args": ["mcp"]
    }
  }
}
```

> 可选环境变量：配置 `VT_API_KEY` 后，在线体检将自动并发增强 VirusTotal v3 多引擎核验；未配置时零报错优雅降级。

---

## 已知边界与合规说明

* 本工具当前采用协议层与静态 HTML 取证，不含完整无头浏览器 JS 渲染执行（对纯 JS 动态生成的混淆页面主要捕获外壳、跳转、域名、证书与脚本混淆特征）；
* 仅用于个人防钓鱼体检、校园/企业安全防御研究与自动化链接预检，请勿对未授权目标执行高频批量压测。

完整设计决策与安全状态机详见 [docs/design.md](docs/design.md)。
