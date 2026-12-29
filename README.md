<div align="center">

<img src="https://cdn.jsdelivr.net/gh/Superse666/phishprobe@main/docs/assets/logo.webp" alt="phishprobe logo" width="116" height="116" />

<h1>链盾 · phishprobe</h1>

<p><strong>单文件异步 URL 安全体检、网站类型画像、中文反钓鱼与 OWASP 2025 被动周边审计引擎</strong></p>
<p><sub>Rust · Tokio · Anti-SSRF &amp; IPv6 Tunnel Defense · Native rustls X.509 · OWASP 2025 Perimeter · Cross-Platform Desktop &amp; Android · Hardened MCP</sub></p>

[![Release](https://img.shields.io/github/v/release/Superse666/phishprobe?style=flat-square&color=0F766E&label=Release)](https://github.com/Superse666/phishprobe/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-1.85%2B-111315?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platforms-Win%20%7C%20Linux%20%7C%20macOS%20%7C%20Android-0F766E?style=flat-square)](#全平台安装与使用)
[![License](https://img.shields.io/github/license/Superse666/phishprobe?style=flat-square&color=4A5058)](LICENSE)

<p>
  <a href="#核心能力">核心能力</a> ·
  <a href="#全平台安装与使用">全平台安装与使用</a> ·
  <a href="#命令行快速开始">CLI 使用</a> ·
  <a href="#实测基准与诚实边界">实测基准</a> ·
  <a href="#mcp-接入-ai-agent">MCP 接入</a> ·
  <a href="docs/design.md">架构设计</a>
</p>

</div>

---

**链盾（`phishprobe`）v0.3.0** 是基于 **Rust（`tokio` + `rustls` + `webpki-roots`，零 OpenSSL 外部依赖）** 构建的 URL 安全体检与中文反钓鱼取证引擎，覆盖 **Windows / Linux / macOS 三端 CLI 与独立桌面工作台、Android 原生 APK（含 Termux CLI）** 以及 **支持不可信数据清洗与边界标记的异步 MCP Server**。

### 核心能力

1. **纵深抗 SSRF / 抗 IPv6 隧道绕过 / 抗 DNS Rebinding 底座**：预编译 CIDR 表 + 全 DNS 记录校验 + IPv4-mapped / RFC 2765 (`::ffff:0:0:0/96`) / NAT64 (`64:ff9b::/96`) / 6to4 (`2002::/16`) / Teredo / ISATAP 隧道解包拦截 + 云元数据域名拦截 + IP Pinning + 跨跳凭据剥离；严格区分“输入语法无效 (`INVALID_INPUT`)”与“SSRF 阻断 (`BLOCKED`)”。
2. **反白名单绕过与低误报反钓鱼引擎**：
   - 使用公共后缀表 (`psl`) 精准提取有效根域，将 `github.io`、`pages.dev`、`myqcloud.com`、`aliyuncs.com`、`bcebos.com`、`sites.google.com`、`s3.*.amazonaws.com` 等公共云托管与对象存储平台纳入独立租户边界，**绝不享受官方免检特权**；
   - 即使目标为官方或 `.edu.cn` 域名，仍强制执行**跨域密码窃密表单、高危可执行下载、混淆 JS 与 `/wp-content/*login*.php` 挂马路径检测**；
   - 支持全链路起跳与中间跳审计、GBK/GB18030 中文网页解码、大小写无关密码框与 `<base href>` 相对表单解析、按 DNS 标签逐级同形字检测。
3. **诚实 7 态判定语义 + 显式覆盖度标注 + 网站类型画像**：
   - 摒弃“安全”的绝对化表述，统一使用 **`未发现风险 (NO_RISK_FOUND)`** 并显式列示已完成与跳过的维度（如离线 `2/5`、在线静态 `5/5，不含动态 JS 渲染`）；
   - 区分 **`无法检测 (UNREACHABLE)`**（目标不可达绝不误判为未发现风险）与 **`输入无效 (INVALID_INPUT)`**；
   - 自动推断站点业务大类与细分标签（如 `pan.baidu.com` → `云服务与网盘存储`，公共托管站点标注为 `公共云托管 / 静态页面`）。
4. **校准版 OWASP Top 10:2025 被动周边安全审计**：零额外侵入发包，体检 HSTS、多条合并 CSP、XCTO/XFO/Referrer-Policy/Permissions-Policy、脱敏会话 Cookie 标志（排除非认证追踪 Cookie）、第三方脚本 SRI（识别同品牌官方静态资源 CDN）与堆栈泄露，输出独立评级（`A/B/C/D`），与钓鱼风险分严格解耦。
5. **免 Key 三源威胁情报与陈旧缓存预警**：聚合 OpenPhish 活跃钓鱼库 + URLhaus 在线恶意域镜像 + Phishing Filter 活跃钓鱼域（支持可选 `URLHAUS_AUTH_KEY` 与 `VT_API_KEY`），区分精确 URL / 精确主机 / 共享平台根域命中，缓存超过 72 小时自动发出时效预警，刷新后异步热重载到内存索引。
6. **加固型跨平台本地工作台、Android 原生应用与 MCP Server**：
   - 本地回环工作台采用 `getrandom` fail-closed CSPRNG、`/?auth=<一次性引导码>` → `302 /` 换取 `HttpOnly; SameSite=Strict` Cookie（已有合法 Cookie 重访引导 URL 直接 302 避免 403，支持 `?url=` 透传与无停服重签）、严格端口绑定的 `Host`/`Origin` + `Sec-Fetch-Site` 校验、零 `'unsafe-inline'` 主页面 CSP、独立无 `allow-same-origin` 沙箱 `/reports/*` CSP 与全屏页内报告抽屉预览；
   - 响应式界面原生适配桌面宽屏与 Android 手机端 WebView（52px 吸顶顶栏 + 底部 5-Tab 导航 + 窄屏单列卡片表 + 44px 触控热区）；
   - 终端输出内置 ANSI CSI/OSC 与 Unicode BiDi 清洗防注入；MCP 输出对远端网页派生字段递归清洗控制字符/BiDi、限制长度并附加 `trust_boundary` 标记（降低视觉欺骗与输出膨胀风险，不构成强制安全边界，客户端与大模型仍须将扫描字段视作不可信外部输入处理）。

---

## 系统架构

```mermaid
flowchart TB
    Input["CLI / 批量 / 三端桌面工作台 / Android WebView / 异步 MCP"] --> Engine["ProbeEngine (预编译规则 + 异步热重载 O(1) 情报索引 + 共享连接池)"]
    Engine --> Parse["输入校验 (UTF-8 BOM 剥离 + 长度/控制字符/语法)"]
    Parse -->|非法 URL| Invalid["INVALID_INPUT (输入无效)"]
    Parse -->|合法 URL| Pre["静态 SSRF / Scheme / IPv6 隧道预检"]
    Pre -->|命中私网/回环/云元数据/危险协议| Block["BLOCKED (SSRF 阻断, 0ms)"]
    Pre -->|放行| Trace["安全多跳追踪器 (全记录 DNS 超时校验 + IP Pinning + 每跳防走私, <=8跳, <=512KB)"]
    Trace -->|在线不可达且无高危静态命中| Unreach["UNREACHABLE (无法检测)"]
    Trace -->|在线取证 / 离线静态| Fanout["tokio::join! 并发取证流水线"]
    Fanout --> Static["词法/逐标签同形字 + 品牌/托管/挂马规则 + 网站类型画像"]
    Fanout --> TLS["原生 rustls 握手 (含握手失败与代理 CONNECT 隧道审计) + X.509"]
    Fanout --> RDAP["有效根域白名单 + 无重定向上限 RDAP 注册年龄查询"]
    Fanout --> HTML["静态 HTML (<base>/formaction/GBK/隐藏 iframe/混淆脚本) 分析"]
    Fanout --> Perimeter["OWASP Top 10:2025 被动周边审计 (多条 CSP 聚合与 CDN 豁免)"]
    Fanout --> Feeds["免 Key 三源离线情报 (URL 规范化 + 共享主机隔离 + 72h 时效检查)"]
    Static & TLS & RDAP & HTML & Perimeter & Feeds --> Score["证据去重 + 单维封顶 (0..100) + 覆盖度 (X/5) + 周边评级 (A..D)"]
    Score --> Out["防注入终端报告 / JSON / Hash-Pinned CSP HTML 报告 / 本地工作台 / MCP 隔离信封"]
```

---

## 全平台安装与使用

预编译产物请前往 [GitHub Releases](https://github.com/Superse666/phishprobe/releases/latest) 下载，并配合 `SHA256SUMS.txt` 校验完整性。

> **数据目录与便携模式**：所有桌面端与 CLI 默认按操作系统标准落盘到用户可写目录（Windows `%LOCALAPPDATA%\phishprobe`、macOS `~/Library/{Caches,Application Support}/phishprobe`、Linux `$XDG_{CACHE,DATA}_HOME/phishprobe`），安装到 `/usr/local/bin`、`/Applications`、`Program Files` 等只读目录也不会崩溃；如需绿色便携运行，在可执行文件同目录新建空文件 `.portable`（或通过 `PHISHPROBE_CACHE_DIR` / `PHISHPROBE_REPORT_DIR` 覆盖）即可就地读写。

### 1. Windows（x86_64 / ARM64）

- **图形桌面版**：解压后直接双击 `phishprobe-desktop.exe`（源码构建同步后根目录亦提供 `phishprobe桌面版.exe`）。无黑色终端窗口，优先以 Chrome/Edge 独立 App 窗口启动，默认深色 Graphite 主题；**桌面端左侧边栏底部**（窄屏为顶部工具栏）提供深浅色切换及带二次确认弹窗的“退出后台服务”按钮；支持命令行参数 `--port`、`--url <URL>`、`--no-open`。
- **交互式终端控制台**：双击运行根目录 `启动网址检测.bat`（旧名 `一键启动.bat` 已保留为兼容转发脚本），或直接运行 `scripts/launcher.ps1`。
- **源码一键验证与构建**：
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1
  ```

### 2. Linux（x86_64 / ARM64 全静态 musl）

- 解压 `phishprobe-<tag>-<arch>-unknown-linux-musl.tar.gz`，零 glibc 版本依赖：
  ```bash
  # 启动独立桌面工作台（自动探测 Chrome/Chromium/Edge，兼容 Snap/Flatpak Profile，无图形环境自动打印 URL）
  ./phishprobe-desktop

  # 启动交互式终端控制台
  chmod +x scripts/launcher.sh
  ./scripts/launcher.sh

  # 源码一键验证与编译
  ./scripts/build.sh
  ```

### 3. macOS（Apple Silicon arm64 / Intel x86_64）

- **Finder 桌面应用**：下载 `...-apple-darwin-app.zip`，解压获得 `phishprobe.app`（Ad-hoc 签名）。首次打开如遇 Gatekeeper 提示，可在终端执行一次解除隔离属性或在 Finder 右键选择“打开”：
  ```bash
  xattr -cr phishprobe.app
  open phishprobe.app
  ```
- **终端与交互控制台**：下载 `.tar.gz` 解压后可直接运行 `./phishprobe`、`./phishprobe-desktop` 或 `./scripts/launcher.sh`；源码构建同样使用 `./scripts/build.sh`。

### 4. Android（8.0–15 原生 APK & Termux CLI）

- **Android 原生客户端**：下载 `phishprobe-<tag>-android-universal.apk`（支持 `arm64-v8a` / `armeabi-v7a` / `x86_64`，16KB 页对齐，免 Root 直接安装）。
  - 进程内加载纯 Rust JNI 动态库并在 `127.0.0.1` 启动本地工作台，WebView 严格沙箱化拦截一切外部跳转与外链子资源；
  - 移动端原生采用 52px 吸顶顶栏 + 底部 5-Tab 导航栏 + 单列卡片数据表 + 页内全屏报告抽屉预览（支持跳转独立报告页调用系统打印导出 PDF），自动隐藏“退出后台服务”按钮防误杀；
  - 支持从微信、QQ、短信、浏览器通过系统 **“分享 → phishprobe”** 自动提取可疑链接并一键开始体检。
- **Android Termux CLI**：下载 `phishprobe-<tag>-aarch64-linux-android.tar.gz`，解压后 `chmod +x phishprobe && ./phishprobe scan --offline "https://..."`（终端宽度自适应窄屏）。

---

## 命令行快速开始

```bash
# 编译与全量验收
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release

# 1) 在线五维并发体检 + 网站类型画像 + OWASP 2025 被动周边审计（自动生成双主题防 XSS HTML 报告）
phishprobe scan -v "https://www.baidu.com" --html report.html

# 2) 离线零发包极速预检（微秒级，明确标注 2/5 维度覆盖）
phishprobe scan --offline "https://alipay-login-verify.github.io/login"

# 3) 批量并发扫描 URL 列表（兼容 Windows UTF-8 BOM）并导出汇总 JSON/HTML
phishprobe batch urls.txt --concurrency 16 --json batch.json --html batch.html

# 4) 免 API Key 原子刷新三源开源威胁情报缓存（OpenPhish + URLhaus 镜像 + Phishing Filter）
phishprobe update-feeds

# 5) 启动本地 Web 工作台（一次性引导码换取 HttpOnly Cookie，支持网页按钮或 Ctrl+C 优雅退出）
phishprobe ui

# 6) 运行内置脱敏回归基准
phishprobe eval
```

---

## 实测基准与诚实边界

> 我们严格区分 **（A）空缓存纯离线静态启发式泛化检测能力**、**（B）本地多源情报库精确查表覆盖验证** 与 **（C）内置脱敏回归基准**，绝不把同源黑名单查表命中当作独立测试集的泛化检出率。

### A. 纯离线静态启发式泛化检测（空缓存、零黑名单查表）

- **样本来源与快照**：公开主流中文与国际站点清单（100 条）+ OpenPhish 公开活跃源快照（300 条，采集窗口 `2026-12`，测试环境 Windows 11 · Rust Release `v0.3.0`）。
- **可复现命令**（指定空目录作为 `--cache-dir` 强制关闭本地情报查表）：
  ```bash
  mkdir -p /tmp/phishprobe-empty-cache
  phishprobe --cache-dir /tmp/phishprobe-empty-cache batch urls.txt --offline --concurrency 16 --json offline_heuristic.json
  ```

| 评测语料（空缓存纯启发式） | 测试条件 | 实测结果 | 客观解读 |
| :--- | :--- | :---: | :--- |
| **100 个外部真实主流正常站点** | 空缓存 `--offline`（含国内大厂、网盘、高校、银行、开发文档、`.google`、合法 GitHub Pages 文档、企业 SSO、数字域名与 UTF-8 BOM） | **误报率 `0.0%`（0 / 100）** | 零误报，零 BOM 解析失败 |
| **300 条真实 OpenPhish 野外钓鱼 URL** | 空缓存 `--offline`（仅分析 URL 字符串，不联网、不查黑名单） | **启发式检出率 `28.0%`（84 / 300）** | 其余 216 条为随机中性域名或中性云托管子域（如 `kzu0-8.pages.dev`），仅靠 URL 字符串在信息论上不可区分，必须依赖在线页面审计或外部情报 |

### B. 本地多源情报库精确查表覆盖验证（同源快照对照，非独立泛化指标）

- **说明**：在运行 `phishprobe update-feeds` 刷新三源开源情报缓存（缓存包含同源 OpenPhish 活跃快照）后，对同一 300 条 OpenPhish 样本执行离线查表对照。该项用于验证本地索引构建、URL 规范化与匹配逻辑的完整性，**不代表对未知新域名的独立泛化检出率**。
- **可复现命令**：
  ```bash
  phishprobe update-feeds
  phishprobe batch openphish_300.txt --offline --concurrency 16 --json with_feeds.json
  ```
- **查表验证结果**：`300 / 300`（`100.0%`）命中本地情报索引；表明定期刷新本地开源情报对随机中性域名钓鱼具有关键互补价值。

### C. 内置脱敏回归基准与自动化验证

- `phishprobe eval` 运行仓库内置 76 条脱敏回归样本（`benchmarks/dataset_sample.jsonl`，含非白名单良性页、品牌仿冒与抗 SSRF 样本，隔离空缓存执行），仅用于代码改动后防退化回归，**不等同于野外无缓存真实检出率**。
- 全量单元测试、集成测试、端到端本地靶场测试（抗 SSRF/IPv6 隧道、TLS 自签名/握手失败、HTML 对抗表单、MCP 字段清洗、本地工作台 HTTP 解析/CSP/Cookie 沙箱）与 `cargo clippy --all-targets -- -D warnings` 全部通过（零警告）。

---

## MCP 接入 AI Agent

在支持 stdio MCP 的客户端（如 **Antigravity / Claude Desktop / Cursor**）配置中加入：

```json
{
  "mcpServers": {
    "phishprobe": {
      "command": "path/to/phishprobe",
      "args": ["mcp"]
    }
  }
}
```

提供三个工具（对远端网页派生数据执行控制字符/BiDi 清洗、长度截断并附加 `trust_boundary` 标记，降低视觉欺骗与输出膨胀风险；**不构成强制安全边界，客户端与大模型仍须将全部扫描字段严格视作不可信外部输入处理**）：
- `scan_url`：完整在线五维静态取证 + 网站类型画像 + OWASP 2025 被动周边审计；
- `analyze_url_offline`：单条纯离线零发包极速预检；
- `scan_batch_offline`：单次最多 50 条 URL 的批量离线零发包预检。

> 可选环境变量：配置 `VT_API_KEY` 可并发增强 VirusTotal v3 多引擎核验；配置 `URLHAUS_AUTH_KEY` 可直连官方 URLhaus 源；均未配置时零报错优雅降级。

---

## 已知边界与隐私合规说明

* **无头浏览器渲染边界**：本工具采用协议层与静态 HTML 取证，**不执行动态 JavaScript 渲染**；对于纯前端 JS 动态拼装表单或跳转的 SPA 钓鱼页，静态扫描可能无法捕获其运行时 DOM 行为。
* **在线检测隐私与代理说明**：在线模式会由本机向目标网站发起 HTTP/TLS 连接，可能向恶意服务器暴露本机出口 IP，或触发带有唯一追踪参数的回执。高度可疑链接建议优先使用 `--offline` 离线预检；在工作台在线模式开启“使用检测到的系统代理”时，系统会显式提示本地 IP Pinning 抗 DNS Rebinding 保护将降级。
* **OWASP 周边审计边界**：仅基于公开 HTTP 响应头与静态 HTML 进行非侵入式观察，不替代应用层授权（A01）、认证生命周期（A07）、注入测试（A05）与代码审计。
* 仅用于个人防钓鱼体检、校园/企业安全防御研究与自动化链接预检，请勿对未授权目标执行高频批量扫描。

完整架构决策与安全状态机详见 [docs/design.md](docs/design.md)。
