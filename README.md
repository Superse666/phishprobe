# phishprobe

**单文件异步 URL 安全体检与中文反钓鱼取证引擎** — 基于 **Rust (`tokio` + `rustls`)** 构建，面向防钓鱼研判、批量链接体检与 **AI Agent MCP 安全前置拦截**。

相比重型多容器取证沙箱或过时的纯字符串随机森林分类器，`phishprobe` 聚焦三个差异化工程核心：
1. **扫描器自身的抗 SSRF / 抗 DNS Rebinding 安全底座**（自主 DNS 校验 + 全记录过滤 + IP Pinning + 逐跳重检）；
2. **中文与国内高校 / 高频业务场景反钓鱼规则引擎**（覆盖高校统一身份认证、金融支付、快递物流、政务与国际科技品牌，支持视觉形近字归一化与编辑距离检测）；
3. **五维并发取证 + 可解释证据链 + 标准 MCP Server (`stdio`)**（单条输出编号化证据 `EV-01..EV-N`、跳转轨迹 `HOP-01..HOP-N` 与零依赖单页 HTML 报告）。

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
    Score --> Out["终端彩色体检单 / JSON / 防 XSS 单页 HTML 报告 / MCP 响应"]
```

---

## 核心技术亮点

* **抗 SSRF 与抗 DNS Rebinding 连接器**（[src/net/ssrf.rs](src/net/ssrf.rs)、[src/net/resolver.rs](src/net/resolver.rs)、[src/net/http_client.rs](src/net/http_client.rs)）
  * 仅放行 `http/https` 协议，阻断 `file://`、`gopher://`、`javascript:`、`data:`；
  * 严格拦截 IPv4/IPv6 回环、RFC1918 私有网段、CGNAT、云元数据（`169.254.169.254`）与保留域（`localhost` / `*.internal`），并显式解包 **IPv4-mapped IPv6（如 `[::ffff:127.0.0.1]`）** 防止绕过；
  * 采取严格全记录策略并执行 **IP Pinning**（固定已验公网 `SocketAddr` 直连，关闭自动跳转，每一跳重定向重走解析与校验）。
* **中文 & 国内高校/高频品牌反钓鱼引擎**（[rules/brands_zh.toml](rules/brands_zh.toml)、[src/analyzers/brand_zh.rs](src/analyzers/brand_zh.rs)）
  * 内置 30+ 高频被仿冒品牌与高校统一身份认证规则（同时编译进单文件并支持 `--rules <custom.toml>` 热加载）；
  * 正确解析 `.edu.cn` / `.com.cn` / `.gov.cn` 等二级公共后缀；结合 IDN/Punycode 同形异义字混排检测、视觉形近字符归一化（`0↔o`、`1↔l`、`rn↔m`、`vv↔w`）与 Levenshtein 编辑距离抓出 Typosquatting。
* **原生 `rustls` X.509 证书链深度提取**（[src/analyzers/tls_audit.rs](src/analyzers/tls_audit.rs)）
  * 在 IP Pinning TCP 连接上执行自定义 `CertCaptureVerifier` 包装 `WebPkiServerVerifier`，既做真实信任链校验，又捕获完整 DER 证书链解析 Subject CN、Issuer、SAN、签发与剩余天数、自签名状态。
* **静态 HTML 凭据收割嗅探 + 报告内防 XSS**（[src/analyzers/html_audit.rs](src/analyzers/html_audit.rs)、[src/report/html.rs](src/report/html.rs)）
  * 检测 `<input type="password">` 表单跨域提交（`action` 指向外部不同根域或裸 IP）、页面标题品牌宣称与实际根域矛盾、隐藏 `iframe`、强制可执行附件下载与混淆 JS；
  * 单页 HTML 报告零外部依赖，且对所有来自外部目标的字段执行严格 HTML 实体转义，杜绝分析人员打开报告时遭受存储型 XSS。
* **内置 MCP Server (`stdio`)**（[src/mcp.rs](src/mcp.rs)）
  * 遵循 MCP JSON-RPC 2.0 协议，零重型依赖，暴露 `scan_url`（完整五维在线体检）与 `analyze_url_offline`（毫秒级零发包预检）两个工具，可直接接入 Claude / Antigravity / Cursor。

---

## 本机实测指标（Windows 11 · Rust 1.101.0 GNU Release）

| 指标项 | 实测结果 | 说明 |
| :--- | :---: | :--- |
| **成品单文件体积** | **`7.19 MB`** | `target/release/phishprobe.exe`（LTO + Strip，零外部运行时依赖） |
| **离线基准评测（45 条脱敏样本）** | **Precision `100.0%` / Recall `100.0%` / F1 `100.0%` / FPR `0.0%`** | `phishprobe eval` 实测（20 正样本 + 20 钓鱼样本 + 5 SSRF 拦截样本） |
| **离线吞吐与延迟** | **`13,535 URLs/s`** · **`P50 = 27 μs`** · **`P95 = 168 μs`** | 单核离线零发包实测 |
| **抗 SSRF 阻断率** | **`5 / 5 (100.0%)`** | 覆盖 `127.0.0.1`、`10/8`、`169.254.169.254`、`[::ffff:127.0.0.1]`、`file://` |
| **在线五维并发实测** | **`605 ms`**（`https://www.baidu.com`） | 同步完成 IP Pinning、原生 TLS 证书链（GlobalSign）、RDAP 域龄（9,937 天）与 HTML 审计 |
| **自动化测试与静态检查** | **`11 / 11 Passed`** · **`0 clippy warnings`** | 含本地 mock 302 跳转 + 跨域密码表单 + XSS 转义 + MCP 往返集成测试 |

---

## 快速开始

### 1. Windows 双击一键启动（推荐）
直接双击项目根目录的 **`一键启动.bat`**，弹出中文交互控制台，支持：
- 复制网址后直接按回车（自动识别剪贴板链接）完成在线/离线安全体检，并自动用 Chrome 打开可视化单页 HTML 体检单；
- 拖入 `.txt` 批量并发扫描、一键跑 45 样本离线评测、一键免 Key 刷新 URLhaus 免费威胁情报库。

### 2. 手动构建与测试
```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

### 2. 常用 CLI 命令
```bash
# 1) 在线五维并发体检（默认极简输出；加 -v 查看完整跳转/证书/证据切片；支持导出 HTML 报告）
phishprobe scan "https://www.baidu.com" --html report.html
phishprobe scan -v "https://www.baidu.com"

# 2) 离线零发包极速预检（毫秒级，适合高敏链接初筛）
phishprobe scan --offline "https://login-ncepu-edu.verify-cn.top/authserver/login" --html phish_report.html

# 3) 批量并发扫描 URL 列表并统计 P50/P95 延迟与吞吐
phishprobe batch urls.txt --concurrency 16 --json batch.json --html batch.html

# 4) 运行内置 45 条脱敏评测基准
phishprobe eval

# 5) 免 API Key 刷新 URLhaus 开源恶意 URL 本地缓存
phishprobe update-feeds
```

### 3. 作为 MCP Server 接入 AI Agent
在支持 stdio MCP 的客户端（如 Antigravity / Claude Desktop / Cursor）配置中添加：
```json
{
  "mcpServers": {
    "phishprobe": {
      "command": "D:/gemini_work/phishprobe/target/release/phishprobe.exe",
      "args": ["mcp"]
    }
  }
}
```

可选环境变量：设置 `VT_API_KEY` 后，在线体检将自动并发增强 VirusTotal v3 多引擎核验；未设置时零报错优雅降级。

---

## 已知边界与合规说明

* 本工具当前采用静态 HTML 解析与协议层取证，不包含完整无头浏览器 JS 渲染执行（因此对纯 JS 动态拼装的加密登录页仅能捕获外壳、域名、证书、跳转与脚本混淆特征）；
* 本项目仅用于个人防钓鱼安全体检、企业/校园安全防御研究与自动化链接预检，请勿对未授权目标执行高频批量压测。

详细架构与设计取舍见 [docs/design.md](docs/design.md)。
