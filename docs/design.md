# phishprobe — 架构与安全设计文档

## 1. 项目动机与差异化定位

市面上开源的 URL 安全性检测项目呈现明显两极分化：一端是重型企业级沙箱与编排平台（如 Lookyloo、IntelOwl），动辄十余个容器与付费 API Key；另一端是仅凭 URL 字符串长度、`@` 符号、点号个数做分类的传统机器学习脚本，在现代 HTTPS + 短链 + 云托管钓鱼面前大量失效。

`phishprobe` 面向个人安全防钓鱼、自动化 CI/CD 链接体检以及 AI Agent 安全前置拦截场景，用 **Rust（`tokio` 异步运行时 + `rustls` 原生 TLS）** 打造零依赖单文件 URL 威胁体检引擎，重点打通三个差异化方向：

1. **扫描器自身的抗 SSRF / 抗 DNS Rebinding 安全底座**：自定义 DNS 解析 → 严格拦截 IPv4/IPv6 非公网段及 IPv4 映射地址 → IP Pinning 锁定校验后的公网 IP 建连，且每一跳重定向重走安全校验。
2. **中文与国内高校/高频业务场景专项规则库**：覆盖国内高校统一身份认证关键词与 `.edu.cn` 白名单、国内主流支付/银行/快递/社交/云厂商官方根域，结合 IDN/Punycode 同形异义字、编辑距离形近替换与静态 HTML 凭据跨域提交检测。
3. **可解释证据链 + 离线评测基准 + MCP Agent 工具协议**：每条判定附带编号化证据（`EV-01..EV-N`）、跳转轨迹（`HOP-01..HOP-N`）与分值归因；自带脱敏评测集一键计算 Precision/Recall/F1 与延迟分位；内置标准 MCP JSON-RPC 2.0 stdio 模式，可供 AI 助手直接调用。

---

## 2. 备选方案权衡

| 方案 | 优势 | 局限 | 结论 |
| :--- | :--- | :--- | :---: |
| **A. Rust 单文件异步体检引擎 + MCP** | 零依赖单文件、原生 TLS/DNS/IP Pinning 抗 SSRF、高并发低内存、契合系统安全方向 | 静态分析无法执行高度混淆 JS 渲染 | **采纳（V1 主架构）** |
| B. Chrome Manifest V3 插件 | 浏览器内实时 DOM 拦截，贴近日常浏览 | 沙箱限制无法获取底层 TLS 链与原始 DNS | 后续可作为扩展端联动 |
| C. Python Playwright 无头沙箱 | 可执行复杂前端 JS 并截取预览图 | 依赖完整 Chromium 体积大，吞吐较低 | 适合未来重度取证插件 |

---

## 3. 核心架构与并发数据流

```mermaid
flowchart TB
    Input["输入 URL / 批量列表 / MCP JSON-RPC"] --> Pre["预检阶段: Scheme 白名单 + 词法/IDN + 中文/高校品牌规则"]
    Pre --> SSRF["抗 SSRF 安全解析器 (DNS -> IP 段校验 -> IP Pinning)"]
    SSRF -->|命中私有/保留/云元数据 IP| Block["直接阻断: Blocked (SSRF)"]
    SSRF -->|全部为合法公网 IP| Trace["安全多跳追踪器 (30x / Refresh / Meta / JS, <=8 跳, <=512KB)"]
    Trace --> Fanout["tokio::join! 并发取证流水线"]
    Fanout --> TLS["原生 rustls 握手 + X.509 证书链审计"]
    Fanout --> RDAP["标准 RDAP 域名注册年龄查询"]
    Fanout --> HTML["静态 HTML DOM 凭据收割与伪装分析"]
    Fanout --> Feeds["免费开源情报匹配 (URLhaus 本地/在线 + 可选 VT)"]
    TLS & RDAP & HTML & Feeds --> Score["可解释证据链评分模型 (0..100 -> Safe/Suspicious/High/Critical)"]
    Score --> Out["终端体检单 / JSON / 单页 HTML 报告 / MCP 响应"]
```

---

## 4. 抗 SSRF 与抗 DNS Rebinding 状态机

1. **Scheme 校验**：白名单仅允许 `http` 与 `https`，拒绝 `file://`、`gopher://`、`ftp://`、`javascript:`、`data:`。
2. **IPv4 拒绝列表**：`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.0.0.0/24`、`192.0.2.0/24`、`192.168.0.0/16`、`198.18.0.0/15`、`198.51.100.0/24`、`203.0.113.0/24`、`224.0.0.0/4`、`240.0.0.0/4`。
3. **IPv6 拒绝列表**：`::`、`::1`、`fc00::/7`、`fe80::/10`、`ff00::/8`、`2001:db8::/32`、`100::/64`，以及**将 IPv4-mapped IPv6（`::ffff:0:0/96`）解包为 IPv4 后复检**，防止 `http://[::ffff:127.0.0.1]/` 绕过。
4. **严格全记录策略**：域名返回多条 A/AAAA 记录时，只要任意一条属于受限网段即拒绝（防混合公私网 DNS 轮询绕过）。
5. **IP Pinning**：将校验通过的 `SocketAddr` 固定注入当前单跳 `reqwest` 客户端的 `.resolve(host, pinned_addr)` 及 `tls_audit` 的 `TcpStream::connect(pinned_addr)`，同时关闭自动重定向，每跳重新解析与校验。

---

## 5. 可解释证据链评分模型

总分上限 100，按命中证据叠加并保留每条证据的独立编号（`EV-01` 起）、分类、权重、理由与证据切片（artifact）：

- `Blocked`：命中协议违规或 SSRF 内网地址阻断（立即终止外部请求）
- `0 – 19`：**Safe（安全）**
- `20 – 44`：**Suspicious（可疑）**
- `45 – 74`：**High（高危）**
- `75 – 100`：**Critical（极高危）**

---

## 6. HTML 单页报告视觉方向（遵循 `unslop` + `cjk.md`）

- **Product**：面向安全工程师与开发者的可解释单页网址安全体检报告，将五维网络取证浓缩为一页清晰档案。
- **Character**：克制、精密、冷峻的实验室取证质感。
- **World**：安检化验单与安全应急响应台账（暖白纸面留白 + 仪表级等宽数字对齐）。
- **Moments**：顶部“风险判定与五维得分拆解条”与水平“重定向跳转轨迹链”为唯二视觉焦点，其余界面安静克制。
- **Signature**：等宽证据编号签（`EV-01`、`HOP-01`）与单像素实线状态点。
- **安全红线**：报告渲染前对所有来自外部目标的字段（URL、标题、跳转链、证书主题、表单地址）强制执行严格 HTML 实体转义，防止分析人员打开报告时遭受存储型 XSS。

---

## 7. MCP 协议契约（`phishprobe mcp`）

通过标准输入输出（newline-delimited JSON-RPC 2.0）支持 `initialize`、`notifications/initialized`、`ping`、`tools/list`、`tools/call`，提供两个工具：
- `scan_url`：完整在线五维并发体检（支持 `url`、`timeout_secs`）。
- `analyze_url_offline`：零发包纯离线词法、同形字、品牌仿冒与 SSRF 预检。
