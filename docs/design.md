# phishprobe v0.3.0 — 架构与安全设计文档

## 1. 项目定位与演进背景

市面上开源的 URL 检测工具常呈现两极分化：重型沙箱平台（如 Lookyloo、IntelOwl）部署成本高、依赖容器与商业 API；而简单词法脚本面对现代 HTTPS + 短链 + 公共云托管钓鱼时容易被白名单或静态托管绕过。

`phishprobe` 使用 **Rust（`tokio` + `rustls` + `webpki-roots`）** 构建零 OpenSSL 外部依赖的本地安全体检引擎，覆盖 Windows / Linux / macOS 桌面与 CLI、Android 原生 JNI+WebView 客户端与 MCP Server，重点完成了以下纵深安全与工程重构：

1. **封堵公共云托管白名单绕过与官方域挂马漏检**：基于公共后缀表 (`psl`) 提取有效根域，将公共静态托管与对象存储平台租户作为独立信任边界并从官方白名单彻底剥离；即便目标属于官方品牌或 `.edu.cn` 教育后缀，也绝不跳过高危 HTML 审计（跨域密码窃密表单、高危可执行下载、隐藏 iframe、混淆 JS）与 `/wp-content/*login*.php` 挂马路径检查。
2. **诚实 7 态判定机与显式检测覆盖度 (`ScanCoverage`)**：以 `未发现风险 (NO_RISK_FOUND)` 替代绝对化的“安全”，明确展示已完成与跳过的维度（`completed_names` / `skipped_names`）；区分 `无法检测 (UNREACHABLE)` 与 `输入无效 (INVALID_INPUT)`，消除不可达判安全、畸形输入冒充 SSRF 阻断的语义失真。
3. **全链路取证与抗绕过分析**：起跳与中间跳均执行词法与情报审计，封堵“302 跳往官方站洗白”；TLS 握手失败（自签名/过期/错域/签名中断）强制执行证书审计且不跳过 RDAP；代理模式下不绕过代理直连泄露本机 IP；HTML 解析支持大小写无关密码框、`<base href>`、`formaction`、外部 `input[form]`、GBK/GB18030 解码与注释剥离。
4. **全链路纵深防御（SSRF + 硬化桌面服务 + 防注入终端/HTML 报告 + MCP 不可信数据标记）**：抗 IPv6 隧道 SSRF 底座 + `getrandom` fail-closed CSPRNG 本地服务 + 零 `'unsafe-inline'` 主工作台 CSP + 无 `allow-same-origin` 沙箱报告 CSP + 终端 ANSI/BiDi 清洗 + MCP 全字段控制字符/BiDi 清洗与 `trust_boundary` 不可信来源标记。

---

## 2. 核心架构与并发数据流

```mermaid
flowchart TB
    Input["CLI / 批量 / 三端桌面工作台 / Android WebView / 异步 MCP"] --> Engine["ProbeEngine (预编译规则 + 异步热重载 O(1) 情报索引 + 共享连接池)"]
    Engine --> Parse["输入校验 (BOM 剥离 + 长度/控制字符/URL 语法)"]
    Parse -->|语法非法| Invalid["INVALID_INPUT (输入无效)"]
    Parse -->|语法合法| Pre["静态 SSRF / Scheme / IPv6 隧道预检"]
    Pre -->|命中私网/回环/云元数据/危险协议| Block["BLOCKED (SSRF 阻断, 0ms)"]
    Pre -->|放行| Trace["安全多跳追踪器 (DNS 超时与并发限制 + IP Pinning + 跨跳隔离, <=8跳, <=512KB)"]
    Trace -->|在线不可达且无风险静态命中| Unreach["UNREACHABLE (无法检测)"]
    Trace -->|取证完成或离线模式| Fanout["tokio::join! 并发取证流水线"]
    Fanout --> Static["词法/逐标签同形字 + 品牌/托管/挂马规则 + 网站类型画像"]
    Fanout --> TLS["原生 rustls 握手 + 进程共享 WebPKI + X.509 审计"]
    Fanout --> RDAP["有效根域白名单 + 禁重定向限流 RDAP 注册年龄查询"]
    Fanout --> HTML["静态 HTML 凭据跨域提交 / 危险下载 / 托管平台登录表单 / GBK 解码"]
    Fanout --> Perimeter["OWASP Top 10:2025 被动周边审计 (多条 CSP 聚合与同品牌 CDN 豁免)"]
    Fanout --> Feeds["免 Key 三源情报 (URL 规范化 + 共享主机隔离 + 72h 时效检查)"]
    Static & TLS & RDAP & HTML & Perimeter & Feeds --> Score["证据去重 + 单维封顶 (0..100) + 覆盖度 (X/5) + 周边评级 (A..D)"]
    Score --> Out["防注入终端报告 / JSON / Hash-Pinned CSP HTML 报告 / 本地工作台 / MCP 清洗标记输出"]
```

---

## 3. 抗 SSRF 与抗 DNS Rebinding 状态机

1. **输入边界与 Scheme 校验**：先剥离 UTF-8 BOM (`\u{FEFF}`)，限制 URL 最大 8192 字节且禁止控制字符；非法语法直接归为 `InvalidInput`；Scheme 白名单仅允许 `http` 与 `https`，拒绝 `file://`、`gopher://`、`ftp://`、`javascript:`、`data:`。
2. **IPv4 预编译拒绝表**：`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.0.0.0/24`、`192.0.2.0/24`、`192.88.99.0/24`、`192.168.0.0/16`、`198.18.0.0/15`、`198.51.100.0/24`、`203.0.113.0/24`、`224.0.0.0/4`、`240.0.0.0/4`。
3. **IPv6 与隧道解包拒绝表**：显式拦截并解包复检 `::ffff:0:0/96`（IPv4-mapped）、`::ffff:0:0:0/96`（RFC 2765 IPv4-translated）、`::/96`（IPv4-compatible）、`64:ff9b::/96`（Well-Known NAT64）、`2002::/16`（6to4）、`2001::/32`（Teredo）及 ISATAP 内嵌 IPv4，拒绝所有 IANA 保留/私网/组播/链路本地段，除校验通过的公网 NAT64 外强制要求全局单播 `2000::/3`。
4. **保留主机名与云元数据拦截**：拦截 `localhost`、`*.localhost`、`*.local`、`*.localdomain`、`*.internal`、`*.home.arpa`、`metadata.google.internal`、`metadata.goog`、`metadata.azure.com`、`instance-data` 及离线模式单标签内网主机名。
5. **全记录策略 + DNS 超时/并发隔离 + IP Pinning**：异步 DNS 查询加显式超时与信号量防耗尽阻塞线程池；多条 A/AAAA 记录中任意一条命中受限网段即整体拒绝；校验通过后固定 `SocketAddr` 建连；每跳跳转前立即复检 SSRF 并清空上一跳残留响应元数据，杜绝 `max_hops` 末跳绕过与跨跳张冠李戴。

---

## 4. 7 态判定机、单维封顶评分与周边态势解耦

- **7 态判定枚举 (`Verdict`)**：
  - `InvalidInput`（输入无效 / `INVALID_INPUT`）：输入未通过 URL 语法/长度/控制字符校验，未发起扫描。
  - `Blocked`（已拦截 / `BLOCKED`）：命中协议禁令或抗 SSRF/IPv6 隧道策略，立即阻断。
  - `Unreachable`（无法检测 / `UNREACHABLE`）：在线模式下目标 DNS/网络连接失败且无高危静态命中，拒绝给出“未发现风险”。
  - `0 – 19`：**Safe（未发现风险 / `NO_RISK_FOUND`）**：仅表示在当前 `ScanCoverage` 覆盖维度下未命中风险，不代表绝对安全。
  - `20 – 44`：**Suspicious（可疑 / `SUSPICIOUS`）**
  - `45 – 74`：**High（高危 / `HIGH`）**
  - `75 – 100`：**Critical（极高危 / `CRITICAL`）**
- **证据去重与单维封顶**（与 `src/models.rs` `Category::score_cap()` 严格一致）：
  - `Ssrf <= 100`
  - `ThreatFeed <= 70`
  - `BrandImpersonation <= 65`
  - `HtmlContent <= 65`
  - `Lexical <= 55`
  - `Tls <= 45`
  - `Redirect <= 30`
  - `Rdap <= 30`
  - `Perimeter <= 20`（周边态势独立评分，不混入钓鱼主分）
- **情报命中分级与时效治理**：
  - 规范化 URL（剥离 `#fragment` 与默认端口），隔离公共共享托管主机防误伤无辜租户，恶意独立域支持 `www.` 子域匹配；
  - 缓存文件年龄超过 72 小时自动标记 `cache_stale = true` 并在报告与工作台预警。
- **OWASP Top 10:2025 被动周边安全态势（`A / B / C / D`）**：
  - 聚合多条 `Content-Security-Policy` 响应头，大小写无关解析 HSTS `Max-Age`，覆盖 `frame-ancestors *`、`Referrer-Policy: unsafe-url`、`Permissions-Policy`、`sourceMappingURL` 及排除 `<code>/<pre>` 的堆栈泄露检测；
  - Cookie 检查脱敏仅展示名称并过滤非认证追踪 Cookie；第三方脚本 SRI 基于 `asset_domains` 豁免同品牌官方 CDN。

---

## 5. 本地工作台、三端桌面与 Android WebView 安全模型（`src/web/mod.rs`）

1. **绑定隔离与 Fail-Closed CSPRNG**：
   - 仅监听 `127.0.0.1:<port>` 回环端口；
   - 所有会话 Cookie、CSRF Token、一次性引导码与报告防碰撞后缀均由操作系统 CSPRNG (`getrandom`) 生成，失败即中止，绝不降级到时间戳或 PID。
2. **硬化 HTTP/1.1 解析与边界校验**：
   - 15 秒请求级总截止时间（`timeout_at`，防 Slowloris）、10 秒响应写超时、16 KiB 请求头上限、最多 64 个请求头、增量扫描 `\r\n\r\n`（消除 O(N^2) CPU DoS）；
   - 拒绝缺失或重复 `Host`、重复或非数字 `Content-Length`、提前 EOF 截断体以及 `Transfer-Encoding: chunked`；合并多行 `Cookie`；完整 percent-decode 查询参数；
   - `Host` 头必填且严格等于 `127.0.0.1:{port}` / `localhost:{port}` / `[::1]:{port}`；`Origin` 存在时严格绑定当前端口；校验 `Sec-Fetch-Site` 为 `same-origin` 或 `none`。
3. **一次性引导码 + `HttpOnly` Cookie + CSRF 双重鉴权**：
   - 首次访问 `/?auth=<once>` 校验通过后立即销毁一次性引导码并 `302` 重定向至 `/`（安全透传白名单 `?url=` / `?embedded=android`），同时下发 `Set-Cookie: phishprobe_sid=<session>; HttpOnly; SameSite=Strict; Path=/`；
   - **Cookie 优先策略**：已持有有效会话 Cookie 时再次访问旧引导链接（如浏览器后退或 Android Activity 重建）直接 `302` 回 `/`，消除 403 白屏；并提供 `RunningServer::reissue_bootstrap_url()` 供 Android 容器无停服重签引导码；
   - **精确鉴权矩阵**：`/assets/*` 与 `/reports/<file>` 仅验证有效 `HttpOnly` 会话 Cookie；浏览器上下文（带 `Origin` 或 `Cookie`）调用 `/api/*` **必须同时验证 `HttpOnly` 会话 Cookie 且匹配 `X-PhishProbe-Token` CSRF 请求头**；仅无 `Origin`/`Cookie` 的本地程序化 API 客户端允许凭 CSRF Token 调用。
4. **严格分离的 CSP 与报告页沙箱隔离**：
   - 主工作台 `/` 与 `/assets/app.css`、`/assets/app.js` 拆分加载，CSRF 令牌通过 `<meta name="phishprobe-csrf">` 下发，响应头执行**零 `'unsafe-inline'` 的严格 CSP**：
     `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`；
   - 归档报告 `/reports/<file>` 严格白名单校验文件名、拒绝符号链接并验证 `canonicalize().starts_with(report_dir)`，响应头强制下发**不含 `allow-same-origin` 的独立沙箱 CSP**：
     `sandbox allow-scripts; default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-<THEME_SCRIPT_HASH>'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'`
     并配合 `X-Frame-Options: SAMEORIGIN`，既支持工作台全屏页内抽屉 `<iframe sandbox="allow-scripts">` 无缝预览，又在浏览器内核层彻底阻断报告页读取 `/` 会话 Cookie 或调用 `/api/*`；
   - 独立打开的单页 HTML 报告同时内置 hash-pinned `<meta http-equiv="Content-Security-Policy">` 与 BiDi/C0 清洗。
5. **并发治理、异步 I/O 与三端/Android 生命周期**：
   - `Semaphore(64)` 限制并发连接、120 req/10s 滑动窗口限流、`/api/batch` 复用 `ProbeEngine::scan_batch_with_config` 且独立限 2 个并发批任务、`/api/update-feeds` 单飞互斥锁并调用 `engine.reload_feeds()`；全部磁盘读写走 `tokio::fs`，报告采用毫秒+随机 hex 命名并 `.tmp` → `rename` 原子写入；`watch` 通道统一广播优雅停服并等待在途请求排空；
   - 跨平台桌面启动器 (`phishprobe-desktop`) 支持 Windows/macOS/Linux 标准可写数据目录、三端 Chromium App 探测（Linux 使用用户缓存 Profile 兼容 Snap/Flatpak）、Win32 `ShellExecuteW` / `open` / `xdg-open` 安全拉起（零 `cmd /C start`）、2 秒内单实例秒退保护降级保活、退出退避清理临时 Profile 与启动失败原生错误弹窗；
   - Android 原生端通过进程内 Rust JNI 动态库 (`crates/phishprobe-android`) 启动回环服务，`MainActivity.kt` 沙箱拦截一切非本机回环跳转与子资源，并经 `window.phishprobeOpenUrl(url, autoScan)` 与 `PhishProbeAndroid` UA 实现分享链接直检与移动端沉浸体验。

---

## 6. 终端报告防护与 MCP 协议契约

- **终端防注入 (`src/report/terminal.rs`)**：所有远端可控文本统一经 `sanitize_terminal_text` 剥离 7-bit/8-bit ANSI CSI/OSC/DCS 控制序列、C0/DEL/C1 控制符、`\r`/`\n` 行覆盖字符与 Unicode BiDi 方向覆盖字符；Windows 启动时调用 `colored::control::set_virtual_terminal(true)`；分隔线按 `COLUMNS` 自适应 48–72 列兼容 Termux，批量输出按显示列宽等宽对齐。
- **MCP 协议与不可信数据标记 (`src/mcp.rs`)**：基于纯异步 `tokio::io` 的 newline-delimited JSON-RPC 2.0（64 KiB 单行上限 + `saturating_add` 丢弃字节上限），支持 `initialize`、`notifications/initialized`、`ping`、`tools/list`、`tools/call`。序列化后对全部远端网页派生字段递归清洗控制字符/BiDi、截断长度并附加 `trust_boundary` 标记，以降低视觉欺骗与输出膨胀风险；**该清洗与标记不构成强制安全边界，客户端与大模型仍须将全部扫描字段严格视作不可信外部输入处理**。
