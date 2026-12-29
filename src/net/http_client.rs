use crate::config::ScanConfig;
use crate::models::HopRecord;
use crate::net::resolver::{resolve_and_pin_with_timeout, resolve_host_checked, PinnedTarget};
use crate::net::ssrf::{precheck_url_ssrf, strip_url_credentials, SsrfError};
use encoding_rs::Encoding;
use regex::Regex;
use reqwest::header::{CONTENT_DISPOSITION, CONTENT_TYPE, LOCATION, SET_COOKIE, USER_AGENT};
use reqwest::redirect::Policy;
use scraper::{Html, Selector};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use url::Url;

/// 扫描目标网页时使用标准主流浏览器 UA，避免被钓鱼站通过工具指纹识别执行 Cloaking 伪装。
const TARGET_BROWSER_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// 供 RDAP / 威胁情报拉取等合规第三方接口使用的标准客户端标识（动态关联 Cargo 版本）。
pub const COMPLIANCE_USER_AGENT: &str = concat!("phishprobe/", env!("CARGO_PKG_VERSION"));

/// 被动捕获的最终 HTTP 响应安全头，供 OWASP 2025 周边安全审计使用（零额外侵入发包）。
#[derive(Debug, Clone, Default)]
pub struct CapturedHeaders {
    pub status_code: Option<u16>,
    pub strict_transport_security: Option<String>,
    pub content_security_policy: Option<String>,
    pub content_security_policies: Vec<String>,
    pub x_content_type_options: Option<String>,
    pub x_frame_options: Option<String>,
    pub referrer_policy: Option<String>,
    pub permissions_policy: Option<String>,
    pub server: Option<String>,
    pub x_powered_by: Option<String>,
    pub set_cookies: Vec<String>,
}

impl CapturedHeaders {
    fn from_header_map(status_code: u16, headers: &reqwest::header::HeaderMap) -> Self {
        let get_str = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        let content_security_policies: Vec<String> = headers
            .get_all("content-security-policy")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let content_security_policy = if content_security_policies.is_empty() {
            None
        } else {
            Some(content_security_policies.join(", "))
        };

        let set_cookies = headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(ToString::to_string)
            .collect();

        Self {
            status_code: Some(status_code),
            strict_transport_security: get_str("strict-transport-security"),
            content_security_policy,
            content_security_policies,
            x_content_type_options: get_str("x-content-type-options"),
            x_frame_options: get_str("x-frame-options"),
            referrer_policy: get_str("referrer-policy"),
            permissions_policy: get_str("permissions-policy"),
            server: get_str("server"),
            x_powered_by: get_str("x-powered-by"),
            set_cookies,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TraceResult {
    pub final_url: Url,
    pub final_pinned: Option<PinnedTarget>,
    pub hops: Vec<HopRecord>,
    pub status_code: Option<u16>,
    pub content_type: Option<String>,
    pub content_disposition: Option<String>,
    pub response_headers: Option<CapturedHeaders>,
    pub body_text: Option<String>,
    pub body_bytes: usize,
    pub ssrf_blocked: Option<SsrfError>,
    pub redirect_loop_or_limit: bool,
    pub fetch_error: Option<String>,
    pub warnings: Vec<String>,
}

/// 进程级共享 `rustls::ClientConfig`（使用唯一 `webpki-roots 1.x` 与 `ring`），
/// 克隆该配置仅浅拷贝内部 `Arc<RootCertStore>`，彻底消除逐跳重复解析根证书库开销。
pub fn shared_tls_client_config() -> rustls::ClientConfig {
    static CONFIG: OnceLock<rustls::ClientConfig> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            crate::install_crypto_provider();
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("valid default rustls protocol versions")
                .with_root_certificates(root_store)
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            cfg
        })
        .clone()
}

/// 每跳强绑定已校验 SocketAddr 的自定义 DNS 解析器（Fail-Closed：禁止解析任何未 Pin 的主机）。
struct PinnedSlotResolver {
    slot: Arc<Mutex<Option<(String, SocketAddr)>>>,
}

impl reqwest::dns::Resolve for PinnedSlotResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let pinned = self.slot.lock().ok().and_then(|g| g.clone());
        Box::pin(async move {
            if let Some((host, addr)) = pinned {
                if name.as_str().eq_ignore_ascii_case(&host) {
                    let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(addr));
                    return Ok(addrs);
                }
            }
            Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("拒绝未通过 IP Pinning 校验的 DNS 解析: {}", name.as_str()),
            )) as Box<dyn std::error::Error + Send + Sync>)
        })
    }
}

/// 供辅助客户端（RDAP / 威胁情报 / VT）使用的全记录抗 SSRF DNS 解析器。
struct SsrfSafeResolver {
    allow_private: bool,
    timeout: Duration,
}

impl reqwest::dns::Resolve for SsrfSafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allow_private = self.allow_private;
        let timeout = self.timeout;
        Box::pin(async move {
            match resolve_host_checked(&host, 0, allow_private, timeout).await {
                Ok(pinned) => {
                    let addrs: Vec<SocketAddr> = pinned
                        .all_ips
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, 0))
                        .collect();
                    let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
                    Ok(iter)
                }
                Err(err) => Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    err.to_string(),
                ))
                    as Box<dyn std::error::Error + Send + Sync>),
            }
        })
    }
}

/// 构建共享辅助 HTTP 客户端（禁用自动重定向、复用统一 `webpki-roots 1.x` TLS 配置、强制无代理 `.no_proxy()` 与 SSRF DNS 拦截）。
pub fn build_safe_aux_client(
    timeout: Duration,
    proxy_url: Option<&str>,
    allow_private: bool,
) -> Option<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(5)))
        .use_preconfigured_tls(shared_tls_client_config());

    if let Some(p) = proxy_url {
        let proxy = reqwest::Proxy::all(p).ok()?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy().dns_resolver(Arc::new(SsrfSafeResolver {
            allow_private,
            timeout,
        }));
    }
    builder.build().ok()
}

#[derive(Debug, Clone)]
pub struct BoundedFetchResponse {
    pub status: u16,
    pub final_url: String,
    pub bytes: Vec<u8>,
}

/// 带抗 SSRF 重定向逐跳校验、响应体字节硬上限及总截止时间的安全 GET 请求（供 RDAP / Feeds / VT 统一复用）。
#[allow(clippy::too_many_arguments)]
pub async fn safe_fetch_bounded(
    start_url: &str,
    timeout: Duration,
    max_bytes: usize,
    max_redirects: usize,
    proxy_url: Option<&str>,
    allow_private: bool,
    extra_headers: &[(&str, &str)],
    shared_client: Option<&reqwest::Client>,
) -> Result<BoundedFetchResponse, String> {
    let mut current = Url::parse(start_url).map_err(|e| format!("URL 解析失败: {e}"))?;
    current = strip_url_credentials(&current);

    let owned_client;
    let client = match shared_client {
        Some(c) => c,
        None => {
            owned_client = build_safe_aux_client(timeout, proxy_url, allow_private)
                .ok_or_else(|| "辅助 HTTP 客户端初始化失败".to_string())?;
            &owned_client
        }
    };

    let deadline = tokio::time::Instant::now() + timeout;
    let mut visited = HashSet::new();

    for hop in 0..=max_redirects {
        precheck_url_ssrf(&current, allow_private)
            .map_err(|e| format!("重定向或目标地址命中 SSRF 拦截: {e}"))?;

        if !visited.insert(current.as_str().to_string()) {
            return Err("检测到重定向循环".to_string());
        }

        let remaining = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .ok_or_else(|| "请求超过总超时上限".to_string())?;

        let mut req = client
            .get(current.clone())
            .timeout(remaining)
            .header(USER_AGENT, COMPLIANCE_USER_AGENT);
        for &(k, v) in extra_headers {
            req = req.header(k, v);
        }

        let mut resp = tokio::time::timeout_at(deadline, req.send())
            .await
            .map_err(|_| "请求超时".to_string())?
            .map_err(|e| format!("请求失败: {e}"))?;

        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
                let next = current
                    .join(loc.trim())
                    .map_err(|e| format!("无效重定向 Location: {e}"))?;
                let next_clean = strip_url_credentials(&next);
                precheck_url_ssrf(&next_clean, allow_private)
                    .map_err(|e| format!("重定向目标命中 SSRF 拦截: {e}"))?;
                if hop == max_redirects {
                    return Err(format!("重定向超过上限 ({max_redirects} 跳)"));
                }
                current = next_clean;
                continue;
            }
        }

        let mut bytes = Vec::new();
        loop {
            let chunk_opt = tokio::time::timeout_at(deadline, resp.chunk())
                .await
                .map_err(|_| "读取响应体超时".to_string())?
                .map_err(|e| format!("响应体流读取失败: {e}"))?;
            let Some(chunk) = chunk_opt else {
                break;
            };
            if bytes.len().saturating_add(chunk.len()) > max_bytes {
                return Err(format!("响应体超过安全上限 ({max_bytes} 字节)"));
            }
            bytes.extend_from_slice(&chunk);
        }

        return Ok(BoundedFetchResponse {
            status,
            final_url: current.to_string(),
            bytes,
        });
    }

    Err("超出最大重定向跳数".to_string())
}

/// 从 HTML 文档提取首个有效 `<base href="...">` 基准 URL（仅接受 http/https，防非法协议污染）。
pub fn extract_base_url(doc: &Html, current_url: &Url) -> Url {
    static BASE_SEL: OnceLock<Selector> = OnceLock::new();
    let sel = BASE_SEL.get_or_init(|| Selector::parse("base[href]").expect("valid base selector"));

    for el in doc.select(sel) {
        if let Some(href) = el.value().attr("href") {
            let trimmed = href.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(resolved) = current_url.join(trimmed) {
                if matches!(resolved.scheme(), "http" | "https") {
                    return resolved;
                }
            }
        }
    }
    current_url.clone()
}

fn meta_selector() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("meta").expect("valid meta selector"))
}

fn script_selector() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("script").expect("valid script selector"))
}

fn refresh_url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:^|[;\s,])url\s*=\s*(?:'([^']+)'|"([^"]+)"|([^;\s>]+))"#)
            .expect("valid refresh url regex")
    })
}

fn js_redirect_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:(?:window|top|self|document)\s*\.\s*)?location(?:\s*\.\s*href)?\s*=\s*["'`]\s*([^"'`\s<>]+)\s*["'`]|(?:(?:window|top|self|document)\s*\.\s*)?location\s*\.\s*(?:replace|assign)\s*\(\s*["'`]\s*([^"'`\s<>]+)\s*["'`]\s*\)"#,
        )
        .expect("valid js redirect regex")
    })
}

fn html_comment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?s)<!--.*?-->"#).expect("valid html comment regex"))
}

fn noscript_block_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?is)<noscript\b[^>]*>.*?</noscript>"#).expect("valid noscript regex")
    })
}

fn parse_refresh_target(content: &str) -> Option<&str> {
    let caps = refresh_url_regex().captures(content)?;
    let target = caps
        .get(1)
        .or_else(|| caps.get(2))
        .or_else(|| caps.get(3))?
        .as_str()
        .trim();
    if target.is_empty() {
        None
    } else {
        Some(target)
    }
}

fn is_valid_js_redirect_candidate(raw: &str) -> bool {
    let t = raw.trim();
    !(t.is_empty()
        || t.starts_with('#')
        || t.to_ascii_lowercase().starts_with("javascript:")
        || t.contains("${")
        || t.contains('{')
        || t.contains('}'))
}

fn is_inside_noscript(el: &scraper::ElementRef<'_>) -> bool {
    el.ancestors().any(|anc| {
        anc.value()
            .as_element()
            .is_some_and(|e| e.name().eq_ignore_ascii_case("noscript"))
    })
}

/// 基于 DOM 与去注释净化提取 HTML Meta Refresh 及短中转页 JS 跳转（支持属性倒序、HTML 实体、`<base href>`、反引号、`document.location`、`location.assign`）。
pub fn extract_html_redirect(body: &str, current_url: &Url) -> Option<(String, Url)> {
    // 1. DOM 解析 `<meta http-equiv="refresh">`（大小写无关、任意属性顺序、自动实体解码、自动忽略注释，且跳过 `<noscript>`）
    let doc = Html::parse_document(body);
    let effective_base = extract_base_url(&doc, current_url);

    for meta in doc.select(meta_selector()) {
        if is_inside_noscript(&meta) {
            continue;
        }
        let is_refresh = meta
            .value()
            .attr("http-equiv")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("refresh"));
        if !is_refresh {
            continue;
        }
        if let Some(content) = meta.value().attr("content") {
            if let Some(target) = parse_refresh_target(content) {
                if let Ok(resolved) = effective_base.join(target) {
                    if resolved != *current_url {
                        return Some(("meta-refresh".to_string(), resolved));
                    }
                }
            }
        }
    }

    // 2. 先剥离 HTML 注释与 `<noscript>` 块，防 6KB+ 注释填充绕过 JS 跳转嗅探
    let no_comments = html_comment_regex().replace_all(body, "");
    let cleaned = noscript_block_regex().replace_all(&no_comments, "");

    // 仅在中转短页（去除注释后 <= 8 KiB）或仅有少量可见正文的脚本跳转页中嗅探 JS 跳转
    if cleaned.len() <= 8192 {
        let cleaned_doc = Html::parse_document(&cleaned);
        for script in cleaned_doc.select(script_selector()) {
            let js_text: String = script.text().collect();
            if let Some(caps) = js_redirect_regex().captures(&js_text) {
                if let Some(m) = caps.get(1).or_else(|| caps.get(2)) {
                    let cand = m.as_str().trim();
                    if is_valid_js_redirect_candidate(cand) {
                        if let Ok(resolved) = effective_base.join(cand) {
                            if resolved != *current_url {
                                return Some(("js-redirect".to_string(), resolved));
                            }
                        }
                    }
                }
            }
        }
    }

    None
}

fn extract_charset_from_header(content_type: Option<&str>) -> Option<String> {
    let ct = content_type?;
    for part in ct.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("charset") {
                let label = v.trim().trim_matches(['"', '\'']).trim();
                if !label.is_empty() {
                    return Some(label.to_string());
                }
            }
        }
    }
    None
}

fn extract_charset_from_html_head(bytes: &[u8]) -> Option<String> {
    static META_CHARSET_RE: OnceLock<Regex> = OnceLock::new();
    let re = META_CHARSET_RE.get_or_init(|| {
        Regex::new(r#"(?i)charset\s*=\s*["']?\s*([a-zA-Z0-9_\-]+)"#)
            .expect("valid meta charset regex")
    });
    let sniff_len = bytes.len().min(4096);
    let head = String::from_utf8_lossy(&bytes[..sniff_len]);
    re.captures(&head)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string())
}

/// 根据 BOM、`Content-Type` charset、HTML `<meta charset>` 与 GB18030 无损启发式准确解码响应正文，
/// 彻底解决国内高校/银行/中文钓鱼页使用 GBK/GB18030 乱码导致标题审计失效的问题。
pub fn decode_response_text(bytes: &[u8], content_type: Option<&str>) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Some((enc, bom_len)) = Encoding::for_bom(bytes) {
        let (decoded, _, _) = enc.decode(&bytes[bom_len..]);
        return decoded.into_owned();
    }

    if let Some(label) = extract_charset_from_header(content_type) {
        if let Some(enc) = Encoding::for_label(label.as_bytes()) {
            let (decoded, _, _) = enc.decode(bytes);
            return decoded.into_owned();
        }
    }

    if let Some(label) = extract_charset_from_html_head(bytes) {
        if let Some(enc) = Encoding::for_label(label.as_bytes()) {
            let (decoded, _, _) = enc.decode(bytes);
            return decoded.into_owned();
        }
    }

    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }

    // 非合法 UTF-8 时，优先尝试 GB18030（兼容 GBK/GB2312）无替换解码
    if let Some(gb) =
        encoding_rs::GB18030.decode_without_bom_handling_and_without_replacement(bytes)
    {
        return gb.into_owned();
    }

    String::from_utf8_lossy(bytes).into_owned()
}

/// 执行带抗 SSRF、IP Pinning、共享 TLS 配置、GBK/GB18030 解码与跨跳凭据剥离保护的安全多跳追踪。
pub async fn trace_url_safely(start_url: &Url, cfg: &ScanConfig) -> TraceResult {
    crate::install_crypto_provider();

    let mut current_url = strip_url_credentials(start_url);
    let mut hops = Vec::new();
    let mut visited = HashSet::new();
    let mut final_pinned: Option<PinnedTarget> = None;
    let mut last_status: Option<u16> = None;
    let mut last_ct: Option<String> = None;
    let mut last_cd: Option<String> = None;
    let mut last_headers: Option<CapturedHeaders> = None;
    let mut last_body: Option<String> = None;
    let mut last_bytes = 0usize;
    let mut redirect_loop_or_limit = false;
    let mut fetch_error: Option<String> = None;
    let mut warnings = Vec::new();

    // 整次多跳追踪总截止时间（防止恶意慢速多跳拉长耗时）
    let total_budget = cfg
        .timeout
        .saturating_mul(3)
        .clamp(Duration::from_secs(6), Duration::from_secs(45));
    let total_deadline = tokio::time::Instant::now() + total_budget;

    let pinned_slot: Arc<Mutex<Option<(String, SocketAddr)>>> = Arc::new(Mutex::new(None));

    // 单次追踪复用同一个 reqwest::Client + 共享 rustls::ClientConfig（零逐跳重复装载 CA 根证书）
    let mut client_builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(cfg.timeout)
        .connect_timeout(cfg.timeout)
        .pool_max_idle_per_host(0)
        .use_preconfigured_tls(shared_tls_client_config());

    if let Some(proxy_str) = &cfg.proxy_url {
        warnings.push(
            "已启用外部代理模式：实际建连由代理端执行 DNS 解析，本地 IP Pinning 抗 DNS Rebinding 保护已降级。"
                .to_string(),
        );
        match reqwest::Proxy::all(proxy_str) {
            Ok(proxy) => client_builder = client_builder.proxy(proxy),
            Err(e) => {
                return TraceResult {
                    final_url: current_url,
                    final_pinned: None,
                    hops,
                    status_code: None,
                    content_type: None,
                    content_disposition: None,
                    response_headers: None,
                    body_text: None,
                    body_bytes: 0,
                    ssrf_blocked: None,
                    redirect_loop_or_limit: false,
                    fetch_error: Some(format!("代理配置无效: {e}")),
                    warnings,
                };
            }
        }
    } else {
        client_builder = client_builder
            .no_proxy()
            .dns_resolver(Arc::new(PinnedSlotResolver {
                slot: Arc::clone(&pinned_slot),
            }));
    }

    let client = match client_builder.build() {
        Ok(c) => c,
        Err(e) => {
            return TraceResult {
                final_url: current_url,
                final_pinned: None,
                hops,
                status_code: None,
                content_type: None,
                content_disposition: None,
                response_headers: None,
                body_text: None,
                body_bytes: 0,
                ssrf_blocked: None,
                redirect_loop_or_limit: false,
                fetch_error: Some(format!("HTTP 客户端初始化失败: {e}")),
                warnings,
            };
        }
    };

    for hop_idx in 1..=cfg.max_hops {
        let hop_start = Instant::now();
        current_url = strip_url_credentials(&current_url);

        // P0-2 修复：每跳开始时立即清空上一跳的元数据，严禁把上一跳的 IP/状态码/响应头/正文冒充给当前跳！
        final_pinned = None;
        last_status = None;
        last_ct = None;
        last_cd = None;
        last_headers = None;
        last_body = None;
        last_bytes = 0;

        if !visited.insert(current_url.as_str().to_string()) {
            redirect_loop_or_limit = true;
            fetch_error = Some("检测到重定向循环，已终止追踪".to_string());
            break;
        }

        let Some(remaining_budget) =
            total_deadline.checked_duration_since(tokio::time::Instant::now())
        else {
            fetch_error = Some(format!(
                "多跳追踪超过总时间上限 ({}s)",
                total_budget.as_secs()
            ));
            break;
        };
        let hop_timeout = cfg.timeout.min(remaining_budget);

        // 1) 前置抗 SSRF 协议/主机名/字面量校验（无论是否启用代理都强制拦截）
        if let Err(ssrf_err) = precheck_url_ssrf(&current_url, cfg.allow_private) {
            hops.push(HopRecord {
                hop_index: hop_idx,
                url: current_url.to_string(),
                resolved_ip: None,
                status_code: None,
                redirect_type: None,
                next_url: None,
                latency_ms: hop_start.elapsed().as_millis() as u64,
                error: Some(ssrf_err.to_string()),
            });
            return TraceResult {
                final_url: current_url,
                final_pinned: None,
                hops,
                status_code: None,
                content_type: None,
                content_disposition: None,
                response_headers: None,
                body_text: None,
                body_bytes: 0,
                ssrf_blocked: Some(ssrf_err),
                redirect_loop_or_limit: false,
                fetch_error: None,
                warnings,
            };
        }

        // 2) DNS 解析 + 全记录 SSRF 网段校验 + IP Pinning
        let resolved_ip_str: Option<String>;
        match resolve_and_pin_with_timeout(&current_url, cfg.allow_private, hop_timeout).await {
            Ok(p) => {
                resolved_ip_str = Some(p.addr.ip().to_string());
                if let Ok(mut slot) = pinned_slot.lock() {
                    *slot = Some((p.host.clone(), p.addr));
                }
                final_pinned = Some(p);
            }
            Err(err) => {
                let is_ssrf = !matches!(err, SsrfError::DnsResolutionFailed { .. });
                if is_ssrf {
                    hops.push(HopRecord {
                        hop_index: hop_idx,
                        url: current_url.to_string(),
                        resolved_ip: None,
                        status_code: None,
                        redirect_type: None,
                        next_url: None,
                        latency_ms: hop_start.elapsed().as_millis() as u64,
                        error: Some(err.to_string()),
                    });
                    return TraceResult {
                        final_url: current_url,
                        final_pinned: None,
                        hops,
                        status_code: None,
                        content_type: None,
                        content_disposition: None,
                        response_headers: None,
                        body_text: None,
                        body_bytes: 0,
                        ssrf_blocked: Some(err),
                        redirect_loop_or_limit: false,
                        fetch_error: None,
                        warnings,
                    };
                }
                // P0-5：在显式代理模式下，允许在纯内网（无本地外网 DNS）环境中继续交由代理侧解析
                if cfg.proxy_url.is_some() {
                    resolved_ip_str = None;
                    warnings.push(format!(
                        "本地 DNS 无法解析 `{}`，已改由代理侧尝试解析（注意：代理端解析存在 DNS Rebinding 边界风险）。",
                        current_url.host_str().unwrap_or_default()
                    ));
                } else {
                    hops.push(HopRecord {
                        hop_index: hop_idx,
                        url: current_url.to_string(),
                        resolved_ip: None,
                        status_code: None,
                        redirect_type: None,
                        next_url: None,
                        latency_ms: hop_start.elapsed().as_millis() as u64,
                        error: Some(err.to_string()),
                    });
                    fetch_error = Some(err.to_string());
                    break;
                }
            }
        }

        // 3) 发起 HTTP 请求（使用标准浏览器 UA 避免 Cloaking 识别）
        let send_fut = client
            .get(current_url.clone())
            .timeout(hop_timeout)
            .header(USER_AGENT, TARGET_BROWSER_USER_AGENT)
            .header("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
            .header("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
            .send();

        let resp = match tokio::time::timeout(hop_timeout, send_fut).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                hops.push(HopRecord {
                    hop_index: hop_idx,
                    url: current_url.to_string(),
                    resolved_ip: resolved_ip_str,
                    status_code: None,
                    redirect_type: None,
                    next_url: None,
                    latency_ms: hop_start.elapsed().as_millis() as u64,
                    error: Some(e.to_string()),
                });
                fetch_error = Some(format!("HTTP 请求失败: {e}"));
                break;
            }
            Err(_) => {
                hops.push(HopRecord {
                    hop_index: hop_idx,
                    url: current_url.to_string(),
                    resolved_ip: resolved_ip_str,
                    status_code: None,
                    redirect_type: None,
                    next_url: None,
                    latency_ms: hop_start.elapsed().as_millis() as u64,
                    error: Some("请求超时".to_string()),
                });
                fetch_error = Some(format!("HTTP 请求超时 (>{}ms)", hop_timeout.as_millis()));
                break;
            }
        };

        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let ct = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let cd = headers
            .get(CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        last_status = Some(status);
        last_ct = ct.clone();
        last_cd = cd;
        last_headers = Some(CapturedHeaders::from_header_map(status, &headers));

        // 提取 3xx Location 或 HTTP Refresh 跳转目标
        let mut header_redirect: Option<(String, Url)> = None;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc_raw) = headers.get(LOCATION).and_then(|v| v.to_str().ok()) {
                if let Ok(next_url) = current_url.join(loc_raw.trim()) {
                    header_redirect = Some((format!("http-{status}"), next_url));
                }
            }
        }
        if header_redirect.is_none() {
            if let Some(refresh_val) = headers.get("refresh").and_then(|v| v.to_str().ok()) {
                if let Some(target) = parse_refresh_target(refresh_val) {
                    if let Ok(next_url) = current_url.join(target) {
                        header_redirect = Some(("http-refresh".to_string(), next_url));
                    }
                }
            }
        }

        if let Some((rtype, next_url)) = header_redirect {
            let next_sanitized = strip_url_credentials(&next_url);
            hops.push(HopRecord {
                hop_index: hop_idx,
                url: current_url.to_string(),
                resolved_ip: resolved_ip_str,
                status_code: Some(status),
                redirect_type: Some(rtype),
                next_url: Some(next_sanitized.to_string()),
                latency_ms: hop_start.elapsed().as_millis() as u64,
                error: None,
            });

            // P0-2 核心修复：解析出 next_url 后立即执行前置 SSRF 校验（即使已在 max_hops 末跳也绝不放过！）
            if let Err(ssrf_err) = precheck_url_ssrf(&next_sanitized, cfg.allow_private) {
                hops.push(HopRecord {
                    hop_index: hop_idx + 1,
                    url: next_sanitized.to_string(),
                    resolved_ip: None,
                    status_code: None,
                    redirect_type: None,
                    next_url: None,
                    latency_ms: 0,
                    error: Some(ssrf_err.to_string()),
                });
                return TraceResult {
                    final_url: next_sanitized,
                    final_pinned: None,
                    hops,
                    status_code: None,
                    content_type: None,
                    content_disposition: None,
                    response_headers: None,
                    body_text: None,
                    body_bytes: 0,
                    ssrf_blocked: Some(ssrf_err),
                    redirect_loop_or_limit: false,
                    fetch_error: None,
                    warnings,
                };
            }

            current_url = next_sanitized;
            if hop_idx == cfg.max_hops {
                // 达到跳数上限且未访问下一跳：清空上一跳响应状态，避免把上一跳 302 冒充为未访问末跳的页面
                redirect_loop_or_limit = true;
                final_pinned = None;
                last_status = None;
                last_ct = None;
                last_cd = None;
                last_headers = None;
                last_body = None;
                last_bytes = 0;
                fetch_error = Some(format!(
                    "重定向链路达到上限 ({} 跳)，未继续抓取最终跳转目标",
                    cfg.max_hops
                ));
                break;
            }
            continue;
        }

        // 4) 流式读取响应体（显式处理读流/解压/超时错误 + 字节上限防内存耗尽/Gzip 炸弹 + encoding_rs 解码）
        let is_text_like = ct
            .as_deref()
            .map(|c| {
                let l = c.to_ascii_lowercase();
                l.contains("text/")
                    || l.contains("html")
                    || l.contains("json")
                    || l.contains("xml")
                    || l.contains("javascript")
            })
            .unwrap_or(true);

        let mut buf = Vec::new();
        let mut resp_stream = resp;
        let mut body_truncated = false;
        let mut stream_err: Option<String> = None;

        if is_text_like {
            let body_deadline = (tokio::time::Instant::now() + hop_timeout).min(total_deadline);
            loop {
                match tokio::time::timeout_at(body_deadline, resp_stream.chunk()).await {
                    Ok(Ok(Some(chunk))) => {
                        let remaining = cfg.max_body_bytes.saturating_sub(buf.len());
                        if remaining == 0 {
                            body_truncated = true;
                            break;
                        }
                        if chunk.len() > remaining {
                            buf.extend_from_slice(&chunk[..remaining]);
                            body_truncated = true;
                            break;
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(e)) => {
                        stream_err = Some(format!("响应体读取或解压中断: {e}"));
                        break;
                    }
                    Err(_) => {
                        stream_err = Some("响应体流读取超时".to_string());
                        break;
                    }
                }
            }
        }

        if body_truncated {
            warnings.push(format!(
                "响应正文超过上限 ({} 字节)，已按安全策略截断分析。",
                cfg.max_body_bytes
            ));
        }
        if let Some(ref serr) = stream_err {
            warnings.push(serr.clone());
            if buf.is_empty() {
                fetch_error = Some(serr.clone());
            }
        }

        last_bytes = buf.len();
        let body_str = decode_response_text(&buf, ct.as_deref());

        // 5) 检查 HTML Meta Refresh / 短中转页 JS 跳转
        if is_text_like {
            if let Some((rtype, next_url)) = extract_html_redirect(&body_str, &current_url) {
                let next_sanitized = strip_url_credentials(&next_url);
                hops.push(HopRecord {
                    hop_index: hop_idx,
                    url: current_url.to_string(),
                    resolved_ip: resolved_ip_str,
                    status_code: Some(status),
                    redirect_type: Some(rtype),
                    next_url: Some(next_sanitized.to_string()),
                    latency_ms: hop_start.elapsed().as_millis() as u64,
                    error: stream_err.clone(),
                });

                if let Err(ssrf_err) = precheck_url_ssrf(&next_sanitized, cfg.allow_private) {
                    hops.push(HopRecord {
                        hop_index: hop_idx + 1,
                        url: next_sanitized.to_string(),
                        resolved_ip: None,
                        status_code: None,
                        redirect_type: None,
                        next_url: None,
                        latency_ms: 0,
                        error: Some(ssrf_err.to_string()),
                    });
                    return TraceResult {
                        final_url: next_sanitized,
                        final_pinned: None,
                        hops,
                        status_code: None,
                        content_type: None,
                        content_disposition: None,
                        response_headers: None,
                        body_text: None,
                        body_bytes: 0,
                        ssrf_blocked: Some(ssrf_err),
                        redirect_loop_or_limit: false,
                        fetch_error: None,
                        warnings,
                    };
                }

                current_url = next_sanitized;
                if hop_idx == cfg.max_hops {
                    redirect_loop_or_limit = true;
                    final_pinned = None;
                    last_status = None;
                    last_ct = None;
                    last_cd = None;
                    last_headers = None;
                    last_body = None;
                    last_bytes = 0;
                    fetch_error = Some(format!(
                        "HTML 重定向链路达到上限 ({} 跳)，未继续抓取末跳目标",
                        cfg.max_hops
                    ));
                    break;
                }
                continue;
            }
        }

        // 到达最终页面
        hops.push(HopRecord {
            hop_index: hop_idx,
            url: current_url.to_string(),
            resolved_ip: resolved_ip_str,
            status_code: Some(status),
            redirect_type: None,
            next_url: None,
            latency_ms: hop_start.elapsed().as_millis() as u64,
            error: stream_err,
        });
        last_body = Some(body_str);
        break;
    }

    TraceResult {
        final_url: current_url,
        final_pinned,
        hops,
        status_code: last_status,
        content_type: last_ct,
        content_disposition: last_cd,
        response_headers: last_headers,
        body_text: last_body,
        body_bytes: last_bytes,
        ssrf_blocked: None,
        redirect_loop_or_limit,
        fetch_error,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reordered_meta_refresh_with_base_and_entities() {
        let base = Url::parse("https://portal.example.com/landing/index.html").unwrap();
        let html = r#"
            <html><head>
                <base href="https://steal.evil.xyz/app/">
                <meta content="0; url='login.php?a=1&amp;b=2'" http-equiv="Refresh">
            </head><body></body></html>
        "#;
        let (kind, next) = extract_html_redirect(html, &base).expect("must detect meta refresh");
        assert_eq!(kind, "meta-refresh");
        assert_eq!(
            next.as_str(),
            "https://steal.evil.xyz/app/login.php?a=1&b=2"
        );
    }

    #[test]
    fn ignores_noscript_meta_refresh_and_catches_comment_padded_js_redirect() {
        let base = Url::parse("https://example.com/start").unwrap();
        let noscript_only = r#"<html><head><noscript><meta http-equiv="refresh" content="0;url=/fallback"></noscript></head><body>ok</body></html>"#;
        assert!(extract_html_redirect(noscript_only, &base).is_none());

        let pad = "a".repeat(7000);
        let padded_js = format!(
            "<html><head><!-- {pad} --></head><body><script>document.location.assign(`next/verify.html`);</script></body></html>"
        );
        let (kind, next) =
            extract_html_redirect(&padded_js, &base).expect("must strip 7KB comment and detect js");
        assert_eq!(kind, "js-redirect");
        assert_eq!(next.as_str(), "https://example.com/next/verify.html");
    }

    #[test]
    fn decodes_gbk_chinese_html_accurately() {
        let title_str = "<html><head><title>支付宝安全登录中心</title></head><body></body></html>";
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode(title_str);
        let decoded = decode_response_text(&gbk_bytes, Some("text/html; charset=gbk"));
        assert!(decoded.contains("支付宝安全登录中心"));

        // 即使响应头未声明 charset，也应能通过 GB18030 无损检测解码
        let decoded_auto = decode_response_text(&gbk_bytes, Some("text/html"));
        assert!(decoded_auto.contains("支付宝安全登录中心"));
    }
}
