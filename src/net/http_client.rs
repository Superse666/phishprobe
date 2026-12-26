use crate::config::ScanConfig;
use crate::models::HopRecord;
use crate::net::resolver::{resolve_and_pin, PinnedTarget};
use crate::net::ssrf::SsrfError;
use regex::Regex;
use reqwest::header::{CONTENT_DISPOSITION, CONTENT_TYPE, LOCATION, USER_AGENT};
use reqwest::redirect::Policy;
use std::collections::HashSet;
use std::sync::OnceLock;
use std::time::Instant;
use url::Url;

const PROBE_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 phishprobe/0.1";

#[derive(Debug, Clone)]
pub struct TraceResult {
    pub final_url: Url,
    pub final_pinned: Option<PinnedTarget>,
    pub hops: Vec<HopRecord>,
    pub status_code: Option<u16>,
    pub content_type: Option<String>,
    pub content_disposition: Option<String>,
    pub body_text: Option<String>,
    pub body_bytes: usize,
    pub ssrf_blocked: Option<SsrfError>,
    pub redirect_loop_or_limit: bool,
    pub fetch_error: Option<String>,
}

fn meta_refresh_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?is)<meta[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["'][^"']*url\s*=\s*([^"';>\s]+)"#,
        )
        .expect("valid meta refresh regex")
    })
}

fn refresh_header_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)url\s*=\s*["']?([^"';\s]+)"#).expect("valid refresh regex"))
}

fn js_redirect_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:window\.|top\.|self\.)?location(?:\.href)?\s*=\s*["'](https?://[^"'\s]+|/[^"'\s]+)["']|(?:window\.)?location\.replace\(\s*["'](https?://[^"'\s]+|/[^"'\s]+)["']\s*\)"#,
        )
        .expect("valid js redirect regex")
    })
}

fn noscript_block_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?is)<noscript\b[^>]*>.*?</noscript>"#).expect("valid noscript regex")
    })
}

fn extract_html_redirect(body: &str, base: &Url) -> Option<(String, Url)> {
    // 剔除 <noscript> 区块，避免把正规网站的 noscript 降级 meta refresh 误判为强制重定向
    let cleaned = noscript_block_regex().replace_all(body, "");
    if let Some(caps) = meta_refresh_regex().captures(&cleaned) {
        if let Some(m) = caps.get(1) {
            let target = m.as_str().trim_matches(['"', '\'']);
            if let Ok(resolved) = base.join(target) {
                return Some(("meta-refresh".to_string(), resolved));
            }
        }
    }
    // 仅在短小的中转页 (< 6KB) 中嗅探显式 JS 跳转，避免把正常业务脚本误判为重定向
    if cleaned.len() <= 6144 {
        if let Some(caps) = js_redirect_regex().captures(&cleaned) {
            let matched = caps.get(1).or_else(|| caps.get(2));
            if let Some(m) = matched {
                if let Ok(resolved) = base.join(m.as_str().trim()) {
                    if resolved != *base {
                        return Some(("js-redirect".to_string(), resolved));
                    }
                }
            }
        }
    }
    None
}

/// 执行带抗 SSRF 与 IP Pinning 保护的安全多跳追踪。
pub async fn trace_url_safely(start_url: &Url, cfg: &ScanConfig) -> TraceResult {
    let mut current_url = start_url.clone();
    let mut hops = Vec::new();
    let mut visited = HashSet::new();
    let mut final_pinned = None;
    let mut last_status = None;
    let mut last_ct = None;
    let mut last_cd = None;
    let mut last_body = None;
    let mut last_bytes = 0usize;
    let mut redirect_loop_or_limit = false;
    let mut fetch_error = None;

    for hop_idx in 1..=cfg.max_hops {
        let hop_start = Instant::now();

        if !visited.insert(current_url.as_str().to_string()) {
            redirect_loop_or_limit = true;
            break;
        }

        // 每跳均独立执行 DNS 解析 + SSRF 网段校验 + IP Pinning
        let pinned = match resolve_and_pin(&current_url, cfg.allow_private).await {
            Ok(p) => p,
            Err(err) => {
                let is_ssrf = !matches!(err, SsrfError::DnsResolutionFailed { .. });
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
                if is_ssrf {
                    return TraceResult {
                        final_url: current_url,
                        final_pinned,
                        hops,
                        status_code: last_status,
                        content_type: last_ct,
                        content_disposition: last_cd,
                        body_text: last_body,
                        body_bytes: last_bytes,
                        ssrf_blocked: Some(err),
                        redirect_loop_or_limit: false,
                        fetch_error: None,
                    };
                }
                fetch_error = Some(err.to_string());
                break;
            }
        };

        final_pinned = Some(pinned.clone());

        let mut builder = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(cfg.timeout)
            .connect_timeout(cfg.timeout)
            .resolve(&pinned.host, pinned.addr);

        if let Some(proxy_str) = &cfg.proxy_url {
            if let Ok(proxy) = reqwest::Proxy::all(proxy_str) {
                builder = builder.proxy(proxy);
            }
        } else {
            // 默认直连已 Pin 的公网 IP，避免代理二次解析破坏抗 DNS Rebinding
            builder = builder.no_proxy();
        }

        let client = match builder.build() {
            Ok(c) => c,
            Err(e) => {
                fetch_error = Some(format!("HTTP 客户端初始化失败: {e}"));
                break;
            }
        };

        let resp = match client
            .get(current_url.clone())
            .header(USER_AGENT, PROBE_USER_AGENT)
            .header("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
            .header("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                hops.push(HopRecord {
                    hop_index: hop_idx,
                    url: current_url.to_string(),
                    resolved_ip: Some(pinned.addr.ip().to_string()),
                    status_code: None,
                    redirect_type: None,
                    next_url: None,
                    latency_ms: hop_start.elapsed().as_millis() as u64,
                    error: Some(e.to_string()),
                });
                fetch_error = Some(format!("HTTP 请求失败: {e}"));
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

        // 1) 检查 3xx Location 重定向
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc_raw) = headers.get(LOCATION).and_then(|v| v.to_str().ok()) {
                if let Ok(next_url) = current_url.join(loc_raw.trim()) {
                    hops.push(HopRecord {
                        hop_index: hop_idx,
                        url: current_url.to_string(),
                        resolved_ip: Some(pinned.addr.ip().to_string()),
                        status_code: Some(status),
                        redirect_type: Some(format!("http-{status}")),
                        next_url: Some(next_url.to_string()),
                        latency_ms: hop_start.elapsed().as_millis() as u64,
                        error: None,
                    });
                    current_url = next_url;
                    if hop_idx == cfg.max_hops {
                        redirect_loop_or_limit = true;
                    }
                    continue;
                }
            }
        }

        // 2) 检查 HTTP Refresh 响应头
        if let Some(refresh_val) = headers.get("refresh").and_then(|v| v.to_str().ok()) {
            if let Some(caps) = refresh_header_regex().captures(refresh_val) {
                if let Some(m) = caps.get(1) {
                    if let Ok(next_url) = current_url.join(m.as_str().trim()) {
                        hops.push(HopRecord {
                            hop_index: hop_idx,
                            url: current_url.to_string(),
                            resolved_ip: Some(pinned.addr.ip().to_string()),
                            status_code: Some(status),
                            redirect_type: Some("http-refresh".to_string()),
                            next_url: Some(next_url.to_string()),
                            latency_ms: hop_start.elapsed().as_millis() as u64,
                            error: None,
                        });
                        current_url = next_url;
                        if hop_idx == cfg.max_hops {
                            redirect_loop_or_limit = true;
                        }
                        continue;
                    }
                }
            }
        }

        // 3) 流式读取响应体（严格上限 512 KiB，防内存耗尽 DoS）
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
        if is_text_like {
            while let Ok(Some(chunk)) = resp_stream.chunk().await {
                let remaining = cfg.max_body_bytes.saturating_sub(buf.len());
                if remaining == 0 {
                    break;
                }
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
                if buf.len() >= cfg.max_body_bytes {
                    break;
                }
            }
        }

        last_bytes = buf.len();
        let body_str = String::from_utf8_lossy(&buf).into_owned();

        // 4) 检查 HTML Meta Refresh / 短中转页 JS 跳转
        if let Some((rtype, next_url)) = extract_html_redirect(&body_str, &current_url) {
            hops.push(HopRecord {
                hop_index: hop_idx,
                url: current_url.to_string(),
                resolved_ip: Some(pinned.addr.ip().to_string()),
                status_code: Some(status),
                redirect_type: Some(rtype),
                next_url: Some(next_url.to_string()),
                latency_ms: hop_start.elapsed().as_millis() as u64,
                error: None,
            });
            current_url = next_url;
            if hop_idx == cfg.max_hops {
                redirect_loop_or_limit = true;
            }
            continue;
        }

        // 到达最终页面
        hops.push(HopRecord {
            hop_index: hop_idx,
            url: current_url.to_string(),
            resolved_ip: Some(pinned.addr.ip().to_string()),
            status_code: Some(status),
            redirect_type: None,
            next_url: None,
            latency_ms: hop_start.elapsed().as_millis() as u64,
            error: None,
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
        body_text: last_body,
        body_bytes: last_bytes,
        ssrf_blocked: None,
        redirect_loop_or_limit,
        fetch_error,
    }
}
