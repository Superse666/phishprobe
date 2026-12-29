//! 硬化 HTTP/1.1 本地回环协议解析、响应构造与边界安全校验。

use crate::config::MAX_URL_LENGTH;
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Serialize;
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub(crate) const MAX_HTTP_REQUEST_BYTES: usize = 256 * 1024;
pub(crate) const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub(crate) const MAX_HTTP_HEADER_COUNT: usize = 64;
pub(crate) const REQUEST_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) const APP_STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

pub(crate) struct ParsedHttpRequest {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

fn decode_query_component(raw: &str) -> String {
    let plus_as_space = raw.replace('+', " ");
    percent_decode_str(&plus_as_space)
        .decode_utf8_lossy()
        .into_owned()
}

/// 硬化 HTTP/1.1 请求解析器：
/// - 请求级总截止时间 15s (`timeout_at`) 防 Slowloris；
/// - 独立请求头大小上限 16 KiB + 最多 64 个头；
/// - 增量扫描 `\r\n\r\n` 消除 O(N^2) CPU DoS；
/// - 遵循 RFC 9112 §5.1 拒绝冒号前带空格的非法头名；
/// - 拒绝重复 `Host`/`Content-Length`、拒绝 `Transfer-Encoding`、合并多行 `Cookie`；
/// - 严格校验十进制数字 `Content-Length` 与 Body EOF 完整性；
/// - 完整 percent-decode 查询参数。
pub(crate) async fn read_http_request(
    stream: &mut TcpStream,
) -> Result<ParsedHttpRequest, (u16, String)> {
    let deadline = tokio::time::Instant::now() + REQUEST_TOTAL_TIMEOUT;
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;

    while header_end.is_none() {
        let prev_len = buf.len();
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
            .await
            .map_err(|_| (408, "Request timeout".to_string()))?
            .map_err(|e| (400, format!("Read error: {e}")))?;
        if n == 0 {
            return Err((400, "Empty connection".to_string()));
        }
        if buf.len() + n > MAX_HTTP_REQUEST_BYTES {
            return Err((413, "Request exceeds 256 KiB limit".to_string()));
        }
        buf.extend_from_slice(&tmp[..n]);

        // 增量定位 \r\n\r\n，仅扫描跨越边界的尾部窗口，复杂度 O(N)
        let scan_start = prev_len.saturating_sub(3);
        if let Some(rel) = buf[scan_start..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end_pos = scan_start + rel + 4;
            if end_pos > MAX_HTTP_HEADER_BYTES {
                return Err((431, "Request headers exceed 16 KiB limit".to_string()));
            }
            header_end = Some(end_pos);
        } else if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err((431, "Request headers exceed 16 KiB limit".to_string()));
        }
    }

    let hdr_end = header_end.unwrap();
    let header_str = std::str::from_utf8(&buf[..hdr_end])
        .map_err(|_| (400, "Invalid UTF-8 in HTTP headers".to_string()))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().unwrap_or_default();
    let mut parts = req_line.split(' ');
    let method = parts
        .next()
        .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase()))
        .ok_or_else(|| (400, "Malformed HTTP method".to_string()))?
        .to_string();
    let raw_target = parts
        .next()
        .filter(|t| t.starts_with('/'))
        .ok_or_else(|| (400, "Malformed request target".to_string()))?;
    let _version = parts
        .next()
        .filter(|v| *v == "HTTP/1.1" || *v == "HTTP/1.0")
        .ok_or_else(|| (400, "Unsupported HTTP version".to_string()))?;
    if parts.next().is_some() {
        return Err((400, "Malformed request line".to_string()));
    }

    let (path_raw, query_raw) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };
    let path = path_raw.to_string();

    let mut query = HashMap::new();
    if let Some(q) = query_raw {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k_raw, v_raw) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            let k = decode_query_component(k_raw);
            let v = decode_query_component(v_raw);
            query.insert(k, v);
        }
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut header_count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADER_COUNT {
            return Err((431, "Too many HTTP headers".to_string()));
        }
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            return Err((400, "Malformed HTTP header line".to_string()));
        };
        // RFC 9112 §5.1：冒号前严禁出现任何空白字符，不对 k_raw 调用 trim()
        if k_raw.is_empty()
            || !k_raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err((400, "Invalid HTTP header name".to_string()));
        }
        let key = k_raw.to_ascii_lowercase();
        let val = v_raw.trim().to_string();
        if val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err((400, "Invalid HTTP header value".to_string()));
        }

        if key == "transfer-encoding" {
            return Err((501, "Transfer-Encoding is not supported".to_string()));
        }

        if key == "cookie" {
            headers
                .entry(key)
                .and_modify(|existing| {
                    existing.push_str("; ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        } else if (key == "host" || key == "content-length") && headers.contains_key(&key) {
            return Err((400, format!("Duplicate {key} header")));
        } else {
            headers.insert(key, val);
        }
    }

    let content_len = match headers.get("content-length") {
        Some(raw_cl) => {
            if raw_cl.is_empty() || !raw_cl.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "Invalid Content-Length header".to_string()));
            }
            raw_cl
                .parse::<usize>()
                .map_err(|_| (400, "Content-Length overflow".to_string()))?
        }
        None => 0,
    };

    if hdr_end.saturating_add(content_len) > MAX_HTTP_REQUEST_BYTES {
        return Err((413, "Body exceeds 256 KiB limit".to_string()));
    }

    let target_len = hdr_end + content_len;
    while buf.len() < target_len {
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
            .await
            .map_err(|_| (408, "Body read timeout".to_string()))?
            .map_err(|e| (400, format!("Body read error: {e}")))?;
        if n == 0 {
            return Err((400, "Incomplete request body (unexpected EOF)".to_string()));
        }
        if buf.len() + n > MAX_HTTP_REQUEST_BYTES {
            return Err((413, "Body exceeds 256 KiB limit".to_string()));
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = buf[hdr_end..target_len].to_vec();

    Ok(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

pub(crate) async fn write_http_response_with_policy(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    csp: &str,
    x_frame_options: &str,
    extra_headers: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        _ => "Internal Server Error",
    };

    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: {csp}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: {x_frame_options}\r\n\
         Referrer-Policy: no-referrer\r\n\
         {extra_headers}\
         Connection: close\r\n\r\n",
        body.len()
    );

    let write_fut = async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await
    };

    tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, write_fut)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "response write timeout"))?
}

pub(crate) async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write_http_response_with_policy(
        stream,
        status,
        content_type,
        APP_STRICT_CSP,
        "DENY",
        extra_headers,
        body,
    )
    .await
}

pub(crate) fn json_bytes(val: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(val).unwrap_or_else(|_| b"{\"error\":\"serialization failed\"}".to_vec())
}

/// 严格校验 `Host` 头：必须存在且精确等于当前绑定的本机回环地址与端口。
pub fn is_valid_host_header(headers: &HashMap<String, String>, bound_port: u16) -> bool {
    let Some(h) = headers.get("host") else {
        return false;
    };
    let lower = h.trim().to_ascii_lowercase();
    lower == format!("127.0.0.1:{bound_port}")
        || lower == format!("localhost:{bound_port}")
        || lower == format!("[::1]:{bound_port}")
}

/// 严格校验 `Origin` 头（若存在）：必须精确等于当前本机端口源。
pub fn is_valid_origin_header(origin: &str, bound_port: u16) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    lower == format!("http://127.0.0.1:{bound_port}")
        || lower == format!("http://localhost:{bound_port}")
        || lower == format!("http://[::1]:{bound_port}")
}

pub(crate) fn is_valid_fetch_site(headers: &HashMap<String, String>) -> bool {
    match headers.get("sec-fetch-site") {
        Some(v) => {
            let lower = v.trim().to_ascii_lowercase();
            lower == "same-origin" || lower == "none"
        }
        None => true,
    }
}

pub(crate) fn extract_cookie_value<'a>(
    headers: &'a HashMap<String, String>,
    name: &str,
) -> Option<&'a str> {
    let raw = headers.get("cookie")?;
    for pair in raw.split(';') {
        if let Some((k, v)) = pair.trim().split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 构造安全的 302 跳转目标路径：仅透传白名单 `?url=` 与 `?embedded=android`，严格剥离控制符防 CRLF 注入。
pub(crate) fn build_safe_root_redirect(query: &HashMap<String, String>) -> String {
    let mut params = Vec::new();
    if let Some(emb) = query.get("embedded") {
        if emb == "android" {
            params.push("embedded=android".to_string());
        }
    }
    if let Some(raw_url) = query.get("url") {
        let trimmed = raw_url.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= MAX_URL_LENGTH
            && !trimmed.chars().any(char::is_control)
        {
            let encoded = utf8_percent_encode(trimmed, NON_ALPHANUMERIC).to_string();
            params.push(format!("url={encoded}"));
        }
    }
    if params.is_empty() {
        "/".to_string()
    } else {
        format!("/?{}", params.join("&"))
    }
}

pub(crate) fn forbidden_html_page(title: &str, detail: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="zh-Hans">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>phishprobe — 访问受限</title>
</head>
<body>
  <main>
    <h1>{title}</h1>
    <p>{detail}</p>
    <p>请通过桌面程序、Android 应用或命令行重新打开工作台入口链接。</p>
  </main>
</body>
</html>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn host_and_origin_validation_binds_exact_port() {
        let mut hdrs = HashMap::new();
        assert!(!is_valid_host_header(&hdrs, 8080));

        hdrs.insert("host".to_string(), "127.0.0.1:8080".to_string());
        assert!(is_valid_host_header(&hdrs, 8080));
        assert!(!is_valid_host_header(&hdrs, 9999));

        hdrs.insert("host".to_string(), "localhost:8080@evil.com".to_string());
        assert!(!is_valid_host_header(&hdrs, 8080));

        hdrs.insert("host".to_string(), "[::1]:8080".to_string());
        assert!(is_valid_host_header(&hdrs, 8080));

        assert!(is_valid_origin_header("http://127.0.0.1:8080", 8080));
        assert!(is_valid_origin_header("http://localhost:8080", 8080));
        assert!(!is_valid_origin_header("http://127.0.0.1:9999", 8080));
        assert!(!is_valid_origin_header(
            "http://localhost:8080.evil.com",
            8080
        ));
    }

    #[test]
    fn safe_root_redirect_preserves_whitelisted_url_and_strips_crlf() {
        let mut q = HashMap::new();
        q.insert("url".to_string(), "https://example.com/a?x=1".to_string());
        q.insert("embedded".to_string(), "android".to_string());
        q.insert("evil".to_string(), "dropme".to_string());
        let loc = build_safe_root_redirect(&q);
        assert!(loc.starts_with("/?embedded=android&url=https"));
        assert!(!loc.contains("evil="));
        assert!(!loc.contains('\r'));
        assert!(!loc.contains('\n'));

        let mut crlf = HashMap::new();
        crlf.insert(
            "url".to_string(),
            "https://a.com/\r\nSet-Cookie: x=1".to_string(),
        );
        assert_eq!(build_safe_root_redirect(&crlf), "/");
    }

    #[tokio::test]
    async fn parser_rejects_whitespace_before_header_colon_per_rfc9112() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET / HTTP/1.1\r\nHost : 127.0.0.1:8080\r\n\r\n")
                .await
                .unwrap();
            let _ = s.shutdown().await;
        });

        let (mut srv_stream, _) = listener.accept().await.unwrap();
        let res = read_http_request(&mut srv_stream).await;
        assert!(matches!(res, Err((400, _))));
        let _ = client.await;
    }
}
