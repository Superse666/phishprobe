use crate::models::{Category, Evidence, Severity, TlsAudit};
use crate::net::resolver::PinnedTarget;
use chrono::{DateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

struct SharedTlsBase {
    provider: Arc<CryptoProvider>,
    webpki: Arc<WebPkiServerVerifier>,
}

/// 进程级全局共享 WebPKI 根证书库与加密后端（统一使用 `webpki-roots 1.x` + `ring`）。
fn shared_tls_base() -> Result<&'static SharedTlsBase, String> {
    static BASE: OnceLock<Result<SharedTlsBase, String>> = OnceLock::new();
    BASE.get_or_init(|| {
        crate::install_crypto_provider();
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        #[allow(deprecated)] // Windows GNU / 跨平台零 CMake 依赖下优先使用 ring 提供商
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki = WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| format!("WebPKI 初始化失败: {e}"))?;

        Ok(SharedTlsBase { provider, webpki })
    })
    .as_ref()
    .map_err(Clone::clone)
}

/// 自定义证书捕获校验器：执行真实 WebPKI 信任链验证，同时完整捕获原始 DER 证书链供 X.509 审计。
#[derive(Debug)]
struct CertCaptureVerifier {
    inner: Arc<WebPkiServerVerifier>,
    captured: Arc<Mutex<Vec<Vec<u8>>>>,
    verify_error: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for CertCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if let Ok(mut guard) = self.captured.lock() {
            guard.clear();
            guard.push(end_entity.as_ref().to_vec());
            for cert in intermediates {
                guard.push(cert.as_ref().to_vec());
            }
        }
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(ok) => Ok(ok),
            Err(err) => {
                if let Ok(mut eguard) = self.verify_error.lock() {
                    *eguard = Some(err.to_string());
                }
                // 审计模式记录真实错误并放行证书校验以继续捕获元数据；但绝不标记为 verified=true
                Ok(ServerCertVerified::assertion())
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn empty_tls_audit(verify_error: Option<String>) -> TlsAudit {
    TlsAudit {
        present: false,
        verified: false,
        verify_error,
        subject_cn: None,
        issuer: None,
        san_list: Vec::new(),
        not_before: None,
        not_after: None,
        cert_age_days: None,
        days_remaining: None,
        self_signed: false,
        chain_len: 0,
    }
}

fn encode_base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// 通过 HTTP 代理建立 `CONNECT host:port` 隧道（绝不绕过代理直连目标泄露本机真实出口 IP）。
async fn connect_via_http_proxy(
    proxy_url: &Url,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    if proxy_url.scheme() != "http" {
        return Err(format!(
            "代理协议 `{}` 不支持明文 HTTP CONNECT 证书审计隧道",
            proxy_url.scheme()
        ));
    }
    let proxy_host = proxy_url
        .host_str()
        .ok_or_else(|| "代理地址缺少主机名".to_string())?
        .trim_matches(['[', ']']);
    let proxy_port = proxy_url.port_or_known_default().unwrap_or(8080);

    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .map_err(|e| format!("无法连接 HTTP 代理 {proxy_host}:{proxy_port}: {e}"))?;

    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };

    let auth_header = if !proxy_url.username().is_empty() || proxy_url.password().is_some() {
        let user = percent_encoding::percent_decode_str(proxy_url.username()).decode_utf8_lossy();
        let pass = proxy_url
            .password()
            .map(|p| percent_encoding::percent_decode_str(p).decode_utf8_lossy())
            .unwrap_or_default();
        let creds = format!("{user}:{pass}");
        format!(
            "Proxy-Authorization: Basic {}\r\n",
            encode_base64_standard(creds.as_bytes())
        )
    } else {
        String::new()
    };

    let req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n{auth_header}\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("发送代理 CONNECT 请求失败: {e}"))?;

    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let mut header_end = None;
    while header_end.is_none() {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("读取代理 CONNECT 响应失败: {e}"))?;
        if n == 0 {
            return Err("代理在返回 CONNECT 响应前关闭连接".to_string());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 8192 {
            return Err("代理 CONNECT 响应头异常超长".to_string());
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos + 4);
        }
    }

    let status_line = String::from_utf8_lossy(&buf[..header_end.unwrap()])
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if code != 200 {
        return Err(format!("代理拒绝建立 CONNECT 隧道: {status_line}"));
    }

    Ok(stream)
}

/// 兼容旧签名的直连原生 TLS 证书审计入口。
pub async fn audit_tls(
    pinned: &PinnedTarget,
    timeout: Duration,
    is_official: bool,
) -> (TlsAudit, Vec<Evidence>) {
    let (audit, evs, _warn) = audit_tls_with_proxy(
        &pinned.host,
        pinned.port,
        Some(pinned),
        None,
        timeout,
        is_official,
    )
    .await;
    (audit, evs)
}

/// 支持代理 `HTTP CONNECT` 隧道的原生 rustls TLS 证书审计入口：
/// - 启用 `--proxy` 时严禁绕过代理直连目标服务器（杜绝泄露本机真实出口 IP）；
/// - 合并 `v_err.or(handshake_err)`，彻底封堵 TLS 1.3 证书重放伪造 `verified = true`；
/// - 完整支持 IPv4 与 IPv6 SAN 解析。
pub async fn audit_tls_with_proxy(
    target_host: &str,
    target_port: u16,
    pinned: Option<&PinnedTarget>,
    proxy_url: Option<&str>,
    timeout: Duration,
    is_official: bool,
) -> (TlsAudit, Vec<Evidence>, Option<String>) {
    let base = match shared_tls_base() {
        Ok(b) => b,
        Err(msg) => return (empty_tls_audit(Some(msg)), Vec::new(), None),
    };

    let clean_host = target_host.trim_matches(['[', ']']).to_string();
    let server_name = match ServerName::try_from(clean_host.clone()) {
        Ok(sn) => sn,
        Err(e) => {
            return (
                empty_tls_audit(Some(format!("无效 SNI 主机名: {e}"))),
                Vec::new(),
                None,
            );
        }
    };

    // 代理模式下严格校验代理协议：仅允许走 HTTP CONNECT 隧道，绝不回退直连！
    let parsed_proxy = match proxy_url {
        Some(raw) => match Url::parse(raw) {
            Ok(u) if u.scheme() == "http" => Some(u),
            Ok(u) => {
                let note = format!(
                    "代理模式 ({}) 暂不支持直接建立 TLS 证书审计隧道，为防止泄露本机真实 IP 已安全跳过直连 TLS 审计。",
                    u.scheme()
                );
                return (empty_tls_audit(Some(note.clone())), Vec::new(), Some(note));
            }
            Err(e) => {
                let note =
                    format!("代理配置无效 ({e})，为防止绕过代理泄露本机 IP 已跳过直连 TLS 审计。");
                return (empty_tls_audit(Some(note.clone())), Vec::new(), Some(note));
            }
        },
        None => None,
    };

    if parsed_proxy.is_none() && pinned.is_none() {
        return (
            empty_tls_audit(Some(
                "缺少已解析的目标连接地址，已跳过 TLS 审计".to_string(),
            )),
            Vec::new(),
            None,
        );
    }

    let captured = Arc::new(Mutex::new(Vec::new()));
    let verify_err = Arc::new(Mutex::new(None));

    let verifier = Arc::new(CertCaptureVerifier {
        inner: Arc::clone(&base.webpki),
        captured: Arc::clone(&captured),
        verify_error: Arc::clone(&verify_err),
    });

    let config = match ClientConfig::builder_with_provider(Arc::clone(&base.provider))
        .with_safe_default_protocol_versions()
    {
        Ok(b) => b
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
        Err(e) => {
            return (
                empty_tls_audit(Some(format!("TLS 配置失败: {e}"))),
                Vec::new(),
                None,
            );
        }
    };

    let connector = TlsConnector::from(Arc::new(config));
    let pinned_addr = pinned.map(|p| p.addr);

    enum TlsAttemptError {
        TcpConnect(String),
        TlsHandshake(String),
    }

    let tcp_connected = Arc::new(AtomicBool::new(false));
    let tcp_connected_inner = Arc::clone(&tcp_connected);

    let handshake = tokio::time::timeout(timeout, async {
        let tcp = if let Some(ref p_url) = parsed_proxy {
            connect_via_http_proxy(p_url, &clean_host, target_port)
                .await
                .map_err(TlsAttemptError::TcpConnect)?
        } else {
            let addr = pinned_addr
                .ok_or_else(|| TlsAttemptError::TcpConnect("missing pinned addr".to_string()))?;
            TcpStream::connect(addr)
                .await
                .map_err(|e| TlsAttemptError::TcpConnect(format!("TCP 建连失败: {e}")))?
        };
        tcp_connected_inner.store(true, Ordering::Relaxed);
        let _tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| TlsAttemptError::TlsHandshake(e.to_string()))?;
        Ok::<(), TlsAttemptError>(())
    })
    .await;

    let (handshake_err, tcp_only_failure) = match handshake {
        Ok(Ok(())) => (None, false),
        Ok(Err(TlsAttemptError::TcpConnect(msg))) => (Some(msg), true),
        Ok(Err(TlsAttemptError::TlsHandshake(msg))) => (Some(msg), false),
        Err(_) => {
            if tcp_connected.load(Ordering::Relaxed) {
                (Some("TLS 握手超时".to_string()), false)
            } else {
                (Some("TCP 建连超时".to_string()), true)
            }
        }
    };

    let chain = captured.lock().map(|g| g.clone()).unwrap_or_default();
    let v_err = verify_err.lock().ok().and_then(|g| g.clone());

    if chain.is_empty() {
        let err_msg = v_err.clone().or(handshake_err);
        let mut evs = Vec::new();
        let mut warning = None;
        if let Some(ref msg) = err_msg {
            if parsed_proxy.is_some() {
                warning = Some(format!(
                    "通过代理建立 TLS 审计隧道失败（未回退直连以保护出口 IP）：{msg}"
                ));
            } else if !tcp_only_failure || v_err.is_some() {
                // 仅在 TCP 建连成功但 TLS 握手真正异常时加分；纯 TCP 拒连/超时只记 verify_error 而不加风险分，
                // 避免不可达的 `.top` 站点（10+16=26）从 Unreachable 误升为 Suspicious。
                evs.push(Evidence::new(
                    Category::Tls,
                    Severity::Medium,
                    16,
                    "HTTPS / TLS 握手异常",
                    format!("无法完成原生 TLS 证书链提取: {msg}"),
                    pinned_addr.map(|a| a.to_string()),
                ));
            }
        }
        return (empty_tls_audit(err_msg), evs, warning);
    }

    // P0-3 核心修复：合并证书链校验错误与握手/签名错误，彻底封堵 TLS 1.3 重放公开证书链伪造 verified=true！
    let effective_err = v_err.or(handshake_err);
    let (audit, evs) = parse_leaf_certificate(&chain, effective_err, is_official);
    (audit, evs, None)
}

pub(crate) fn parse_leaf_certificate(
    chain: &[Vec<u8>],
    verify_error: Option<String>,
    is_official: bool,
) -> (TlsAudit, Vec<Evidence>) {
    let mut evs = Vec::new();
    let parsed = match X509Certificate::from_der(&chain[0]) {
        Ok((_, cert)) => cert,
        Err(e) => {
            let mut audit = empty_tls_audit(Some(format!("X.509 证书解析失败: {e}")));
            audit.present = true;
            audit.chain_len = chain.len();
            return (audit, evs);
        }
    };

    let subject_cn = parsed
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(ToString::to_string)
        .or_else(|| Some(parsed.subject().to_string()));

    let issuer = parsed
        .issuer()
        .iter_organization()
        .next()
        .and_then(|o| o.as_str().ok())
        .map(ToString::to_string)
        .or_else(|| {
            parsed
                .issuer()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok())
                .map(ToString::to_string)
        });

    let mut san_list = Vec::new();
    if let Ok(Some(san_ext)) = parsed.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::DNSName(d) => san_list.push((*d).to_string()),
                GeneralName::IPAddress(bytes) if bytes.len() == 4 => {
                    san_list.push(format!(
                        "{}.{}.{}.{}",
                        bytes[0], bytes[1], bytes[2], bytes[3]
                    ));
                }
                GeneralName::IPAddress(bytes) if bytes.len() == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(bytes);
                    san_list.push(Ipv6Addr::from(octets).to_string());
                }
                _ => {}
            }
        }
    }

    let now = Utc::now();
    let nb_ts = parsed.validity().not_before.timestamp();
    let na_ts = parsed.validity().not_after.timestamp();

    let nb_dt = DateTime::from_timestamp(nb_ts, 0);
    let na_dt = DateTime::from_timestamp(na_ts, 0);

    let cert_age_days = nb_dt.map(|dt| (now - dt).num_days());
    let days_remaining = na_dt.map(|dt| (dt - now).num_days());
    let self_signed = parsed.subject() == parsed.issuer();
    let verified = verify_error.is_none();

    if let Some(ref verr) = verify_error {
        evs.push(Evidence::new(
            Category::Tls,
            Severity::High,
            28,
            if self_signed {
                "使用不受信任的自签名 TLS 证书"
            } else {
                "TLS 证书信任链或握手签名校验失败"
            },
            format!("原生 WebPKI/握手校验未通过: {verr}"),
            subject_cn.clone(),
        ));
    }

    if let Some(rem) = days_remaining {
        if rem < 0 {
            evs.push(Evidence::new(
                Category::Tls,
                Severity::High,
                25,
                "TLS 证书已过期",
                format!("证书已过期 {} 天，无法保证通信身份可信。", rem.abs()),
                na_dt.map(|d| d.to_rfc3339()),
            ));
        }
    }

    if !is_official {
        if let Some(age) = cert_age_days {
            let issuer_lower = issuer.as_deref().unwrap_or_default().to_ascii_lowercase();
            let is_auto_dv = issuer_lower.contains("let's encrypt")
                || issuer_lower.contains("zerossl")
                || issuer_lower.contains("google trust services");
            if (0..=7).contains(&age) && is_auto_dv {
                evs.push(Evidence::new(
                    Category::Tls,
                    Severity::Low,
                    8,
                    "极新签发的自动 DV 证书",
                    format!(
                        "证书由 {} 于 {} 天前新近签发，临时钓鱼站点常在上线前数小时自动申请免费证书。",
                        issuer.as_deref().unwrap_or("未知 CA"),
                        age
                    ),
                    nb_dt.map(|d| d.format("%Y-%m-%d").to_string()),
                ));
            }
        }
    }

    let audit = TlsAudit {
        present: true,
        verified,
        verify_error,
        subject_cn,
        issuer,
        san_list,
        not_before: nb_dt.map(|d| d.format("%Y-%m-%d").to_string()),
        not_after: na_dt.map(|d| d.format("%Y-%m-%d").to_string()),
        cert_age_days,
        days_remaining,
        self_signed,
        chain_len: chain.len(),
    };

    (audit, evs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_error_forces_verified_false_and_parses_ipv6_san() {
        let mut params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(std::net::IpAddr::V6(
                "2606:4700:4700::1111".parse().unwrap(),
            )));
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();

        let chain = vec![cert.der().as_ref().to_vec()];
        // 模拟 TLS 1.3 证书重放攻击：verify_server_cert 未报错，但后续签名/握手失败
        let v_err: Option<String> = None;
        let handshake_err: Option<String> = Some("invalid peer signature".to_string());
        let effective_err = v_err.or(handshake_err);

        let (audit, evs) = parse_leaf_certificate(&chain, effective_err, false);
        assert!(audit.present);
        assert!(!audit.verified, "handshake error must force verified=false");
        assert!(audit.san_list.iter().any(|s| s == "2606:4700:4700::1111"));
        assert!(evs.iter().any(|e| e.score >= 28));
    }

    #[tokio::test]
    async fn tcp_connection_refused_does_not_add_tls_risk_score() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);

        let pinned = PinnedTarget {
            host: "unreachable.example.top".to_string(),
            port: closed_addr.port(),
            addr: closed_addr,
            all_ips: vec![closed_addr.ip()],
        };
        let (audit, evs) = audit_tls(&pinned, Duration::from_secs(2), false).await;
        assert!(!audit.present);
        assert!(audit.verify_error.is_some());
        assert!(
            evs.is_empty(),
            "TCP connect failure must not add +16 TLS risk score: {evs:?}"
        );
    }
}
