use crate::models::{Category, Evidence, Severity, TlsAudit};
use crate::net::resolver::PinnedTarget;
use chrono::{DateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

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
                // 审计模式记录真实错误并放行握手以获取完整证书元数据，严禁将其标记为 verified=true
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

/// 使用已通过 SSRF 校验并 Pin 的 SocketAddr 建立原生 rustls 握手并深度审计 X.509 证书链。
pub async fn audit_tls(
    pinned: &PinnedTarget,
    timeout: Duration,
    is_official: bool,
) -> (TlsAudit, Vec<Evidence>) {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    #[allow(deprecated)] // Windows GNU 零 CMake 依赖下优先使用 ring 提供商
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let webpki =
        match WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
            .build()
        {
            Ok(v) => v,
            Err(e) => {
                return (
                    TlsAudit {
                        present: false,
                        verified: false,
                        verify_error: Some(format!("WebPKI 初始化失败: {e}")),
                        subject_cn: None,
                        issuer: None,
                        san_list: Vec::new(),
                        not_before: None,
                        not_after: None,
                        cert_age_days: None,
                        days_remaining: None,
                        self_signed: false,
                        chain_len: 0,
                    },
                    Vec::new(),
                );
            }
        };

    let captured = Arc::new(Mutex::new(Vec::new()));
    let verify_err = Arc::new(Mutex::new(None));

    let verifier = Arc::new(CertCaptureVerifier {
        inner: webpki,
        captured: captured.clone(),
        verify_error: verify_err.clone(),
    });

    let config =
        match ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions() {
            Ok(b) => b
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth(),
            Err(e) => {
                return (
                    TlsAudit {
                        present: false,
                        verified: false,
                        verify_error: Some(format!("TLS 配置失败: {e}")),
                        subject_cn: None,
                        issuer: None,
                        san_list: Vec::new(),
                        not_before: None,
                        not_after: None,
                        cert_age_days: None,
                        days_remaining: None,
                        self_signed: false,
                        chain_len: 0,
                    },
                    Vec::new(),
                );
            }
        };

    let server_name = match ServerName::try_from(pinned.host.clone()) {
        Ok(sn) => sn,
        Err(e) => {
            return (
                TlsAudit {
                    present: false,
                    verified: false,
                    verify_error: Some(format!("无效 SNI 主机名: {e}")),
                    subject_cn: None,
                    issuer: None,
                    san_list: Vec::new(),
                    not_before: None,
                    not_after: None,
                    cert_age_days: None,
                    days_remaining: None,
                    self_signed: false,
                    chain_len: 0,
                },
                Vec::new(),
            );
        }
    };

    let connector = TlsConnector::from(Arc::new(config));
    let handshake = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(pinned.addr).await?;
        let _tls = connector.connect(server_name, tcp).await?;
        Ok::<(), anyhow::Error>(())
    })
    .await;

    let handshake_err = match handshake {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => Some("TLS 握手超时".to_string()),
    };

    let chain = captured.lock().map(|g| g.clone()).unwrap_or_default();
    let v_err = verify_err.lock().ok().and_then(|g| g.clone());

    if chain.is_empty() {
        let err_msg = v_err.or(handshake_err);
        let mut evs = Vec::new();
        if let Some(ref msg) = err_msg {
            evs.push(Evidence::new(
                Category::Tls,
                Severity::Medium,
                16,
                "HTTPS / TLS 握手异常",
                format!("无法完成原生 TLS 证书链提取: {msg}"),
                Some(pinned.addr.to_string()),
            ));
        }
        return (
            TlsAudit {
                present: false,
                verified: false,
                verify_error: err_msg,
                subject_cn: None,
                issuer: None,
                san_list: Vec::new(),
                not_before: None,
                not_after: None,
                cert_age_days: None,
                days_remaining: None,
                self_signed: false,
                chain_len: 0,
            },
            evs,
        );
    }

    parse_leaf_certificate(&chain, v_err, is_official)
}

fn parse_leaf_certificate(
    chain: &[Vec<u8>],
    verify_error: Option<String>,
    is_official: bool,
) -> (TlsAudit, Vec<Evidence>) {
    let mut evs = Vec::new();
    let parsed = match X509Certificate::from_der(&chain[0]) {
        Ok((_, cert)) => cert,
        Err(e) => {
            return (
                TlsAudit {
                    present: true,
                    verified: false,
                    verify_error: Some(format!("X.509 证书解析失败: {e}")),
                    subject_cn: None,
                    issuer: None,
                    san_list: Vec::new(),
                    not_before: None,
                    not_after: None,
                    cert_age_days: None,
                    days_remaining: None,
                    self_signed: false,
                    chain_len: chain.len(),
                },
                evs,
            );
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
                "TLS 证书信任链或主机名校验失败"
            },
            format!("原生 WebPKI 校验未通过: {verr}"),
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

    // 非官方域名的极新免费 DV 证书作为弱辅助信号（避免单凭 Let's Encrypt 误伤正规站）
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
