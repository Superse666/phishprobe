use crate::net::ssrf::{check_ip_allowed, precheck_url_ssrf, validate_hostname, SsrfError};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::Semaphore;
use url::Url;

/// 全局阻塞 DNS 并发槽位上限，防止恶意黑洞 DNS 在批量扫描时耗尽 Tokio `max_blocking_threads`。
const MAX_CONCURRENT_DNS_LOOKUPS: usize = 32;

/// 默认单次 DNS 解析超时上限。
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);

fn dns_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_LOOKUPS)))
}

#[derive(Debug, Clone)]
pub struct PinnedTarget {
    pub host: String,
    pub port: u16,
    pub addr: SocketAddr,
    pub all_ips: Vec<IpAddr>,
}

/// 带显式超时与并发信号量保护的底层主机解析与全记录 SSRF 网段校验。
pub async fn resolve_host_checked(
    host: &str,
    port: u16,
    allow_private: bool,
    timeout: Duration,
) -> Result<PinnedTarget, SsrfError> {
    let host_owned = host.trim_matches(['[', ']']).to_string();
    if host_owned.is_empty() {
        return Err(SsrfError::MissingHost);
    }

    if let Ok(ip) = host_owned.parse::<IpAddr>() {
        check_ip_allowed(ip, allow_private)?;
        return Ok(PinnedTarget {
            host: host_owned,
            port,
            addr: SocketAddr::new(ip, port),
            all_ips: vec![ip],
        });
    }

    validate_hostname(&host_owned, allow_private)?;

    let effective_timeout = timeout.clamp(Duration::from_millis(200), Duration::from_secs(30));
    let deadline = tokio::time::Instant::now() + effective_timeout;

    let _permit = tokio::time::timeout_at(deadline, dns_semaphore().acquire())
        .await
        .map_err(|_| SsrfError::DnsResolutionFailed {
            host: host_owned.clone(),
            detail: format!(
                "等待 DNS 解析并发槽位超时 (>{}ms)",
                effective_timeout.as_millis()
            ),
        })?
        .map_err(|_| SsrfError::DnsResolutionFailed {
            host: host_owned.clone(),
            detail: "DNS 信号量已关闭".to_string(),
        })?;

    let lookup_res = tokio::time::timeout_at(
        deadline,
        tokio::net::lookup_host((host_owned.as_str(), port)),
    )
    .await
    .map_err(|_| SsrfError::DnsResolutionFailed {
        host: host_owned.clone(),
        detail: format!("DNS 解析超时 (>{}ms)", effective_timeout.as_millis()),
    })?;

    let addrs: Vec<SocketAddr> = lookup_res
        .map_err(|e| SsrfError::DnsResolutionFailed {
            host: host_owned.clone(),
            detail: e.to_string(),
        })?
        .collect();

    if addrs.is_empty() {
        return Err(SsrfError::DnsResolutionFailed {
            host: host_owned,
            detail: "DNS 未返回任何 A/AAAA 记录".to_string(),
        });
    }

    let mut all_ips = Vec::with_capacity(addrs.len());
    for sa in &addrs {
        let ip = sa.ip();
        // 严格全记录策略：只要任意一条解析记录命中受限网段，整体拒绝
        check_ip_allowed(ip, allow_private)?;
        if !all_ips.contains(&ip) {
            all_ips.push(ip);
        }
    }

    // 优先选用 IPv4 地址建立直连，提高国内网络可达性；若无 IPv4 则使用首个 IPv6
    let chosen_ip = all_ips
        .iter()
        .copied()
        .find(IpAddr::is_ipv4)
        .unwrap_or(all_ips[0]);

    Ok(PinnedTarget {
        host: host_owned,
        port,
        addr: SocketAddr::new(chosen_ip, port),
        all_ips,
    })
}

/// 自主解析目标 URL 域名并校验所有返回 IP，锁定单一公网 SocketAddr（抗 DNS Rebinding），带超时与并发上限保护。
pub async fn resolve_and_pin_with_timeout(
    url: &Url,
    allow_private: bool,
    timeout: Duration,
) -> Result<PinnedTarget, SsrfError> {
    precheck_url_ssrf(url, allow_private)?;

    let port = url
        .port_or_known_default()
        .ok_or_else(|| SsrfError::DisallowedScheme(url.scheme().to_string()))?;

    let host_owned = url
        .host_str()
        .ok_or(SsrfError::MissingHost)?
        .trim_matches(['[', ']'])
        .to_string();

    resolve_host_checked(&host_owned, port, allow_private, timeout).await
}

/// 兼容旧签名的默认 5s 超时入口。
pub async fn resolve_and_pin(url: &Url, allow_private: bool) -> Result<PinnedTarget, SsrfError> {
    resolve_and_pin_with_timeout(url, allow_private, DEFAULT_DNS_TIMEOUT).await
}
