use crate::net::ssrf::{check_ip_allowed, precheck_url_ssrf, SsrfError};
use std::net::{IpAddr, SocketAddr};
use url::Url;

#[derive(Debug, Clone)]
pub struct PinnedTarget {
    pub host: String,
    pub port: u16,
    pub addr: SocketAddr,
    pub all_ips: Vec<IpAddr>,
}

/// 自主解析目标域名并校验所有返回 IP，锁定单一公网 SocketAddr（抗 DNS Rebinding）。
pub async fn resolve_and_pin(url: &Url, allow_private: bool) -> Result<PinnedTarget, SsrfError> {
    precheck_url_ssrf(url, allow_private)?;

    let port = url
        .port_or_known_default()
        .ok_or_else(|| SsrfError::DisallowedScheme(url.scheme().to_string()))?;

    let host_owned = url
        .host_str()
        .ok_or(SsrfError::MissingHost)?
        .trim_matches(['[', ']'])
        .to_string();

    if let Ok(ip) = host_owned.parse::<IpAddr>() {
        check_ip_allowed(ip, allow_private)?;
        return Ok(PinnedTarget {
            host: host_owned,
            port,
            addr: SocketAddr::new(ip, port),
            all_ips: vec![ip],
        });
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host_owned.as_str(), port))
        .await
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
