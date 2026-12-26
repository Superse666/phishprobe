use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;
use url::Url;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SsrfError {
    #[error("不支持的协议 `{0}`，仅允许 http/https")]
    DisallowedScheme(String),
    #[error("URL 缺少有效主机名")]
    MissingHost,
    #[error("目标主机 `{0}` 属于本地/保留域名，已被抗 SSRF 策略拦截")]
    BlockedHostname(String),
    #[error("目标地址 `{ip}` 命中受限网段 `{reason}`，已被抗 SSRF 策略拦截")]
    BlockedIp { ip: String, reason: String },
    #[error("DNS 解析失败 ({host}): {detail}")]
    DnsResolutionFailed { host: String, detail: String },
}

const BLOCKED_V4_CIDRS: &[(&str, &str)] = &[
    ("0.0.0.0/8", "RFC1122 未指定/当前网络"),
    ("10.0.0.0/8", "RFC1918 私有内网 (10/8)"),
    ("100.64.0.0/10", "RFC6598 运营商级 NAT (CGNAT)"),
    ("127.0.0.0/8", "RFC1122 本地回环地址 (Loopback)"),
    (
        "169.254.0.0/16",
        "RFC3927 链路本地 / 云元数据地址 (169.254.169.254)",
    ),
    ("172.16.0.0/12", "RFC1918 私有内网 (172.16/12)"),
    ("192.0.0.0/24", "RFC6890 IETF 协议保留段"),
    ("192.0.2.0/24", "RFC5737 TEST-NET-1 文档地址"),
    ("192.168.0.0/16", "RFC1918 私有内网 (192.168/16)"),
    ("198.18.0.0/15", "RFC2544 基准测试专用网段"),
    ("198.51.100.0/24", "RFC5737 TEST-NET-2 文档地址"),
    ("203.0.113.0/24", "RFC5737 TEST-NET-3 文档地址"),
    ("224.0.0.0/4", "组播地址 (Multicast)"),
    ("240.0.0.0/4", "保留地址与受限广播 (240/4)"),
];

const BLOCKED_V6_CIDRS: &[(&str, &str)] = &[
    ("::/128", "IPv6 未指定地址"),
    ("::1/128", "IPv6 本地回环地址"),
    ("100::/64", "RFC6666 丢弃前缀"),
    ("2001:db8::/32", "RFC3849 文档专用前缀"),
    ("fc00::/7", "RFC4193 IPv6 唯一本地地址 (ULA)"),
    ("fe80::/10", "RFC4291 IPv6 链路本地地址"),
    ("ff00::/8", "IPv6 组播地址"),
];

pub fn validate_scheme(url: &Url) -> Result<(), SsrfError> {
    match url.scheme() {
        "http" | "https" => Ok(()),
        other => Err(SsrfError::DisallowedScheme(other.to_string())),
    }
}

pub fn validate_hostname(host: &str, allow_private: bool) -> Result<(), SsrfError> {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return Err(SsrfError::MissingHost);
    }
    if allow_private {
        return Ok(());
    }
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".localdomain")
        || lower.ends_with(".internal")
        || lower == "metadata.google.internal"
        || lower == "instance-data"
    {
        return Err(SsrfError::BlockedHostname(host.to_string()));
    }
    Ok(())
}

pub fn check_ipv4_allowed(ip: Ipv4Addr, allow_private: bool) -> Result<(), SsrfError> {
    if allow_private {
        return Ok(());
    }
    for (cidr, reason) in BLOCKED_V4_CIDRS {
        if let Ok(net) = cidr.parse::<Ipv4Net>() {
            if net.contains(&ip) {
                return Err(SsrfError::BlockedIp {
                    ip: ip.to_string(),
                    reason: (*reason).to_string(),
                });
            }
        }
    }
    Ok(())
}

pub fn check_ipv6_allowed(ip: Ipv6Addr, allow_private: bool) -> Result<(), SsrfError> {
    if allow_private {
        return Ok(());
    }

    // 关键防绕过：解包 IPv4-mapped IPv6 (::ffff:127.0.0.1 等) 并复检 IPv4 规则
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return check_ipv4_allowed(mapped_v4, false).map_err(|_| SsrfError::BlockedIp {
            ip: ip.to_string(),
            reason: format!("IPv4-mapped IPv6 映射至受限地址 ({mapped_v4})"),
        });
    }

    // 检查已废弃的 IPv4-compatible IPv6 (::a.b.c.d)，同样避免绕过
    if let Some(compat_v4) = ip.to_ipv4() {
        if !ip.is_unspecified() && !ip.is_loopback() {
            return check_ipv4_allowed(compat_v4, false).map_err(|_| SsrfError::BlockedIp {
                ip: ip.to_string(),
                reason: format!("IPv4-compatible IPv6 映射至受限地址 ({compat_v4})"),
            });
        }
    }

    for (cidr, reason) in BLOCKED_V6_CIDRS {
        if let Ok(net) = cidr.parse::<Ipv6Net>() {
            if net.contains(&ip) {
                return Err(SsrfError::BlockedIp {
                    ip: ip.to_string(),
                    reason: (*reason).to_string(),
                });
            }
        }
    }
    Ok(())
}

pub fn check_ip_allowed(ip: IpAddr, allow_private: bool) -> Result<(), SsrfError> {
    match ip {
        IpAddr::V4(v4) => check_ipv4_allowed(v4, allow_private),
        IpAddr::V6(v6) => check_ipv6_allowed(v6, allow_private),
    }
}

/// 离线静态预检：检查 URL 协议、保留主机名或显式 IP 字面量是否触发 SSRF 拦截。
pub fn precheck_url_ssrf(url: &Url, allow_private: bool) -> Result<(), SsrfError> {
    validate_scheme(url)?;
    let host = url.host().ok_or(SsrfError::MissingHost)?;
    match host {
        url::Host::Ipv4(v4) => check_ipv4_allowed(v4, allow_private),
        url::Host::Ipv6(v6) => check_ipv6_allowed(v6, allow_private),
        url::Host::Domain(dom) => validate_hostname(dom, allow_private),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_dangerous_schemes() {
        for raw in [
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "ftp://example.com/a.zip",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
        ] {
            let u = Url::parse(raw).unwrap();
            assert!(
                matches!(
                    precheck_url_ssrf(&u, false),
                    Err(SsrfError::DisallowedScheme(_))
                ),
                "expected scheme block for {raw}"
            );
        }
    }

    #[test]
    fn blocks_private_and_metadata_ips() {
        for raw in [
            "http://127.0.0.1:8080/admin",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://10.0.0.1/internal",
            "http://172.16.5.4/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/",
            "http://0.0.0.0/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://localhost/secret",
            "http://metadata.google.internal/",
        ] {
            let u = Url::parse(raw).unwrap();
            assert!(
                precheck_url_ssrf(&u, false).is_err(),
                "expected SSRF block for {raw}"
            );
        }
    }

    #[test]
    fn allows_public_ips_and_domains() {
        for raw in [
            "https://1.1.1.1/",
            "https://8.8.8.8/",
            "https://www.ncepu.edu.cn/",
            "https://[2606:4700:4700::1111]/",
        ] {
            let u = Url::parse(raw).unwrap();
            assert!(
                precheck_url_ssrf(&u, false).is_ok(),
                "expected allow for {raw}"
            );
        }
    }
}
