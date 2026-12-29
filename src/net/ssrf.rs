use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SsrfError {
    #[error("不支持的协议 `{0}`，仅允许 http/https")]
    DisallowedScheme(String),
    #[error("URL 缺少有效主机名")]
    MissingHost,
    #[error("目标主机 `{0}` 属于本地/内网单标签/保留或云元数据域名，已被抗 SSRF 策略拦截")]
    BlockedHostname(String),
    #[error("目标地址 `{ip}` 命中受限网段 `{reason}`，已被抗 SSRF 策略拦截")]
    BlockedIp { ip: String, reason: String },
    #[error("DNS 解析失败 ({host}): {detail}")]
    DnsResolutionFailed { host: String, detail: String },
}

const BLOCKED_V4_SPECS: &[(&str, &str)] = &[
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
    ("192.88.99.0/24", "RFC7526 6to4 中继任意播保留段"),
    ("192.168.0.0/16", "RFC1918 私有内网 (192.168/16)"),
    ("198.18.0.0/15", "RFC2544 基准测试专用网段"),
    ("198.51.100.0/24", "RFC5737 TEST-NET-2 文档地址"),
    ("203.0.113.0/24", "RFC5737 TEST-NET-3 文档地址"),
    ("224.0.0.0/4", "组播地址 (Multicast)"),
    ("240.0.0.0/4", "保留地址与受限广播 (240/4)"),
];

/// IPv6 全局单播空间 `2000::/3` 内部需要额外剔除的全部 IANA RFC 6890 / 9637 保留与过渡段。
const BLOCKED_V6_GLOBAL_EXCEPTIONS: &[(&str, &str)] = &[
    ("2001::/32", "RFC4380 Teredo 隧道前缀"),
    ("2001:1::1/128", "RFC7723 端口控制协议任意播保留地址"),
    ("2001:1::2/128", "RFC8155 穿透中继任意播保留地址"),
    ("2001:2::/48", "RFC5180 BMWG 基准测试前缀"),
    ("2001:3::/32", "RFC7450 AMT 保留前缀"),
    ("2001:4:112::/48", "RFC7535 AS112-v6 保留前缀"),
    ("2001:10::/28", "RFC4843 ORCHID 保留前缀"),
    ("2001:20::/28", "RFC7343 ORCHIDv2 保留前缀"),
    ("2001:30::/28", "RFC9374 Drone Remote ID 保留前缀"),
    ("2001:db8::/32", "RFC3849 文档专用前缀"),
    ("2002::/16", "RFC3056 6to4 隧道过渡前缀"),
    ("3fff::/20", "RFC9637 IPv6 文档专用前缀"),
];

/// 非 `2000::/3` 空间的常见明确说明表（用于返回更具可读性的拦截原因）。
const NAMED_NON_GLOBAL_V6_SPECS: &[(&str, &str)] = &[
    ("::/128", "IPv6 未指定地址"),
    ("::1/128", "IPv6 本地回环地址"),
    ("64:ff9b:1::/48", "RFC8215 本地使用 NAT64 前缀"),
    ("100::/64", "RFC6666 丢弃前缀"),
    ("5f00::/16", "RFC9602 SRv6 段路由保留前缀"),
    ("fc00::/7", "RFC4193 IPv6 唯一本地地址 (ULA)"),
    ("fe80::/10", "RFC4291 IPv6 链路本地地址"),
    ("fec0::/10", "RFC3879 已废弃站点本地地址 (Site-Local)"),
    ("ff00::/8", "IPv6 组播地址"),
];

fn blocked_v4_nets() -> &'static [(Ipv4Net, &'static str)] {
    static NETS: OnceLock<Vec<(Ipv4Net, &'static str)>> = OnceLock::new();
    NETS.get_or_init(|| {
        BLOCKED_V4_SPECS
            .iter()
            .filter_map(|&(cidr, reason)| cidr.parse::<Ipv4Net>().ok().map(|n| (n, reason)))
            .collect()
    })
}

fn blocked_v6_global_exception_nets() -> &'static [(Ipv6Net, &'static str)] {
    static NETS: OnceLock<Vec<(Ipv6Net, &'static str)>> = OnceLock::new();
    NETS.get_or_init(|| {
        BLOCKED_V6_GLOBAL_EXCEPTIONS
            .iter()
            .filter_map(|&(cidr, reason)| cidr.parse::<Ipv6Net>().ok().map(|n| (n, reason)))
            .collect()
    })
}

fn named_non_global_v6_nets() -> &'static [(Ipv6Net, &'static str)] {
    static NETS: OnceLock<Vec<(Ipv6Net, &'static str)>> = OnceLock::new();
    NETS.get_or_init(|| {
        NAMED_NON_GLOBAL_V6_SPECS
            .iter()
            .filter_map(|&(cidr, reason)| cidr.parse::<Ipv6Net>().ok().map(|n| (n, reason)))
            .collect()
    })
}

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
    // 单标签主机名（如 `localhost`、`redis`、`metadata`、`intranet`）在默认公网安全策略下直接拦截，
    // 避免离线静态预检遗漏无后缀内网服务名。
    if !lower.contains('.') {
        return Err(SsrfError::BlockedHostname(host.to_string()));
    }
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".localdomain")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".lan")
        || lower.ends_with(".corp")
        || lower == "metadata.google.internal"
        || lower == "metadata.goog"
        || lower == "metadata.azure.com"
        || lower == "instance-data"
    {
        return Err(SsrfError::BlockedHostname(host.to_string()));
    }
    Ok(())
}

/// 严格校验用于 RDAP 查询路径拼接的根域名，防止路径穿越或参数注入。
pub fn is_safe_rdap_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return false;
    }
    domain
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// 剥离 URL 中可能嵌入的 userinfo (username/password)，防止外发或跨跳重定向泄露凭据。
pub fn strip_url_credentials(url: &Url) -> Url {
    let mut sanitized = url.clone();
    if !sanitized.username().is_empty() {
        let _ = sanitized.set_username("");
    }
    if sanitized.password().is_some() {
        let _ = sanitized.set_password(None);
    }
    sanitized
}

pub fn check_ipv4_allowed(ip: Ipv4Addr, allow_private: bool) -> Result<(), SsrfError> {
    if allow_private {
        return Ok(());
    }
    for &(net, reason) in blocked_v4_nets() {
        if net.contains(&ip) {
            return Err(SsrfError::BlockedIp {
                ip: ip.to_string(),
                reason: reason.to_string(),
            });
        }
    }
    Ok(())
}

/// 白名单式 IPv6 抗 SSRF 校验：
/// 1. 显式解包并拦截 IPv4-mapped (`::ffff:0:0/96`)、RFC 2765 IPv4-translated (`::ffff:0:0:0/96`)、
///    IPv4-compatible (`::/96`)、ISATAP (`*::5efe:a.b.c.d`) 与 6to4 (`2002::/16`)；
/// 2. 仅放行显式解包校验通过的公网 Well-Known NAT64 (`64:ff9b::/96`)；
/// 3. 其余地址强制要求位于全局单播空间 `2000::/3`，并剔除全部 IANA 保留/文档/隧道前缀。
pub fn check_ipv6_allowed(ip: Ipv6Addr, allow_private: bool) -> Result<(), SsrfError> {
    if allow_private {
        return Ok(());
    }

    let segs = ip.segments();

    // 1. 解包 IPv4-mapped IPv6 (::ffff:a.b.c.d)
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        if check_ipv4_allowed(mapped_v4, false).is_err() {
            return Err(SsrfError::BlockedIp {
                ip: ip.to_string(),
                reason: format!("IPv4-mapped IPv6 映射至受限地址 ({mapped_v4})"),
            });
        }
        return Err(SsrfError::BlockedIp {
            ip: ip.to_string(),
            reason: "IPv4-mapped IPv6 (::ffff:0:0/96) 非公网全局单播地址".to_string(),
        });
    }

    // 2. 解包 RFC 2765 IPv4-translated IPv6 (::ffff:0:0:0/96, 例如 ::ffff:0:127.0.0.1)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        let reason = if check_ipv4_allowed(embedded, false).is_err() {
            format!("RFC2765 IPv4-translated (::ffff:0:0:0/96) 嵌入受限 IPv4 地址 ({embedded})")
        } else {
            format!("RFC2765 IPv4-translated (::ffff:0:0:0/96) 过渡前缀 ({embedded})")
        };
        return Err(SsrfError::BlockedIp {
            ip: ip.to_string(),
            reason,
        });
    }

    // 3. 解包已废弃的 IPv4-compatible IPv6 (::a.b.c.d)
    if let Some(compat_v4) = ip.to_ipv4() {
        if !ip.is_unspecified() && !ip.is_loopback() {
            let reason = if check_ipv4_allowed(compat_v4, false).is_err() {
                format!("IPv4-compatible IPv6 映射至受限地址 ({compat_v4})")
            } else {
                "已废弃的 IPv4-compatible IPv6 前缀 (::/96)".to_string()
            };
            return Err(SsrfError::BlockedIp {
                ip: ip.to_string(),
                reason,
            });
        }
    }

    // 4. 解包 RFC 5214 ISATAP 隧道地址（接口 ID 含 0000:5efe / 0200:5efe 等，U/G 位清除后 segs[4]==0 && segs[5]==0x5efe）
    if (segs[4] & 0xfcff) == 0 && segs[5] == 0x5efe {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        let reason = if check_ipv4_allowed(embedded, false).is_err() {
            format!("RFC5214 ISATAP 隧道嵌入受限 IPv4 地址 ({embedded})")
        } else {
            format!("RFC5214 ISATAP 隧道地址已被拦截 ({embedded})")
        };
        return Err(SsrfError::BlockedIp {
            ip: ip.to_string(),
            reason,
        });
    }

    // 5. 唯一白名单过渡前缀：RFC 6052 Well-Known NAT64 (64:ff9b::/96)，仅在内嵌 IPv4 为合法公网时放行
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return check_ipv4_allowed(embedded, false).map_err(|_| SsrfError::BlockedIp {
            ip: ip.to_string(),
            reason: format!("NAT64 (64:ff9b::/96) 嵌入受限 IPv4 地址 ({embedded})"),
        });
    }

    // 6. 其余全部地址强制要求属于全局单播空间 `2000::/3`
    if (segs[0] & 0xe000) != 0x2000 {
        for &(net, reason) in named_non_global_v6_nets() {
            if net.contains(&ip) {
                return Err(SsrfError::BlockedIp {
                    ip: ip.to_string(),
                    reason: reason.to_string(),
                });
            }
        }
        return Err(SsrfError::BlockedIp {
            ip: ip.to_string(),
            reason: "非 IPv6 全局单播空间 (2000::/3) 保留地址".to_string(),
        });
    }

    // 7. 解包 RFC3056 6to4 (2002::/16)，优先报告嵌入受限 IPv4，并由下方列表整段拦截
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        );
        if check_ipv4_allowed(embedded, false).is_err() {
            return Err(SsrfError::BlockedIp {
                ip: ip.to_string(),
                reason: format!("6to4 (2002::/16) 嵌入受限 IPv4 地址 ({embedded})"),
            });
        }
    }

    // 8. 剔除 `2000::/3` 内的全部 IANA 保留/文档/隧道段
    for &(net, reason) in blocked_v6_global_exception_nets() {
        if net.contains(&ip) {
            return Err(SsrfError::BlockedIp {
                ip: ip.to_string(),
                reason: reason.to_string(),
            });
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

/// 离线静态预检：检查 URL 协议、保留/单标签主机名或显式 IP 字面量是否触发 SSRF 拦截。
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
    fn blocks_private_metadata_ipv6_tunnels_and_single_label_hosts() {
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
            // RFC 2765 IPv4-translated (::ffff:0:0:0/96)
            "http://[::ffff:0:127.0.0.1]/",
            "http://[::ffff:0:169.254.169.254]/",
            // ISATAP (RFC 5214) 含全局前缀与链路前缀
            "http://[2606:4700::5efe:127.0.0.1]/",
            "http://[2606:4700::200:5efe:169.254.169.254]/",
            "http://[fe80::5efe:10.0.0.1]/",
            // 新 IANA 保留前缀
            "http://[3fff::1]/",
            "http://[2001:2::1]/",
            "http://[5f00::1]/",
            "http://[4000::1]/",
            "http://[64:ff9b::127.0.0.1]/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[64:ff9b:1::1]/",
            "http://[2002:7f00:0001::]/",
            "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://[fec0::1]/",
            "http://localhost/secret",
            "http://redis:6379/",
            "http://metadata/computeMetadata/v1/",
            "http://metadata.google.internal/",
            "http://metadata.goog/",
            "http://router.home.arpa/",
        ] {
            let u = Url::parse(raw).unwrap();
            assert!(
                precheck_url_ssrf(&u, false).is_err(),
                "expected SSRF block for {raw}"
            );
        }
    }

    #[test]
    fn allows_public_ips_nat64_public_and_domains() {
        for raw in [
            "https://1.1.1.1/",
            "https://8.8.8.8/",
            "https://www.ncepu.edu.cn/",
            "https://[2606:4700:4700::1111]/",
            "https://[64:ff9b::1.1.1.1]/",
        ] {
            let u = Url::parse(raw).unwrap();
            assert!(
                precheck_url_ssrf(&u, false).is_ok(),
                "expected allow for {raw}"
            );
        }
    }

    #[test]
    fn strips_credentials_and_validates_rdap_domain() {
        let u = Url::parse("https://alice:secret@example.com/path?a=1").unwrap();
        let clean = strip_url_credentials(&u);
        assert_eq!(clean.username(), "");
        assert_eq!(clean.password(), None);
        assert_eq!(clean.as_str(), "https://example.com/path?a=1");

        assert!(is_safe_rdap_domain("example.com"));
        assert!(is_safe_rdap_domain("ncepu.edu.cn"));
        assert!(!is_safe_rdap_domain("../etc/passwd"));
        assert!(!is_safe_rdap_domain("example.com?foo=1"));
        assert!(!is_safe_rdap_domain("localhost"));
    }
}
