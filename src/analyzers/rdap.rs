use crate::models::{Category, Evidence, RdapAudit, Severity};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::time::Duration;

fn rdap_endpoint_for_domain(domain: &str) -> String {
    let tld = domain.rsplit('.').next().unwrap_or_default();
    match tld {
        "com" => format!("https://rdap.verisign.com/com/v1/domain/{domain}"),
        "net" => format!("https://rdap.verisign.com/net/v1/domain/{domain}"),
        "org" => format!("https://rdap.publicinterestregistry.org/rdap/domain/{domain}"),
        "cn" => format!("https://rdap.cnnic.cn/domain/{domain}"),
        "top" => format!("https://rdap.zdnsgtld.com/top/domain/{domain}"),
        "xyz" => format!("https://rdap.centralnic.com/xyz/domain/{domain}"),
        "icu" => format!("https://rdap.centralnic.com/icu/domain/{domain}"),
        "vip" => format!("https://rdap.nic.vip/domain/{domain}"),
        "cc" => format!("https://tld-rdap.verisign.com/cc/v1/domain/{domain}"),
        "io" => format!("https://rdap.nic.io/domain/{domain}"),
        "dev" | "app" => format!("https://pubapi.registry.google/rdap/domain/{domain}"),
        _ => format!("https://rdap.org/domain/{domain}"),
    }
}

fn extract_registrar(json: &Value) -> Option<String> {
    let entities = json.get("entities")?.as_array()?;
    for ent in entities {
        let is_registrar = ent
            .get("roles")
            .and_then(|r| r.as_array())
            .is_some_and(|roles| roles.iter().any(|r| r.as_str() == Some("registrar")));
        if !is_registrar {
            continue;
        }
        if let Some(vcard) = ent.get("vcardArray").and_then(|v| v.as_array()) {
            if let Some(props) = vcard.get(1).and_then(|p| p.as_array()) {
                for prop in props {
                    if prop.get(0).and_then(|x| x.as_str()) == Some("fn") {
                        if let Some(name) = prop.get(3).and_then(|x| x.as_str()) {
                            return Some(name.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_registration_date(json: &Value) -> Option<DateTime<Utc>> {
    let events = json.get("events")?.as_array()?;
    for ev in events {
        let action = ev.get("eventAction").and_then(|a| a.as_str())?;
        if action.eq_ignore_ascii_case("registration") {
            if let Some(date_str) = ev.get("eventDate").and_then(|d| d.as_str()) {
                if let Ok(dt) = DateTime::parse_from_rfc3339(date_str) {
                    return Some(dt.with_timezone(&Utc));
                }
            }
        }
    }
    None
}

/// 通过标准 RDAP 协议查询域名注册时长（短超时、失败优雅降级，不阻塞整体扫描）。
pub async fn audit_rdap(
    effective_domain: &str,
    timeout: Duration,
    proxy_url: Option<&str>,
    is_official: bool,
) -> (RdapAudit, Vec<Evidence>) {
    let endpoint = rdap_endpoint_for_domain(effective_domain);
    let mut builder = reqwest::Client::builder()
        .timeout(timeout.min(Duration::from_secs(4)))
        .connect_timeout(Duration::from_secs(3));

    if let Some(p) = proxy_url {
        if let Ok(proxy) = reqwest::Proxy::all(p) {
            builder = builder.proxy(proxy);
        }
    } else {
        builder = builder.no_proxy();
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return (
                RdapAudit {
                    queried: false,
                    domain: Some(effective_domain.to_string()),
                    registrar: None,
                    registered_at: None,
                    domain_age_days: None,
                    rdap_source: Some(endpoint),
                    error: Some(e.to_string()),
                },
                Vec::new(),
            );
        }
    };

    let resp = match client
        .get(&endpoint)
        .header("Accept", "application/rdap+json, application/json")
        .header("User-Agent", "phishprobe/0.1")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            return (
                RdapAudit {
                    queried: true,
                    domain: Some(effective_domain.to_string()),
                    registrar: None,
                    registered_at: None,
                    domain_age_days: None,
                    rdap_source: Some(endpoint),
                    error: Some(format!("RDAP 返回 HTTP {}", r.status().as_u16())),
                },
                Vec::new(),
            );
        }
        Err(e) => {
            return (
                RdapAudit {
                    queried: true,
                    domain: Some(effective_domain.to_string()),
                    registrar: None,
                    registered_at: None,
                    domain_age_days: None,
                    rdap_source: Some(endpoint),
                    error: Some(format!("RDAP 查询超时或不可达: {e}")),
                },
                Vec::new(),
            );
        }
    };

    let json: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => {
            return (
                RdapAudit {
                    queried: true,
                    domain: Some(effective_domain.to_string()),
                    registrar: None,
                    registered_at: None,
                    domain_age_days: None,
                    rdap_source: Some(endpoint),
                    error: Some(format!("RDAP JSON 解析失败: {e}")),
                },
                Vec::new(),
            );
        }
    };

    let registrar = extract_registrar(&json);
    let reg_dt = extract_registration_date(&json);
    let age_days = reg_dt.map(|dt| (Utc::now() - dt).num_days());

    let mut evs = Vec::new();
    if !is_official {
        if let Some(days) = age_days {
            if (0..=14).contains(&days) {
                evs.push(Evidence::new(
                    Category::Rdap,
                    Severity::High,
                    24,
                    format!("极新注册域名（仅注册 {days} 天）"),
                    "RDAP 记录显示该根域名注册不满 14 天，短命域名是批量钓鱼活动最显著的时间特征之一。",
                    reg_dt.map(|d| d.format("%Y-%m-%d").to_string()),
                ));
            } else if (15..=60).contains(&days) {
                evs.push(Evidence::new(
                    Category::Rdap,
                    Severity::Medium,
                    12,
                    format!("较新注册域名（注册 {days} 天）"),
                    "RDAP 记录显示该根域名注册不足 60 天，建议谨慎核验网站背景。",
                    reg_dt.map(|d| d.format("%Y-%m-%d").to_string()),
                ));
            }
        }
    }

    (
        RdapAudit {
            queried: true,
            domain: Some(effective_domain.to_string()),
            registrar,
            registered_at: reg_dt.map(|d| d.format("%Y-%m-%d").to_string()),
            domain_age_days: age_days,
            rdap_source: Some(endpoint),
            error: None,
        },
        evs,
    )
}
