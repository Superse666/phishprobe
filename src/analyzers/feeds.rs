use crate::config::ScanConfig;
use crate::models::{Category, Evidence, FeedAudit, FeedHit, Severity};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;
use url::Url;

const URLHAUS_ONLINE_TEXT_FEED: &str = "https://urlhaus.abuse.ch/downloads/text_online/";
const CACHE_FILE_NAME: &str = "urlhaus_online.txt";

/// 刷新本地 URLhaus 免费开源恶意 URL 情报库缓存（无需 API Key）。
pub async fn update_urlhaus_feed(
    cache_dir: &Path,
    proxy_url: Option<&str>,
) -> anyhow::Result<usize> {
    std::fs::create_dir_all(cache_dir)?;

    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(20));
    if let Some(p) = proxy_url {
        builder = builder.proxy(reqwest::Proxy::all(p)?);
    }
    let client = builder.build()?;
    let text = client
        .get(URLHAUS_ONLINE_TEXT_FEED)
        .header("User-Agent", "phishprobe/0.1")
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;

    let mut urls = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        urls.push(trimmed);
    }

    let out_path = cache_dir.join(CACHE_FILE_NAME);
    std::fs::write(&out_path, urls.join("\n"))?;
    Ok(urls.len())
}

fn check_local_urlhaus_cache(cache_dir: &Path, target_url: &Url) -> Option<FeedHit> {
    let path = cache_dir.join(CACHE_FILE_NAME);
    let raw = std::fs::read_to_string(path).ok()?;
    let target_full = target_url.as_str().trim_end_matches('/');
    let target_host = target_url
        .host_str()
        .unwrap_or_default()
        .to_ascii_lowercase();

    let mut host_hits = HashSet::new();
    for line in raw.lines() {
        let entry = line.trim().trim_end_matches('/');
        if entry.is_empty() {
            continue;
        }
        if entry.eq_ignore_ascii_case(target_full) {
            return Some(FeedHit {
                source: "URLhaus (本地离线缓存)".to_string(),
                indicator: entry.to_string(),
                threat: "已知活跃恶意软件/钓鱼分发 URL".to_string(),
                reference: Some("https://urlhaus.abuse.ch/".to_string()),
            });
        }
        if let Ok(parsed) = Url::parse(entry) {
            if parsed
                .host_str()
                .is_some_and(|h| h.eq_ignore_ascii_case(&target_host))
            {
                host_hits.insert(entry.to_string());
            }
        }
    }

    if !host_hits.is_empty() && !target_host.is_empty() {
        return Some(FeedHit {
            source: "URLhaus (本地离线缓存 · 同主机命中)".to_string(),
            indicator: target_host,
            threat: format!(
                "该主机在 URLhaus 活跃库中存在 {} 条恶意载荷记录",
                host_hits.len()
            ),
            reference: Some("https://urlhaus.abuse.ch/".to_string()),
        });
    }
    None
}

async fn check_virustotal_optional(
    target_url: &Url,
    api_key: &str,
    proxy_url: Option<&str>,
) -> Option<FeedHit> {
    // VirusTotal v3 URL lookup 使用 URL-safe base64 (无 padding) 作为 ID
    let encoded_id = base64_url_no_pad(target_url.as_str().as_bytes());
    let endpoint = format!("https://www.virustotal.com/api/v3/urls/{encoded_id}");

    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(4));
    if let Some(p) = proxy_url {
        if let Ok(proxy) = reqwest::Proxy::all(p) {
            builder = builder.proxy(proxy);
        }
    }
    let client = builder.build().ok()?;
    let resp = client
        .get(endpoint)
        .header("x-apikey", api_key)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let json: Value = resp.json().await.ok()?;
    let stats = json
        .pointer("/data/attributes/last_analysis_stats")?
        .as_object()?;
    let malicious = stats.get("malicious").and_then(Value::as_u64).unwrap_or(0);
    let suspicious = stats.get("suspicious").and_then(Value::as_u64).unwrap_or(0);
    if malicious > 0 || suspicious >= 2 {
        return Some(FeedHit {
            source: "VirusTotal v3".to_string(),
            indicator: target_url.to_string(),
            threat: format!("命中 {malicious} 家引擎标记恶意、{suspicious} 家标记可疑"),
            reference: Some(format!("https://www.virustotal.com/gui/url/{encoded_id}")),
        });
    }
    None
}

fn base64_url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

pub async fn audit_feeds(target_url: &Url, cfg: &ScanConfig) -> (FeedAudit, Vec<Evidence>) {
    let mut audit = FeedAudit::default();
    let mut evs = Vec::new();

    if cfg.feed_cache_dir.join(CACHE_FILE_NAME).exists() {
        audit
            .checked_sources
            .push("URLhaus 本地离线缓存".to_string());
        if let Some(hit) = check_local_urlhaus_cache(&cfg.feed_cache_dir, target_url) {
            evs.push(Evidence::new(
                Category::ThreatFeed,
                Severity::Critical,
                55,
                format!("命中开源威胁情报: {}", hit.source),
                hit.threat.clone(),
                Some(hit.indicator.clone()),
            ));
            audit.hits.push(hit);
        }
    } else {
        audit.notes.push(
            "本地 URLhaus 离线库尚未初始化（可执行 `phishprobe update-feeds` 免 Key 拉取）"
                .to_string(),
        );
    }

    if !cfg.offline && cfg.enable_online_feeds {
        if let Some(ref vt_key) = cfg.vt_api_key {
            audit.checked_sources.push("VirusTotal v3".to_string());
            if let Some(hit) =
                check_virustotal_optional(target_url, vt_key, cfg.proxy_url.as_deref()).await
            {
                evs.push(Evidence::new(
                    Category::ThreatFeed,
                    Severity::Critical,
                    50,
                    "命中 VirusTotal 多引擎威胁情报",
                    hit.threat.clone(),
                    hit.reference.clone(),
                ));
                audit.hits.push(hit);
            }
        } else {
            audit.notes.push(
                "未配置 VT_API_KEY，已优雅跳过付费/限额第三方 API（仅用本地与免 Key 能力）"
                    .to_string(),
            );
        }
    }

    (audit, evs)
}
