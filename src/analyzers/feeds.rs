use crate::analyzers::brand_zh::{extract_effective_domain, host_matches_domain, BrandRules};
use crate::config::ScanConfig;
use crate::error::ProbeError;
use crate::models::{Category, Evidence, FeedAudit, FeedHit, Severity};
use crate::net::http_client::safe_fetch_bounded;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

const OPENPHISH_PRIMARY_FEED: &str = "https://openphish.com/feed.txt";
const OPENPHISH_FALLBACK_FEED: &str =
    "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt";
const URLHAUS_DOMAINS_MIRROR_FEED: &str =
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt";
const PHISHING_DOMAINS_MIRROR_FEED: &str =
    "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt";

const CACHE_FILE_NAME: &str = "urlhaus_online.txt";
const FEED_META_FILE_NAME: &str = "feed_meta.json";
const FEED_SOURCES_DIR_NAME: &str = "sources";
/// 单源情报下载大小硬上限（32 MiB），防异常上游导致内存耗尽。
const MAX_FEED_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
/// VirusTotal API 响应体硬上限（1 MiB）。
const MAX_VT_BODY_BYTES: usize = 1024 * 1024;
/// 本地情报缓存过期阈值（72 小时）
const STALE_CACHE_HOURS: u64 = 72;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// 多租户公共平台/大型 UGC 共享主机集合：
/// 这些主机上某条钓鱼 URL 进入情报库时，仅允许精确 URL 命中，绝不允许污染整站所有正常链接！
const SHARED_MULTI_TENANT_HOSTS: &[&str] = &[
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "gist.github.com",
    "objects.githubusercontent.com",
    "docs.google.com",
    "drive.google.com",
    "sites.google.com",
    "forms.gle",
    "storage.googleapis.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "dropbox.com",
    "dl.dropboxusercontent.com",
    "onedrive.live.com",
    "sharepoint.com",
    "notion.so",
    "notion.site",
    "t.me",
    "telegra.ph",
    "pastebin.com",
    "medium.com",
    "reddit.com",
    "twitter.com",
    "x.com",
    "facebook.com",
    "instagram.com",
    "youtube.com",
    "linkedin.com",
    "zhihu.com",
    "bilibili.com",
    "baidu.com",
    "qq.com",
    "weibo.com",
    "amazonaws.com",
    "s3.amazonaws.com",
    "myqcloud.com",
    "aliyuncs.com",
    "volces.com",
    "myhuaweicloud.com",
    "bcebos.com",
    "ipfs.io",
    "cloudflare-ipfs.com",
    "wixsite.com",
    "wordpress.com",
    "blogspot.com",
    "weebly.com",
    "carrd.co",
    "canva.site",
];

/// 单来源威胁情报的持久化状态元数据（写入 `feed_meta.json`，杜绝部分刷新伪装成完整新库）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeedSourceMeta {
    pub key: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<u64>,
    pub entry_count: usize,
    /// `"ok"` | `"stale_retained"` | `"failed"`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// 威胁情报目录元数据清单 (`feed_meta.json`)。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeedCacheMetadata {
    pub updated_at: u64,
    pub sources: Vec<FeedSourceMeta>,
}

/// 供 `reconcile_and_persist_feed_sources` 消费的单源拉取结果。
#[derive(Debug, Clone)]
pub struct SourceFetchOutcome {
    pub key: String,
    pub name: String,
    pub result: Result<Vec<String>, String>,
}

#[derive(Debug, Clone)]
pub struct FeedUpdateSummary {
    pub total_entries: usize,
    pub source_counts: Vec<(String, usize)>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedMatchKind {
    ExactUrl,
    ExactHost,
    SharedPlatformHost,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 规范化 URL 用于精确情报索引与查询：
/// - 剥离 `#fragment`（彻底封堵末尾加 `#1` 绕过精确匹配）；
/// - 剥离默认端口（http:80 / https:443）；
/// - 统一小写并去除末尾多余 `/`（根路径统一处理）。
pub fn normalize_feed_url(url: &Url) -> String {
    let mut cleaned = url.clone();
    cleaned.set_fragment(None);
    let default_port = match cleaned.scheme() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };
    if cleaned.port().is_some() && cleaned.port() == default_port {
        let _ = cleaned.set_port(None);
    }
    cleaned.as_str().trim_end_matches('/').to_ascii_lowercase()
}

fn is_shared_multi_tenant_exact_host(host_lower: &str, rules: &BrandRules) -> bool {
    if SHARED_MULTI_TENANT_HOSTS.contains(&host_lower) {
        return true;
    }
    if rules.is_shortener(host_lower) {
        return true;
    }
    if rules.is_trusted_official(host_lower) {
        return true;
    }
    // 托管平台裸根域（如 `github.io`、`pages.dev`、`myqcloud.com`）或共享云区域网关
    if rules
        .matched_hosting_platform(host_lower)
        .is_some_and(|plat| plat == host_lower)
    {
        return true;
    }
    // 对象存储共享区域端点（如 `cos.ap-shanghai.myqcloud.com`、`s3.us-east-1.amazonaws.com`）
    if (host_matches_domain(host_lower, "myqcloud.com") && host_lower.starts_with("cos."))
        || (host_matches_domain(host_lower, "amazonaws.com")
            && (host_lower.starts_with("s3.") || host_lower.starts_with("s3-")))
    {
        return true;
    }
    false
}

/// 根据 `feed_meta.json` 与文件 mtime 计算有效缓存鲜度：
/// - 若存在 `feed_meta.json`，取所有含有效条目的来源中**最旧**的 `fetched_at` 作为整库年龄，
///   杜绝单源成功刷新重置整库 72 小时陈旧计时器；
/// - 若索引实际有效条目为 0，则强制 `loaded = false`、`cache_age_hours = None`。
fn apply_metadata_to_index(
    idx: &mut UrlhausIndex,
    meta: Option<&FeedCacheMetadata>,
    fallback_mtime_age_hours: Option<u64>,
    now_secs: u64,
) {
    if !idx.loaded {
        idx.cache_age_hours = None;
        idx.partial_stale_notes.clear();
        return;
    }

    if let Some(m) = meta {
        let oldest_active_fetched = m
            .sources
            .iter()
            .filter(|s| s.entry_count > 0)
            .filter_map(|s| s.fetched_at)
            .min();

        idx.cache_age_hours = oldest_active_fetched
            .map(|ts| now_secs.saturating_sub(ts) / 3600)
            .or(fallback_mtime_age_hours);

        idx.partial_stale_notes.clear();
        for s in &m.sources {
            if s.status == "stale_retained" {
                let age_str = s
                    .fetched_at
                    .map(|ts| format!("{} 小时前", now_secs.saturating_sub(ts) / 3600))
                    .unwrap_or_else(|| "未知时间".to_string());
                idx.partial_stale_notes.push(format!(
                    "情报源「{}」上次刷新失败，当前沿用旧缓存（{}，{} 条）",
                    s.name, age_str, s.entry_count
                ));
            } else if s.status == "failed" {
                idx.partial_stale_notes
                    .push(format!("情报源「{}」上次刷新失败且无历史缓存", s.name));
            }
        }
    } else {
        idx.cache_age_hours = fallback_mtime_age_hours;
    }
}

/// 本地开源威胁情报 O(1) 内存索引（区分规范化精确 URL、独立恶意域名/租户主机、防共享主机污染，支持恶意域子域匹配与按源鲜度跟踪）。
#[derive(Debug, Default, Clone)]
pub struct UrlhausIndex {
    loaded: bool,
    cache_age_hours: Option<u64>,
    partial_stale_notes: Vec<String>,
    exact_urls: HashSet<String>,
    /// 纯域名/主机条目计数（例如 URLhaus/Phishing Filter 域名列表）
    domain_host_counts: HashMap<String, usize>,
    /// 从完整 URL 派生出的主机计数（查询时严格隔离多租户共享主机）
    url_host_counts: HashMap<String, usize>,
}

impl UrlhausIndex {
    pub async fn load_from_dir_async(cache_dir: &Path) -> Self {
        let path = cache_dir.join(CACHE_FILE_NAME);
        let fallback_age_hours = tokio::fs::metadata(&path)
            .await
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mt| SystemTime::now().duration_since(mt).ok())
            .map(|d| d.as_secs() / 3600);
        let Ok(raw) = tokio::fs::read_to_string(&path).await else {
            return Self::default();
        };
        let meta_path = cache_dir.join(FEED_META_FILE_NAME);
        let meta = tokio::fs::read_to_string(&meta_path)
            .await
            .ok()
            .and_then(|s| serde_json::from_str::<FeedCacheMetadata>(&s).ok());

        let mut idx = Self::from_raw_text(&raw);
        apply_metadata_to_index(
            &mut idx,
            meta.as_ref(),
            fallback_age_hours,
            now_epoch_secs(),
        );
        idx
    }

    pub fn load_from_dir(cache_dir: &Path) -> Self {
        let path = cache_dir.join(CACHE_FILE_NAME);
        let fallback_age_hours = std::fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mt| SystemTime::now().duration_since(mt).ok())
            .map(|d| d.as_secs() / 3600);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        let meta_path = cache_dir.join(FEED_META_FILE_NAME);
        let meta = std::fs::read_to_string(&meta_path)
            .ok()
            .and_then(|s| serde_json::from_str::<FeedCacheMetadata>(&s).ok());

        let mut idx = Self::from_raw_text(&raw);
        apply_metadata_to_index(
            &mut idx,
            meta.as_ref(),
            fallback_age_hours,
            now_epoch_secs(),
        );
        idx
    }

    pub fn from_raw_text(raw: &str) -> Self {
        let mut exact_urls = HashSet::new();
        let mut domain_host_counts: HashMap<String, usize> = HashMap::new();
        let mut url_host_counts: HashMap<String, usize> = HashMap::new();

        for line in raw.lines() {
            let entry = line.trim();
            if entry.is_empty()
                || entry.starts_with('#')
                || entry.starts_with('!')
                || entry.starts_with('<')
            {
                continue;
            }

            if entry.contains("://") {
                if let Ok(parsed) = Url::parse(entry) {
                    let norm = normalize_feed_url(&parsed);
                    if let Some(host) = parsed.host_str() {
                        let h = host.trim_end_matches('.').to_ascii_lowercase();
                        if !h.is_empty() {
                            *url_host_counts.entry(h).or_insert(0) += 1;
                        }
                    }
                    exact_urls.insert(norm);
                } else {
                    exact_urls.insert(entry.trim_end_matches('/').to_ascii_lowercase());
                }
            } else {
                let host_part = entry
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .split(':')
                    .next()
                    .unwrap_or_default()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !host_part.is_empty() && host_part.contains('.') {
                    *domain_host_counts.entry(host_part).or_insert(0) += 1;
                }
            }
        }

        // 严格要求解析出 >= 1 条有效记录才标记 loaded = true，杜绝空文件或全注释文件伪装为已初始化！
        let loaded = !exact_urls.is_empty() || !domain_host_counts.is_empty();

        Self {
            loaded,
            cache_age_hours: if loaded { Some(0) } else { None },
            partial_stale_notes: Vec::new(),
            exact_urls,
            domain_host_counts,
            url_host_counts,
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    pub fn cache_age_hours(&self) -> Option<u64> {
        self.cache_age_hours
    }

    pub fn is_stale(&self) -> bool {
        self.cache_age_hours.is_some_and(|h| h >= STALE_CACHE_HOURS)
    }

    pub fn partial_stale_notes(&self) -> &[String] {
        &self.partial_stale_notes
    }

    pub fn len(&self) -> usize {
        self.exact_urls.len() + self.domain_host_counts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.exact_urls.is_empty()
            && self.domain_host_counts.is_empty()
            && self.url_host_counts.is_empty()
    }

    fn host_hit_count(&self, host: &str) -> usize {
        self.domain_host_counts.get(host).copied().unwrap_or(0)
            + self.url_host_counts.get(host).copied().unwrap_or(0)
    }

    pub fn lookup(&self, target_url: &Url, rules: &BrandRules) -> Option<(FeedHit, FeedMatchKind)> {
        if !self.loaded {
            return None;
        }

        // 1. 精确 URL 匹配（已剥离 #fragment 与默认端口，即使位于共享平台也可精准打击）
        let target_norm = normalize_feed_url(target_url);
        if self.exact_urls.contains(&target_norm) {
            return Some((
                FeedHit {
                    source: "开源威胁情报 (本地离线缓存 · 精确 URL)".to_string(),
                    indicator: target_norm,
                    threat: "命中已知活跃钓鱼/恶意分发 URL".to_string(),
                    reference: Some("https://openphish.com/".to_string()),
                },
                FeedMatchKind::ExactUrl,
            ));
        }

        let target_host = target_url
            .host_str()
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if target_host.is_empty() {
            return None;
        }

        // 2. 若目标是大型多租户共享主机（如 github.com / raw.githubusercontent.com / docs.google.com / bit.ly），
        //    绝不因该平台曾出现其他恶意路径而误伤全站正常链接！
        if is_shared_multi_tenant_exact_host(&target_host, rules) {
            let is_bare_hosting_platform = rules
                .matched_hosting_platform(&target_host)
                .is_some_and(|plat| plat == target_host);
            let dom_cnt = self
                .domain_host_counts
                .get(&target_host)
                .copied()
                .unwrap_or(0);
            if is_bare_hosting_platform && dom_cnt > 0 {
                return Some((
                    FeedHit {
                        source: "开源威胁情报 (共享平台根域提示)".to_string(),
                        indicator: target_host,
                        threat: format!(
                            "该共享托管平台在情报库有 {dom_cnt} 条滥用记录（仅参考，非精确路径命中）"
                        ),
                        reference: Some("https://urlhaus.abuse.ch/".to_string()),
                    },
                    FeedMatchKind::SharedPlatformHost,
                ));
            }
            return None;
        }

        // 3. 精确独立主机/租户子域匹配（如 `evil.xyz` 或 `0utpusetup.tos-cn-shanghai.volces.com`）
        let direct_count = self.host_hit_count(&target_host);
        if direct_count > 0 {
            return Some((
                FeedHit {
                    source: "开源威胁情报 (本地离线缓存 · 同主机命中)".to_string(),
                    indicator: target_host,
                    threat: format!(
                        "该主机在本地开源威胁情报库中存在 {direct_count} 条活跃恶意记录"
                    ),
                    reference: Some("https://urlhaus.abuse.ch/".to_string()),
                },
                FeedMatchKind::ExactHost,
            ));
        }

        // 4. 恶意专域支持 `www.` 与子域向上匹配（截至 eTLD+1，严禁向上匹配到共享托管平台根域或公共后缀）
        if rules.is_hosting_platform(&target_host) {
            // 公共托管平台上的不同租户子域必须隔离，绝不向上匹配父域
            return None;
        }
        let effective_root = extract_effective_domain(&target_host)?;
        // 若当前主机已等于有效根域 (eTLD+1)，严禁继续剥离首段以免误查多级公共后缀（如 `co.uk`/`com.cn`）
        if target_host == effective_root {
            return None;
        }
        let mut cursor = target_host.as_str();
        while let Some((_, parent)) = cursor.split_once('.') {
            if !parent.contains('.') || parent.len() < effective_root.len() {
                break;
            }
            if is_shared_multi_tenant_exact_host(parent, rules) || rules.is_hosting_platform(parent)
            {
                break;
            }
            let parent_cnt = self.host_hit_count(parent);
            if parent_cnt > 0 {
                return Some((
                    FeedHit {
                        source: "开源威胁情报 (本地离线缓存 · 恶意父域/子域命中)".to_string(),
                        indicator: format!("{target_host} (父域 {parent})"),
                        threat: format!(
                            "父域名 `{parent}` 在本地开源威胁情报库中存在 {parent_cnt} 条活跃恶意记录"
                        ),
                        reference: Some("https://urlhaus.abuse.ch/".to_string()),
                    },
                    FeedMatchKind::ExactHost,
                ));
            }
            if parent == effective_root {
                break;
            }
            cursor = parent;
        }

        None
    }
}

async fn download_text_bounded(url: &str, proxy_url: Option<&str>) -> Result<String, String> {
    let fetched = safe_fetch_bounded(
        url,
        Duration::from_secs(25),
        MAX_FEED_DOWNLOAD_BYTES,
        4,
        proxy_url,
        false,
        &[],
        None,
    )
    .await?;

    if !(200..300).contains(&fetched.status) {
        return Err(format!("HTTP 异常: {}", fetched.status));
    }

    let text = String::from_utf8_lossy(&fetched.bytes).into_owned();
    let trimmed_start = text.trim_start();
    if trimmed_start.starts_with("<!DOCTYPE")
        || trimmed_start.starts_with("<!doctype")
        || trimmed_start.starts_with("<html")
    {
        return Err("上游返回了 HTML 页面而非纯文本情报列表".to_string());
    }
    Ok(text)
}

fn extract_feed_lines(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with('#')
                && !l.starts_with('!')
                && !l.starts_with('<')
                && !l.contains(char::is_whitespace)
        })
        .map(ToString::to_string)
        .collect()
}

/// 异步原子写入目录内指定文件（唯一临时文件名 + POSIX 直接原子 rename / Windows 安全备份回退替换）。
async fn atomic_write_file(dir: &Path, file_name: &str, content: &[u8]) -> Result<(), ProbeError> {
    tokio::fs::create_dir_all(dir).await?;

    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();

    let out_path = dir.join(file_name);
    let tmp_path = dir.join(format!("{file_name}.tmp.{pid}.{nanos}.{seq}"));

    tokio::fs::write(&tmp_path, content).await?;

    #[cfg(not(target_os = "windows"))]
    {
        // POSIX rename(2) 对同目录已存在目标是原子的，绝不先 remove_file 制造丢失窗口
        tokio::fs::rename(&tmp_path, &out_path).await?;
    }

    #[cfg(target_os = "windows")]
    {
        if tokio::fs::rename(&tmp_path, &out_path).await.is_err() {
            let bak_path = dir.join(format!("{file_name}.bak.{pid}.{nanos}.{seq}"));
            let moved_old = tokio::fs::rename(&out_path, &bak_path).await.is_ok();
            match tokio::fs::rename(&tmp_path, &out_path).await {
                Ok(()) => {
                    if moved_old {
                        let _ = tokio::fs::remove_file(&bak_path).await;
                    }
                }
                Err(e) => {
                    if moved_old {
                        let _ = tokio::fs::rename(&bak_path, &out_path).await;
                    }
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return Err(ProbeError::Io(e));
                }
            }
        }
    }

    Ok(())
}

/// 异步原子替换写入合并情报缓存文件 `urlhaus_online.txt`。
pub async fn atomic_write_feed_cache(cache_dir: &Path, content: &str) -> Result<(), ProbeError> {
    atomic_write_file(cache_dir, CACHE_FILE_NAME, content.as_bytes()).await
}

/// 按来源分别持久化、保留 last-known-good 并写入 `feed_meta.json`：
/// - 某来源成功拉取且非空 -> 原子更新 `sources/<key>.txt` 并写入新 `fetched_at`；
/// - 某来源失败/为空但本地存在该源历史缓存 -> 保留其历史数据与原 `fetched_at`（标记 `stale_retained`），不重置陈旧计时器；
/// - 仅当合并后仍存在 >= 1 条有效记录时才原子更新合并文件 `urlhaus_online.txt` 与 `feed_meta.json`。
pub async fn reconcile_and_persist_feed_sources(
    cache_dir: &Path,
    outcomes: Vec<SourceFetchOutcome>,
    now_secs: u64,
) -> Result<FeedUpdateSummary, ProbeError> {
    tokio::fs::create_dir_all(cache_dir).await?;
    let sources_dir = cache_dir.join(FEED_SOURCES_DIR_NAME);
    tokio::fs::create_dir_all(&sources_dir).await?;

    let prev_meta_map: HashMap<String, FeedSourceMeta> =
        match tokio::fs::read_to_string(cache_dir.join(FEED_META_FILE_NAME)).await {
            Ok(raw) => serde_json::from_str::<FeedCacheMetadata>(&raw)
                .map(|m| {
                    m.sources
                        .into_iter()
                        .map(|s| (s.key.clone(), s))
                        .collect::<HashMap<_, _>>()
                })
                .unwrap_or_default(),
            Err(_) => HashMap::new(),
        };

    let mut all_entries: Vec<String> = Vec::new();
    let mut global_seen: HashSet<String> = HashSet::new();
    let mut source_counts: Vec<(String, usize)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut source_metas: Vec<FeedSourceMeta> = Vec::with_capacity(outcomes.len());

    for outcome in outcomes {
        let src_file_name = format!("{}.txt", outcome.key);
        let src_path = sources_dir.join(&src_file_name);

        let fetch_res = match outcome.result {
            Ok(lines) if !lines.is_empty() => Ok(lines),
            Ok(_) => Err("上游返回空列表".to_string()),
            Err(e) => Err(e),
        };

        match fetch_res {
            Ok(raw_lines) => {
                let mut src_dedup = Vec::with_capacity(raw_lines.len());
                let mut src_seen = HashSet::with_capacity(raw_lines.len());
                for line in raw_lines {
                    let lower = line.to_ascii_lowercase();
                    if src_seen.insert(lower.clone()) {
                        src_dedup.push(line.clone());
                        if global_seen.insert(lower) {
                            all_entries.push(line);
                        }
                    }
                }
                let count = src_dedup.len();
                atomic_write_file(
                    &sources_dir,
                    &src_file_name,
                    src_dedup.join("\n").as_bytes(),
                )
                .await?;
                source_counts.push((outcome.name.clone(), count));
                source_metas.push(FeedSourceMeta {
                    key: outcome.key,
                    name: outcome.name,
                    fetched_at: Some(now_secs),
                    entry_count: count,
                    status: "ok".to_string(),
                    last_error: None,
                });
            }
            Err(err_msg) => {
                // 尝试保留该来源的 last-known-good 历史缓存与原时间戳
                let retained = match tokio::fs::read_to_string(&src_path).await {
                    Ok(raw_old) => {
                        let old_lines = extract_feed_lines(&raw_old);
                        if old_lines.is_empty() {
                            None
                        } else {
                            let old_ts = prev_meta_map
                                .get(&outcome.key)
                                .and_then(|m| m.fetched_at)
                                .or_else(|| {
                                    std::fs::metadata(&src_path)
                                        .ok()
                                        .and_then(|m| m.modified().ok())
                                        .and_then(|mt| mt.duration_since(UNIX_EPOCH).ok())
                                        .map(|d| d.as_secs())
                                });
                            Some((old_lines, old_ts))
                        }
                    }
                    Err(_) => None,
                };

                if let Some((old_lines, old_ts)) = retained {
                    let count = old_lines.len();
                    for line in old_lines {
                        if global_seen.insert(line.to_ascii_lowercase()) {
                            all_entries.push(line);
                        }
                    }
                    source_counts.push((format!("{} (保留旧缓存)", outcome.name), count));
                    warnings.push(format!(
                        "{} 拉取失败（{err_msg}），已保留上次成功缓存 ({count} 条) 及原更新时间",
                        outcome.name
                    ));
                    source_metas.push(FeedSourceMeta {
                        key: outcome.key,
                        name: outcome.name,
                        fetched_at: old_ts,
                        entry_count: count,
                        status: "stale_retained".to_string(),
                        last_error: Some(err_msg),
                    });
                } else {
                    warnings.push(format!("{} 拉取失败: {err_msg}", outcome.name));
                    source_metas.push(FeedSourceMeta {
                        key: outcome.key,
                        name: outcome.name,
                        fetched_at: None,
                        entry_count: 0,
                        status: "failed".to_string(),
                        last_error: Some(err_msg),
                    });
                }
            }
        }
    }

    if all_entries.is_empty() {
        return Err(ProbeError::FeedUpdate(format!(
            "所有开源威胁情报源均拉取失败且无可用历史缓存：{}",
            warnings.join("；")
        )));
    }

    atomic_write_feed_cache(cache_dir, &all_entries.join("\n")).await?;

    let metadata = FeedCacheMetadata {
        updated_at: now_secs,
        sources: source_metas,
    };
    let meta_json = serde_json::to_string_pretty(&metadata)
        .map_err(|e| ProbeError::FeedUpdate(format!("序列化情报元数据失败: {e}")))?;
    atomic_write_file(cache_dir, FEED_META_FILE_NAME, meta_json.as_bytes()).await?;

    Ok(FeedUpdateSummary {
        total_entries: all_entries.len(),
        source_counts,
        warnings,
    })
}

/// 免 API Key 多源容错刷新本地开源恶意/钓鱼 URL 情报缓存（禁用无校验自动重定向 + 按源持久化 + last-known-good 保留 + 原子替换）。
pub async fn update_urlhaus_feed(
    cache_dir: &Path,
    proxy_url: Option<&str>,
) -> Result<FeedUpdateSummary, ProbeError> {
    crate::install_crypto_provider();

    let mut outcomes = Vec::new();

    // 1) OpenPhish 实时活跃钓鱼 URL（主源 + GitHub 镜像自动回退）
    let openphish_res = match download_text_bounded(OPENPHISH_PRIMARY_FEED, proxy_url).await {
        Ok(txt) => Ok(extract_feed_lines(&txt)),
        Err(first_err) => download_text_bounded(OPENPHISH_FALLBACK_FEED, proxy_url)
            .await
            .map(|txt| extract_feed_lines(&txt))
            .map_err(|fallback_err| format!("主源({first_err}) / 镜像({fallback_err})")),
    };
    outcomes.push(SourceFetchOutcome {
        key: "openphish".to_string(),
        name: "OpenPhish 活跃钓鱼库".to_string(),
        result: openphish_res,
    });

    // 2) URLhaus 社区在线恶意域名镜像
    let urlhaus_res = download_text_bounded(URLHAUS_DOMAINS_MIRROR_FEED, proxy_url)
        .await
        .map(|txt| extract_feed_lines(&txt));
    outcomes.push(SourceFetchOutcome {
        key: "urlhaus_domains".to_string(),
        name: "URLhaus 在线恶意域镜像".to_string(),
        result: urlhaus_res,
    });

    // 3) 开源活跃钓鱼域名聚合镜像
    let phishing_res = download_text_bounded(PHISHING_DOMAINS_MIRROR_FEED, proxy_url)
        .await
        .map(|txt| extract_feed_lines(&txt));
    outcomes.push(SourceFetchOutcome {
        key: "phishing_domains".to_string(),
        name: "Phishing Filter 活跃钓鱼域".to_string(),
        result: phishing_res,
    });

    // 4) 可选增强：若用户配置了个人 abuse.ch Auth-Key，追加拉取官方导出源
    if let Ok(auth_key) = std::env::var("URLHAUS_AUTH_KEY") {
        let key = auth_key.trim();
        if !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            let official_url =
                format!("https://urlhaus-api.abuse.ch/v2/files/exports/{key}/text_online/");
            let official_res = download_text_bounded(&official_url, proxy_url)
                .await
                .map(|txt| extract_feed_lines(&txt));
            outcomes.push(SourceFetchOutcome {
                key: "urlhaus_auth".to_string(),
                name: "URLhaus 官方 (Auth-Key)".to_string(),
                result: official_res,
            });
        }
    }

    reconcile_and_persist_feed_sources(cache_dir, outcomes, now_epoch_secs()).await
}

async fn check_virustotal_optional(
    target_url: &Url,
    api_key: &str,
    proxy_url: Option<&str>,
    shared_client: Option<&reqwest::Client>,
) -> Option<FeedHit> {
    let encoded_id = base64_url_no_pad(target_url.as_str().as_bytes());
    let endpoint = format!("https://www.virustotal.com/api/v3/urls/{encoded_id}");

    let fetched = safe_fetch_bounded(
        &endpoint,
        Duration::from_secs(4),
        MAX_VT_BODY_BYTES,
        2,
        proxy_url,
        false,
        &[("x-apikey", api_key)],
        shared_client,
    )
    .await
    .ok()?;

    if !(200..300).contains(&fetched.status) {
        return None;
    }
    let json: Value = serde_json::from_slice(&fetched.bytes).ok()?;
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

/// 兼容 Rust 1.85 MSRV 的 Base64url (无填充) 编码（使用 `chunks_exact(3)` 替代 1.88+ `as_chunks`）。
fn base64_url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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

pub async fn audit_feeds_with_index(
    target_url: &Url,
    cfg: &ScanConfig,
    index: &UrlhausIndex,
    rules: &BrandRules,
    shared_client: Option<&reqwest::Client>,
) -> (FeedAudit, Vec<Evidence>) {
    let mut audit = FeedAudit {
        cache_age_hours: index.cache_age_hours(),
        cache_stale: index.is_stale(),
        ..FeedAudit::default()
    };
    let mut evs = Vec::new();

    if index.is_loaded() {
        audit
            .checked_sources
            .push("开源威胁情报本地离线缓存 (OpenPhish + URLhaus + Phishing Filter)".to_string());
        if index.is_stale() {
            if let Some(hrs) = index.cache_age_hours() {
                audit.notes.push(format!(
                    "本地威胁情报缓存最旧有效源已 {hrs} 小时未更新（超过 72 小时建议执行 `phishprobe update-feeds` 刷新）"
                ));
            }
        }
        for note in index.partial_stale_notes() {
            audit.notes.push(note.clone());
        }
        if let Some((hit, kind)) = index.lookup(target_url, rules) {
            let (sev, score) = match kind {
                FeedMatchKind::ExactUrl => (Severity::Critical, 60),
                FeedMatchKind::ExactHost => (Severity::High, 45),
                FeedMatchKind::SharedPlatformHost => (Severity::Info, 8),
            };
            evs.push(Evidence::new(
                Category::ThreatFeed,
                sev,
                score,
                format!("命中开源威胁情报: {}", hit.source),
                hit.threat.clone(),
                Some(hit.indicator.clone()),
            ));
            audit.hits.push(hit);
        }
    } else {
        audit.notes.push(
            "本地开源威胁情报缓存尚未初始化或为空（可执行 `phishprobe update-feeds` 免 Key 拉取）"
                .to_string(),
        );
    }

    if !cfg.offline && cfg.enable_online_feeds {
        if let Some(ref vt_key) = cfg.vt_api_key {
            audit.checked_sources.push("VirusTotal v3".to_string());
            if let Some(hit) = check_virustotal_optional(
                target_url,
                vt_key,
                cfg.proxy_url.as_deref(),
                shared_client,
            )
            .await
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
                "未配置 VT_API_KEY，已优雅跳过第三方商业 API（仅用本地免 Key 能力）".to_string(),
            );
        }
    }

    (audit, evs)
}

pub async fn audit_feeds(target_url: &Url, cfg: &ScanConfig) -> (FeedAudit, Vec<Evidence>) {
    let index = UrlhausIndex::load_from_dir_async(&cfg.feed_cache_dir).await;
    let rules = BrandRules::builtin();
    audit_feeds_with_index(target_url, cfg, &index, &rules, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlhaus_index_normalizes_fragment_matches_subdomains_and_isolates_shared_hosts() {
        let rules = BrandRules::builtin();
        let idx = UrlhausIndex::from_raw_text(
            "# comment\n\
             ! adblock comment\n\
             https://malware.example.top:443/drop.exe\n\
             http://evil.xyz/payload.bin\n\
             https://github.com/bad-actor/phish-repo\n\
             https://raw.githubusercontent.com/bad-actor/repo/main/drop.exe\n\
             https://docs.google.com/forms/d/e/bad-form\n\
             0utpusetup.tos-cn-shanghai.volces.com\n\
             github.io\n",
        );
        assert!(idx.is_loaded());

        // 1. 剥离 #fragment 与默认端口 :443 后精确命中
        let exact_frag = Url::parse("https://malware.example.top/drop.exe#bypass123").unwrap();
        let (_, k1) = idx.lookup(&exact_frag, &rules).unwrap();
        assert_eq!(k1, FeedMatchKind::ExactUrl);

        // 2. 独立恶意域支持 www. 与子域匹配
        let www_evil = Url::parse("https://www.evil.xyz/other-page").unwrap();
        let (_, k2) = idx.lookup(&www_evil, &rules).unwrap();
        assert_eq!(k2, FeedMatchKind::ExactHost);

        // 3. 精确共享平台 URL 命中（含 #fragment 绕过）
        let gh_bad = Url::parse("https://github.com/bad-actor/phish-repo#1").unwrap();
        let (_, k_gh_bad) = idx.lookup(&gh_bad, &rules).unwrap();
        assert_eq!(k_gh_bad, FeedMatchKind::ExactUrl);

        // 4. 共享主机绝不污染正常链接
        for benign in [
            "https://github.com/rust-lang/rust",
            "https://raw.githubusercontent.com/rust-lang/rust/master/README.md",
            "https://docs.google.com/document/d/good-doc",
        ] {
            let u = Url::parse(benign).unwrap();
            assert!(
                idx.lookup(&u, &rules).is_none(),
                "shared host must not pollute {benign}"
            );
        }

        // 5. 独立租户命中，同平台其他租户不误报
        let tenant_host =
            Url::parse("https://0utpusetup.tos-cn-shanghai.volces.com/a.apk").unwrap();
        let (_, k3) = idx.lookup(&tenant_host, &rules).unwrap();
        assert_eq!(k3, FeedMatchKind::ExactHost);

        let other_tenant =
            Url::parse("https://clean-app.tos-cn-shanghai.volces.com/index.html").unwrap();
        assert!(idx.lookup(&other_tenant, &rules).is_none());

        // 6. 共享平台裸域返回低分提示
        let bare_plat = Url::parse("https://github.io/").unwrap();
        let (_, k4) = idx.lookup(&bare_plat, &rules).unwrap();
        assert_eq!(k4, FeedMatchKind::SharedPlatformHost);

        // 7. 多级公共后缀边界防护：即使上游脏数据误录 `co.uk` / `com.cn`，绝不连坐 `clean.co.uk` / `sub.clean.com.cn`
        let dirty_idx = UrlhausIndex::from_raw_text("co.uk\ncom.cn\nevil-site.co.uk\n");
        let clean_uk = Url::parse("https://clean.co.uk/home").unwrap();
        assert!(
            dirty_idx.lookup(&clean_uk, &rules).is_none(),
            "clean.co.uk must never match dirty public suffix co.uk"
        );
        let sub_clean_cn = Url::parse("https://www.clean.com.cn/").unwrap();
        assert!(
            dirty_idx.lookup(&sub_clean_cn, &rules).is_none(),
            "www.clean.com.cn must never climb past eTLD+1 into com.cn"
        );
        let sub_evil_uk = Url::parse("https://login.evil-site.co.uk/").unwrap();
        let (_, k_uk) = dirty_idx.lookup(&sub_evil_uk, &rules).unwrap();
        assert_eq!(k_uk, FeedMatchKind::ExactHost);
    }

    #[tokio::test]
    async fn empty_or_comment_only_cache_reports_not_loaded() {
        assert!(!UrlhausIndex::from_raw_text("").is_loaded());
        assert!(!UrlhausIndex::from_raw_text("# comment only\n! another\n   \n").is_loaded());

        let tmp =
            std::env::temp_dir().join(format!("phishprobe_empty_feed_test_{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&tmp).await;
        atomic_write_feed_cache(&tmp, "# only comments\n! no entries\n")
            .await
            .unwrap();
        let loaded_async = UrlhausIndex::load_from_dir_async(&tmp).await;
        assert!(
            !loaded_async.is_loaded(),
            "comment-only cache file must NOT report loaded=true"
        );
        assert!(loaded_async.cache_age_hours().is_none());

        let loaded_sync = UrlhausIndex::load_from_dir(&tmp);
        assert!(!loaded_sync.is_loaded());

        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn partial_source_failure_retains_last_known_good_and_preserves_oldest_timestamp() {
        let tmp = std::env::temp_dir().join(format!(
            "phishprobe_partial_feed_test_{}",
            std::process::id()
        ));
        let _ = tokio::fs::remove_dir_all(&tmp).await;

        let now = now_epoch_secs();
        let old_ts = now.saturating_sub(100 * 3600); // 100 小时前 (> 72h 陈旧阈值)

        // 第一轮（100 小时前）：两来源均拉取成功
        let r1 = reconcile_and_persist_feed_sources(
            &tmp,
            vec![
                SourceFetchOutcome {
                    key: "openphish".into(),
                    name: "OpenPhish 活跃钓鱼库".into(),
                    result: Ok(vec!["https://old-phish.example.top/login".into()]),
                },
                SourceFetchOutcome {
                    key: "urlhaus_domains".into(),
                    name: "URLhaus 在线恶意域镜像".into(),
                    result: Ok(vec!["retained-bad.example.xyz".into()]),
                },
            ],
            old_ts,
        )
        .await
        .unwrap();
        assert_eq!(r1.total_entries, 2);
        assert!(r1.warnings.is_empty());

        // 第二轮（当前时刻）：OpenPhish 刷新成功，URLhaus 镜像拉取超时失败
        let r2 = reconcile_and_persist_feed_sources(
            &tmp,
            vec![
                SourceFetchOutcome {
                    key: "openphish".into(),
                    name: "OpenPhish 活跃钓鱼库".into(),
                    result: Ok(vec!["https://new-phish.example.top/verify".into()]),
                },
                SourceFetchOutcome {
                    key: "urlhaus_domains".into(),
                    name: "URLhaus 在线恶意域镜像".into(),
                    result: Err("upstream timeout".into()),
                },
            ],
            now,
        )
        .await
        .unwrap();
        assert_eq!(r2.total_entries, 2);
        assert!(r2.warnings.iter().any(|w| w.contains("保留上次成功缓存")));

        // 验证 feed_meta.json 精确记录各源独立状态与原时间戳
        let meta_raw = tokio::fs::read_to_string(tmp.join(FEED_META_FILE_NAME))
            .await
            .unwrap();
        let meta: FeedCacheMetadata = serde_json::from_str(&meta_raw).unwrap();
        let op = meta.sources.iter().find(|s| s.key == "openphish").unwrap();
        let uh = meta
            .sources
            .iter()
            .find(|s| s.key == "urlhaus_domains")
            .unwrap();
        assert_eq!(op.status, "ok");
        assert_eq!(op.fetched_at, Some(now));
        assert_eq!(uh.status, "stale_retained");
        assert_eq!(uh.fetched_at, Some(old_ts));
        assert_eq!(uh.last_error.as_deref(), Some("upstream timeout"));

        // 加载索引：同时命中新源与保留的旧源，且整库 cache_age_hours 取最旧源 (>= 100h -> stale=true)
        let rules = BrandRules::builtin();
        let idx = UrlhausIndex::load_from_dir_async(&tmp).await;
        assert!(idx.is_loaded());
        assert!(idx
            .lookup(
                &Url::parse("https://new-phish.example.top/verify").unwrap(),
                &rules
            )
            .is_some());
        assert!(idx
            .lookup(
                &Url::parse("https://retained-bad.example.xyz/").unwrap(),
                &rules
            )
            .is_some());
        assert!(
            idx.cache_age_hours().is_some_and(|h| h >= 100),
            "oldest source timestamp must govern cache_age_hours, got {:?}",
            idx.cache_age_hours()
        );
        assert!(
            idx.is_stale(),
            "partial refresh must NOT reset 72h stale timer"
        );
        assert!(!idx.partial_stale_notes().is_empty());

        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[test]
    fn base64_url_no_pad_matches_rfc4648() {
        assert_eq!(base64_url_no_pad(b""), "");
        assert_eq!(base64_url_no_pad(b"f"), "Zg");
        assert_eq!(base64_url_no_pad(b"fo"), "Zm8");
        assert_eq!(base64_url_no_pad(b"foo"), "Zm9v");
        assert_eq!(
            base64_url_no_pad(b"https://example.com/"),
            "aHR0cHM6Ly9leGFtcGxlLmNvbS8"
        );
    }
}
