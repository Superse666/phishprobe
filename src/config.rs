use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub offline: bool,
    pub allow_private: bool,
    pub timeout: Duration,
    pub max_hops: usize,
    pub max_body_bytes: usize,
    pub proxy_url: Option<String>,
    pub rules_path: Option<PathBuf>,
    pub feed_cache_dir: PathBuf,
    pub enable_online_feeds: bool,
    pub vt_api_key: Option<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            offline: false,
            allow_private: false,
            timeout: Duration::from_secs(6),
            max_hops: 8,
            max_body_bytes: 512 * 1024,
            proxy_url: None,
            rules_path: None,
            feed_cache_dir: PathBuf::from(".phishprobe_cache"),
            enable_online_feeds: true,
            vt_api_key: std::env::var("VT_API_KEY")
                .ok()
                .filter(|v| !v.trim().is_empty()),
        }
    }
}
