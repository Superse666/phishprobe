use std::path::{Path, PathBuf};
use std::time::Duration;

/// URL 输入长度硬上限（防超长输入导致正则/解析 DoS）。
pub const MAX_URL_LENGTH: usize = 8192;

/// 批量离线 MCP 调用的单次最大 URL 数量上限。
pub const MAX_MCP_BATCH_URLS: usize = 50;

/// 单条 MCP JSON-RPC 输入行最大字节数（64 KiB）。
pub const MAX_MCP_LINE_BYTES: usize = 64 * 1024;

/// 探测便携模式或 Cargo 开发目录根路径：
/// - 若当前可执行文件位于 `.../target/{debug,release}/` 或 `.../target/<triple>/{debug,release}/`，返回项目根；
/// - 若可执行文件所在目录存在 `.portable` 标记文件，返回该可执行文件所在目录。
fn resolve_portable_or_dev_root() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;

    // 便携模式：程序同目录显式放置 `.portable` 文件
    if dir.join(".portable").exists() {
        return Some(dir.to_path_buf());
    }

    // Cargo 开发目录：.../target/{debug,release} 或 .../target/<triple>/{debug,release}
    let dir_name = dir.file_name().and_then(|n| n.to_str())?;
    let is_profile_dir =
        dir_name.eq_ignore_ascii_case("debug") || dir_name.eq_ignore_ascii_case("release");
    if is_profile_dir {
        if let Some(parent) = dir.parent() {
            if parent
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("target"))
            {
                if let Some(repo_root) = parent.parent() {
                    if repo_root.join("Cargo.toml").is_file() {
                        return Some(repo_root.to_path_buf());
                    }
                }
            } else if let Some(grandparent) = parent.parent() {
                if grandparent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("target"))
                {
                    if let Some(repo_root) = grandparent.parent() {
                        if repo_root.join("Cargo.toml").is_file() {
                            return Some(repo_root.to_path_buf());
                        }
                    }
                }
            }
        }
    }

    // 兼容 `cargo test` 产生的 `.../target/{debug,release}/deps/<test_bin>`
    if dir_name.eq_ignore_ascii_case("deps") {
        if let Some(profile_dir) = dir.parent() {
            let p_name = profile_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if p_name.eq_ignore_ascii_case("debug") || p_name.eq_ignore_ascii_case("release") {
                if let Some(target_dir) = profile_dir.parent() {
                    if target_dir
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case("target"))
                    {
                        if let Some(repo_root) = target_dir.parent() {
                            if repo_root.join("Cargo.toml").is_file() {
                                return Some(repo_root.to_path_buf());
                            }
                        }
                    }
                }
            }
        }
    }

    None
}

fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).and_then(|val| {
        let s = val.to_string_lossy();
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(trimmed))
        }
    })
}

/// 跨平台默认威胁情报缓存目录解析：
/// 1. 优先读取 `PHISHPROBE_CACHE_DIR` 环境变量；
/// 2. 其次兼容便携模式（`.portable`）或开发目录（`target/{debug,release}`）；
/// 3. 否则使用操作系统标准用户可写缓存目录（避免 Android `/`、macOS `.app` 或系统目录只读崩溃）。
pub fn default_cache_dir() -> PathBuf {
    if let Some(override_dir) = non_empty_env_path("PHISHPROBE_CACHE_DIR") {
        return override_dir;
    }
    if let Some(root) = resolve_portable_or_dev_root() {
        return root.join(".phishprobe_cache");
    }
    platform_cache_dir()
}

/// 跨平台默认历史报告保存目录解析：
/// 1. 优先读取 `PHISHPROBE_REPORT_DIR` 环境变量；
/// 2. 其次兼容便携模式（`.portable`）或开发目录（`target/{debug,release}`）；
/// 3. 否则使用操作系统标准用户可写数据目录。
pub fn default_report_dir() -> PathBuf {
    if let Some(override_dir) = non_empty_env_path("PHISHPROBE_REPORT_DIR") {
        return override_dir;
    }
    if let Some(root) = resolve_portable_or_dev_root() {
        return root.join("reports");
    }
    platform_report_dir()
}

fn platform_cache_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = non_empty_env_path("LOCALAPPDATA") {
            return local.join("phishprobe").join("cache");
        }
        if let Some(home) = non_empty_env_path("USERPROFILE") {
            return home.join(".phishprobe").join("cache");
        }
        std::env::temp_dir().join("phishprobe").join("cache")
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = non_empty_env_path("HOME") {
            return home.join("Library").join("Caches").join("phishprobe");
        }
        std::env::temp_dir().join("phishprobe").join("cache")
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        if let Some(xdg) = non_empty_env_path("XDG_CACHE_HOME") {
            return xdg.join("phishprobe");
        }
        if let Some(home) = non_empty_env_path("HOME") {
            return home.join(".cache").join("phishprobe");
        }
        std::env::temp_dir().join("phishprobe").join("cache")
    }
}

fn platform_report_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = non_empty_env_path("LOCALAPPDATA") {
            return local.join("phishprobe").join("reports");
        }
        if let Some(home) = non_empty_env_path("USERPROFILE") {
            return home.join(".phishprobe").join("reports");
        }
        std::env::temp_dir().join("phishprobe").join("reports")
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = non_empty_env_path("HOME") {
            return home
                .join("Library")
                .join("Application Support")
                .join("phishprobe")
                .join("reports");
        }
        std::env::temp_dir().join("phishprobe").join("reports")
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        if let Some(xdg) = non_empty_env_path("XDG_DATA_HOME") {
            return xdg.join("phishprobe").join("reports");
        }
        if let Some(home) = non_empty_env_path("HOME") {
            return home
                .join(".local")
                .join("share")
                .join("phishprobe")
                .join("reports");
        }
        std::env::temp_dir().join("phishprobe").join("reports")
    }
}

fn normalize_proxy_url(raw: &str, default_scheme: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(['"', '\'']);
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    if trimmed.contains("://") {
        Some(trimmed.to_string())
    } else {
        Some(format!("{default_scheme}://{trimmed}"))
    }
}

/// 解析 Windows 注册表 `ProxyServer` 值：
/// 同时支持单一 `127.0.0.1:7890` 与分协议 `http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892`。
pub fn parse_windows_proxy_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.contains('=') {
        return normalize_proxy_url(trimmed, "http");
    }

    let mut https_val: Option<&str> = None;
    let mut http_val: Option<&str> = None;
    let mut socks_val: Option<&str> = None;

    for part in trimmed.split(';') {
        let entry = part.trim();
        let Some((scheme, addr)) = entry.split_once('=') else {
            continue;
        };
        let addr = addr.trim();
        if addr.is_empty() {
            continue;
        }
        match scheme.trim().to_ascii_lowercase().as_str() {
            "https" => https_val = Some(addr),
            "http" => http_val = Some(addr),
            "socks" | "socks5" | "socks5h" => socks_val = Some(addr),
            _ => {}
        }
    }

    if let Some(v) = https_val {
        // Windows 分协议项中 `https=host:port` 表示代理 HTTPS 流量走该 HTTP CONNECT 代理端口
        return normalize_proxy_url(v, "http");
    }
    if let Some(v) = http_val {
        return normalize_proxy_url(v, "http");
    }
    if let Some(v) = socks_val {
        return normalize_proxy_url(v, "socks5h");
    }
    None
}

/// 解析 macOS `scutil --proxy` 文本输出。
pub fn parse_macos_scutil_proxy(output: &str) -> Option<String> {
    let mut http_enable = false;
    let mut http_host: Option<String> = None;
    let mut http_port: Option<String> = None;
    let mut https_enable = false;
    let mut https_host: Option<String> = None;
    let mut https_port: Option<String> = None;
    let mut socks_enable = false;
    let mut socks_host: Option<String> = None;
    let mut socks_port: Option<String> = None;

    for line in output.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "HTTPEnable" => http_enable = val == "1",
            "HTTPProxy" => http_host = Some(val.to_string()),
            "HTTPPort" => http_port = Some(val.to_string()),
            "HTTPSEnable" => https_enable = val == "1",
            "HTTPSProxy" => https_host = Some(val.to_string()),
            "HTTPSPort" => https_port = Some(val.to_string()),
            "SOCKSEnable" => socks_enable = val == "1",
            "SOCKSProxy" => socks_host = Some(val.to_string()),
            "SOCKSPort" => socks_port = Some(val.to_string()),
            _ => {}
        }
    }

    if https_enable {
        if let (Some(h), Some(p)) = (https_host, https_port) {
            if !h.is_empty() && p != "0" {
                return normalize_proxy_url(&format!("{h}:{p}"), "http");
            }
        }
    }
    if http_enable {
        if let (Some(h), Some(p)) = (http_host, http_port) {
            if !h.is_empty() && p != "0" {
                return normalize_proxy_url(&format!("{h}:{p}"), "http");
            }
        }
    }
    if socks_enable {
        if let (Some(h), Some(p)) = (socks_host, socks_port) {
            if !h.is_empty() && p != "0" {
                return normalize_proxy_url(&format!("{h}:{p}"), "socks5h");
            }
        }
    }
    None
}

fn detect_env_proxy() -> Option<String> {
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(key) {
            if let Some(norm) = normalize_proxy_url(&val, "http") {
                return Some(norm);
            }
        }
    }
    None
}

/// 三端统一系统代理自动探测：
/// 1. 优先读取大小写兼容的环境变量 (`HTTPS_PROXY`/`https_proxy`/`HTTP_PROXY`/`http_proxy`/`ALL_PROXY`)；
/// 2. Windows 探测注册表 `Internet Settings`（完整支持 `http=...;https=...` 分协议格式）；
/// 3. macOS 探测 `scutil --proxy`；
/// 4. Linux 探测 GNOME `gsettings` 手动代理配置。
pub fn detect_system_proxy() -> Option<String> {
    if let Some(env_p) = detect_env_proxy() {
        return Some(env_p);
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let output = std::process::Command::new("reg.exe")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut enabled = false;
        let mut server_raw: Option<String> = None;

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("ProxyEnable") && trimmed.contains("0x1") {
                enabled = true;
            } else if trimmed.starts_with("ProxyServer") {
                if let Some(idx) = trimmed.find("REG_SZ") {
                    let rest = trimmed[idx + "REG_SZ".len()..].trim();
                    if !rest.is_empty() {
                        server_raw = Some(rest.to_string());
                    }
                } else if let Some(val) = trimmed.split_whitespace().last() {
                    if !val.is_empty() {
                        server_raw = Some(val.to_string());
                    }
                }
            }
        }
        if !enabled {
            return None;
        }
        server_raw.as_deref().and_then(parse_windows_proxy_server)
    }

    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("scutil")
            .arg("--proxy")
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        parse_macos_scutil_proxy(&text)
    }

    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "android")))]
    {
        let mode_out = std::process::Command::new("gsettings")
            .args(["get", "org.gnome.system.proxy", "mode"])
            .output()
            .ok()?;
        if !mode_out.status.success() {
            return None;
        }
        let mode = String::from_utf8_lossy(&mode_out.stdout)
            .trim()
            .trim_matches('\'')
            .to_string();
        if mode != "manual" {
            return None;
        }
        for (schema, default_scheme) in [
            ("org.gnome.system.proxy.https", "http"),
            ("org.gnome.system.proxy.http", "http"),
            ("org.gnome.system.proxy.socks", "socks5h"),
        ] {
            let host_out = std::process::Command::new("gsettings")
                .args(["get", schema, "host"])
                .output()
                .ok();
            let port_out = std::process::Command::new("gsettings")
                .args(["get", schema, "port"])
                .output()
                .ok();
            if let (Some(ho), Some(po)) = (host_out, port_out) {
                if ho.status.success() && po.status.success() {
                    let host = String::from_utf8_lossy(&ho.stdout)
                        .trim()
                        .trim_matches('\'')
                        .to_string();
                    let port: u16 = String::from_utf8_lossy(&po.stdout)
                        .trim()
                        .parse()
                        .unwrap_or(0);
                    if !host.is_empty() && port > 0 {
                        return normalize_proxy_url(&format!("{host}:{port}"), default_scheme);
                    }
                }
            }
        }
        None
    }

    #[cfg(target_os = "android")]
    {
        None
    }
}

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
    pub enable_perimeter_audit: bool,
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
            feed_cache_dir: default_cache_dir(),
            enable_online_feeds: true,
            enable_perimeter_audit: true,
            vt_api_key: std::env::var("VT_API_KEY")
                .ok()
                .filter(|v| !v.trim().is_empty()),
        }
    }
}

impl ScanConfig {
    pub fn builder() -> ScanConfigBuilder {
        ScanConfigBuilder {
            inner: Self::default(),
        }
    }

    /// 获取规范化后的非空缓存目录路径（辅助方法）。
    pub fn cache_dir(&self) -> &Path {
        &self.feed_cache_dir
    }
}

#[derive(Debug, Clone)]
pub struct ScanConfigBuilder {
    inner: ScanConfig,
}

impl ScanConfigBuilder {
    pub fn offline(mut self, offline: bool) -> Self {
        self.inner.offline = offline;
        self
    }

    pub fn allow_private(mut self, allow_private: bool) -> Self {
        self.inner.allow_private = allow_private;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.inner.timeout = timeout.clamp(Duration::from_secs(1), Duration::from_secs(30));
        self
    }

    pub fn max_hops(mut self, max_hops: usize) -> Self {
        self.inner.max_hops = max_hops.clamp(1, 20);
        self
    }

    pub fn max_body_bytes(mut self, bytes: usize) -> Self {
        self.inner.max_body_bytes = bytes.clamp(4 * 1024, 4 * 1024 * 1024);
        self
    }

    pub fn proxy_url(mut self, proxy_url: Option<String>) -> Self {
        self.inner.proxy_url = proxy_url.filter(|p| !p.trim().is_empty());
        self
    }

    pub fn rules_path(mut self, rules_path: Option<PathBuf>) -> Self {
        self.inner.rules_path = rules_path;
        self
    }

    pub fn feed_cache_dir(mut self, dir: PathBuf) -> Self {
        self.inner.feed_cache_dir = dir;
        self
    }

    pub fn enable_online_feeds(mut self, enabled: bool) -> Self {
        self.inner.enable_online_feeds = enabled;
        self
    }

    pub fn enable_perimeter_audit(mut self, enabled: bool) -> Self {
        self.inner.enable_perimeter_audit = enabled;
        self
    }

    pub fn vt_api_key(mut self, key: Option<String>) -> Self {
        self.inner.vt_api_key = key.filter(|v| !v.trim().is_empty());
        self
    }

    pub fn build(self) -> ScanConfig {
        self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_per_protocol_and_simple_proxy_strings() {
        assert_eq!(
            parse_windows_proxy_server("127.0.0.1:7890"),
            Some("http://127.0.0.1:7890".to_string())
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7891;ftp=127.0.0.1:21"),
            Some("http://127.0.0.1:7891".to_string())
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:8080"),
            Some("http://127.0.0.1:8080".to_string())
        );
        assert_eq!(
            parse_windows_proxy_server("socks=127.0.0.1:1080"),
            Some("socks5h://127.0.0.1:1080".to_string())
        );
        assert_eq!(parse_windows_proxy_server("   "), None);
    }

    #[test]
    fn parses_macos_scutil_proxy_output() {
        let sample = r#"
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7891
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 0
}
"#;
        assert_eq!(
            parse_macos_scutil_proxy(sample),
            Some("http://127.0.0.1:7891".to_string())
        );

        let disabled = "<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n}\n";
        assert_eq!(parse_macos_scutil_proxy(disabled), None);
    }
}
