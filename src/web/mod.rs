//! 本地安全 HTTP/JSON 桌面与移动端工作台服务（仅绑定 `127.0.0.1`）。
//!
//! 模块划分：
//! - `http`：硬化 HTTP/1.1 协议解析（RFC 9112）、写响应与 `Host`/`Origin`/`Sec-Fetch-Site` 边界校验；
//! - `browser`：跨平台 Chromium 探测、安全拉起（零 `cmd /C start`）、Profile 治理与原生弹窗；
//! - `mod`：会话状态机、路由分发、动态空闲超时、异步报告落盘与优雅排空关闭。

pub mod browser;
mod http;

pub use http::{is_valid_host_header, is_valid_origin_header};

use crate::analyzers::brand_zh::BrandRules;
use crate::analyzers::feeds::update_urlhaus_feed;
use crate::config::ScanConfig;
use crate::engine::ProbeEngine;
use crate::eval::run_offline_eval;
use crate::report::html::{render_batch_html, render_single_html, report_sandbox_csp_header};
use anyhow::{anyhow, Result};
use chrono::{DateTime, Local};
use http::{
    build_safe_root_redirect, constant_time_eq, extract_cookie_value, forbidden_html_page,
    is_valid_fetch_site, json_bytes, read_http_request, write_http_response,
    write_http_response_with_policy, ParsedHttpRequest,
};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex, RwLock, Semaphore};

const DESKTOP_UI_HTML: &str = include_str!("ui.html");
const DESKTOP_APP_CSS: &str = include_str!("app.css");
const DESKTOP_APP_JS: &str = include_str!("app.js");
const DESKTOP_FAVICON_SVG: &str = include_str!("favicon.svg");
const DESKTOP_FAVICON_ICO: &[u8] = include_bytes!("../../assets/phishprobe.ico");
const DESKTOP_ICON_32_PNG: &[u8] = include_bytes!("icon-32.png");
const DESKTOP_ICON_192_PNG: &[u8] = include_bytes!("icon-192.png");

const DRAIN_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_BATCH_WEB_URLS: usize = 200;
const MAX_CONCURRENT_CONNS: usize = 64;
const MAX_CONCURRENT_BATCH_JOBS: usize = 2;
const RATE_LIMIT_WINDOW_SECS: u64 = 10;
const RATE_LIMIT_MAX_REQS: usize = 120;
const COOKIE_NAME: &str = "phishprobe_sid";
const STALE_FEED_HOURS: u64 = 72;

#[derive(Debug, Clone, Default)]
struct FeedCacheSnapshot {
    entries: usize,
    updated_at: Option<String>,
    modified_system_time: Option<SystemTime>,
}

impl FeedCacheSnapshot {
    fn age_and_stale(&self) -> (Option<u64>, bool) {
        let age_hours = self.modified_system_time.and_then(|st| {
            SystemTime::now()
                .duration_since(st)
                .ok()
                .map(|d| d.as_secs() / 3600)
        });
        let stale = age_hours.is_some_and(|h| h >= STALE_FEED_HOURS);
        (age_hours, stale)
    }
}

#[derive(Clone)]
pub struct WebServerState {
    pub bound_port: u16,
    pub bootstrap_code: Arc<Mutex<Option<String>>>,
    pub session_cookie: String,
    pub csrf_token: String,
    pub engine: Arc<ProbeEngine>,
    pub rules: Arc<BrandRules>,
    pub cache_dir: PathBuf,
    pub report_dir: PathBuf,
    pub canonical_report_dir: PathBuf,
    pub default_proxy: Option<String>,
    pub shutdown_tx: watch::Sender<bool>,
    pub rate_limiter: Arc<Mutex<VecDeque<Instant>>>,
    pub batch_limiter: Arc<Semaphore>,
    pub update_feeds_lock: Arc<Mutex<()>>,
    feed_snapshot: Arc<RwLock<FeedCacheSnapshot>>,
    pub last_activity_epoch: Arc<AtomicU64>,
    pub idle_timeout_secs: Arc<AtomicU64>,
    pub handled_requests: Arc<AtomicU64>,
}

#[derive(Debug, Serialize)]
struct StatusResponse {
    version: String,
    feed_entries: usize,
    feed_updated_at: Option<String>,
    feed_age_hours: Option<u64>,
    feed_stale: bool,
    report_count: usize,
    proxy_detected: bool,
    cache_dir: String,
    report_dir: String,
}

#[derive(Debug, Deserialize)]
struct ScanRequest {
    url: String,
    #[serde(default)]
    offline: bool,
    #[serde(default = "default_true")]
    include_perimeter: bool,
    #[serde(default)]
    use_system_proxy: bool,
    #[serde(default = "default_timeout")]
    timeout_secs: u64,
}

#[derive(Debug, Deserialize)]
struct BatchRequest {
    urls: Vec<String>,
    #[serde(default)]
    offline: bool,
    #[serde(default)]
    use_system_proxy: bool,
    #[serde(default = "default_concurrency")]
    concurrency: usize,
}

#[derive(Debug, Serialize)]
struct ReportFileItem {
    name: String,
    size_bytes: u64,
    modified_at: String,
}

fn default_true() -> bool {
    true
}

fn default_timeout() -> u64 {
    6
}

fn default_concurrency() -> usize {
    12
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 生成 256-bit 操作系统加密级随机 Hex Token（基于 `getrandom`，严格 fail-closed，绝不降级到时间戳或 PID）。
pub fn try_generate_session_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| anyhow!("操作系统加密随机数生成器 (CSPRNG) 不可用: {e}"))?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// 生成 256-bit 加密级随机 Hex Token（fail-closed：若系统 CSPRNG 故障则中止而非生成弱凭证）。
pub fn generate_session_token() -> String {
    try_generate_session_token().expect("OS CSPRNG unavailable")
}

fn random_hex_4() -> Result<String> {
    let mut bytes = [0u8; 2];
    getrandom::getrandom(&mut bytes).map_err(|e| anyhow!("CSPRNG 不可用: {e}"))?;
    Ok(format!("{:02x}{:02x}", bytes[0], bytes[1]))
}

/// 严格校验历史报告文件名：仅允许 `[A-Za-z0-9._-]`、禁止 `..`、禁止前导点、禁止 Windows 保留设备名且必须以 `.html` 结尾。
pub fn is_safe_report_filename(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || !name.ends_with(".html") {
        return false;
    }
    if name.contains("..") || name.starts_with('.') {
        return false;
    }
    let stem = name.trim_end_matches(".html").to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub struct RunningServer {
    pub addr: SocketAddr,
    /// 供程序化/API 调用测试或前端 CSRF 使用的凭证
    pub token: String,
    /// 浏览器首次打开使用的一次性引导地址（进入后自动 302 剥离参数并下发 HttpOnly Cookie）
    pub url: String,
    pub handle: tokio::task::JoinHandle<()>,
    bootstrap_code: Arc<Mutex<Option<String>>>,
    shutdown_tx: watch::Sender<bool>,
    handled_requests: Arc<AtomicU64>,
    last_activity_epoch: Arc<AtomicU64>,
    idle_timeout_secs: Arc<AtomicU64>,
}

impl RunningServer {
    /// 在不关闭监听端口的前提下签发新的一次性引导码（供 Android Activity/Cookie 重建场景调用）。
    pub async fn reissue_bootstrap_url(&self) -> String {
        let fresh = generate_session_token();
        *self.bootstrap_code.lock().await = Some(fresh.clone());
        format!("http://127.0.0.1:{}/?auth={fresh}", self.addr.port())
    }

    /// 返回自服务启动以来已收到的请求总数（用于桌面端判断浏览器是否真正连接过）。
    pub fn handled_request_count(&self) -> u64 {
        self.handled_requests.load(Ordering::Relaxed)
    }

    /// 在运行期间动态启用（或更新）真正的无活动空闲自动退出阈值（供桌面端单实例移交降级场景使用）。
    pub fn enable_idle_timeout(&self, timeout: Duration) {
        let secs = timeout.as_secs().max(1);
        self.last_activity_epoch
            .store(now_epoch_secs(), Ordering::Relaxed);
        self.idle_timeout_secs.store(secs, Ordering::Relaxed);
    }

    /// 触发优雅关闭并等待在途请求排空。
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(4), self.handle).await;
    }

    /// 非消费式触发优雅关闭信号（用于 `tokio::select!` 场景后仍需 await `self.handle`）。
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// 启动本地安全桌面服务。`idle_timeout` 不为 `None` 时，超时无活动将自动优雅退出（防幽灵进程）。
pub async fn start_local_server(
    port: u16,
    base_cfg: ScanConfig,
    rules: BrandRules,
    report_dir: PathBuf,
    default_proxy: Option<String>,
) -> Result<RunningServer> {
    start_local_server_with_idle(port, base_cfg, rules, report_dir, default_proxy, None).await
}

pub async fn start_local_server_with_idle(
    port: u16,
    base_cfg: ScanConfig,
    rules: BrandRules,
    report_dir: PathBuf,
    default_proxy: Option<String>,
    idle_timeout: Option<Duration>,
) -> Result<RunningServer> {
    crate::install_crypto_provider();
    tokio::fs::create_dir_all(&report_dir).await?;
    let canonical_report_dir = tokio::fs::canonicalize(&report_dir)
        .await
        .unwrap_or_else(|_| report_dir.clone());

    let cache_dir = base_cfg.feed_cache_dir.clone();
    let rules_arc = Arc::new(rules);
    let engine = Arc::new(ProbeEngine::with_shared(base_cfg, Arc::clone(&rules_arc)));
    let initial_snapshot = inspect_feed_cache_async(&cache_dir).await;

    let bootstrap_code = try_generate_session_token()?;
    let session_cookie = try_generate_session_token()?;
    let csrf_token = try_generate_session_token()?;

    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let addr = listener.local_addr()?;
    let bound_port = addr.port();

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let last_activity = Arc::new(AtomicU64::new(now_epoch_secs()));
    let idle_timeout_secs = Arc::new(AtomicU64::new(
        idle_timeout.map(|d| d.as_secs().max(1)).unwrap_or(0),
    ));
    let handled_requests = Arc::new(AtomicU64::new(0));
    let bootstrap_arc = Arc::new(Mutex::new(Some(bootstrap_code.clone())));

    let state = WebServerState {
        bound_port,
        bootstrap_code: Arc::clone(&bootstrap_arc),
        session_cookie,
        csrf_token: csrf_token.clone(),
        engine,
        rules: rules_arc,
        cache_dir,
        report_dir,
        canonical_report_dir,
        default_proxy,
        shutdown_tx: shutdown_tx.clone(),
        rate_limiter: Arc::new(Mutex::new(VecDeque::with_capacity(RATE_LIMIT_MAX_REQS))),
        batch_limiter: Arc::new(Semaphore::new(MAX_CONCURRENT_BATCH_JOBS)),
        update_feeds_lock: Arc::new(Mutex::new(())),
        feed_snapshot: Arc::new(RwLock::new(initial_snapshot)),
        last_activity_epoch: Arc::clone(&last_activity),
        idle_timeout_secs: Arc::clone(&idle_timeout_secs),
        handled_requests: Arc::clone(&handled_requests),
    };

    // 动态空闲超时监视器：通过同一个 watch 通道统一退出，支持运行期动态开启空闲超时
    let idle_handle = {
        let tx_clone = shutdown_tx.clone();
        let mut rx_clone = shutdown_tx.subscribe();
        let act_clone = Arc::clone(&last_activity);
        let limit_clone = Arc::clone(&idle_timeout_secs);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(15));
            loop {
                tokio::select! {
                    _ = rx_clone.changed() => {
                        if *rx_clone.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let max_secs = limit_clone.load(Ordering::Relaxed);
                        if max_secs == 0 {
                            continue;
                        }
                        let elapsed = now_epoch_secs().saturating_sub(act_clone.load(Ordering::Relaxed));
                        if elapsed >= max_secs {
                            let _ = tx_clone.send(true);
                            break;
                        }
                    }
                }
            }
        })
    };

    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let (stream, _peer) = match accept_res {
                        Ok(pair) => pair,
                        Err(_) => {
                            // 遇到 EMFILE / 瞬时系统错误时退避 50ms，杜绝紧循环打满 CPU
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = state.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_connection(stream, st).await;
                    });
                }
            }
        }

        // 优雅排空在途请求（等待全部连接许可归还，最多 3 秒）
        let _ = tokio::time::timeout(
            DRAIN_SHUTDOWN_TIMEOUT,
            conn_sem.acquire_many(MAX_CONCURRENT_CONNS as u32),
        )
        .await;

        idle_handle.abort();
    });

    let url = format!("http://127.0.0.1:{bound_port}/?auth={bootstrap_code}");
    Ok(RunningServer {
        addr,
        token: csrf_token,
        url,
        handle,
        bootstrap_code: bootstrap_arc,
        shutdown_tx,
        handled_requests,
        last_activity_epoch: last_activity,
        idle_timeout_secs,
    })
}

fn is_background_poll_request(req: &ParsedHttpRequest) -> bool {
    req.method == "GET"
        && req.path == "/api/status"
        && req.query.get("poll").is_some_and(|v| v == "1")
}

fn touch_activity(state: &WebServerState) {
    state
        .last_activity_epoch
        .store(now_epoch_secs(), Ordering::Relaxed);
}

fn has_valid_session_cookie(req: &ParsedHttpRequest, state: &WebServerState) -> bool {
    extract_cookie_value(&req.headers, COOKIE_NAME)
        .is_some_and(|v| constant_time_eq(v.as_bytes(), state.session_cookie.as_bytes()))
}

fn check_api_auth(req: &ParsedHttpRequest, state: &WebServerState) -> bool {
    if !is_valid_host_header(&req.headers, state.bound_port) {
        return false;
    }
    if !is_valid_fetch_site(&req.headers) {
        return false;
    }
    if let Some(origin) = req.headers.get("origin") {
        if !is_valid_origin_header(origin, state.bound_port) {
            return false;
        }
    }
    let csrf_ok = req
        .headers
        .get("x-phishprobe-token")
        .is_some_and(|t| constant_time_eq(t.as_bytes(), state.csrf_token.as_bytes()));
    if !csrf_ok {
        return false;
    }
    // 浏览器上下文必须同时携带 HttpOnly Cookie；非浏览器客户端（无 Origin 且无 Cookie）允许仅凭 CSRF Token 调用
    if req.headers.contains_key("origin") || req.headers.contains_key("cookie") {
        return has_valid_session_cookie(req, state);
    }
    true
}

async fn check_rate_limit(state: &WebServerState) -> bool {
    let mut guard = state.rate_limiter.lock().await;
    let now = Instant::now();
    let window = Duration::from_secs(RATE_LIMIT_WINDOW_SECS);
    while guard
        .front()
        .is_some_and(|&t| now.duration_since(t) > window)
    {
        guard.pop_front();
    }
    if guard.len() >= RATE_LIMIT_MAX_REQS {
        return false;
    }
    guard.push_back(now);
    true
}

async fn inspect_feed_cache_async(cache_dir: &Path) -> FeedCacheSnapshot {
    let path = cache_dir.join("urlhaus_online.txt");
    let Ok(meta) = tokio::fs::metadata(&path).await else {
        return FeedCacheSnapshot::default();
    };
    let modified = meta.modified().ok();
    let updated_at = modified.map(|st| {
        let dt: DateTime<Local> = st.into();
        dt.format("%Y-%m-%d %H:%M").to_string()
    });
    let entries = tokio::fs::read_to_string(&path)
        .await
        .map(|raw| {
            raw.lines()
                .filter(|l| {
                    let t = l.trim();
                    !t.is_empty() && !t.starts_with('#') && !t.starts_with('!')
                })
                .count()
        })
        .unwrap_or(0);
    FeedCacheSnapshot {
        entries,
        updated_at,
        modified_system_time: modified,
    }
}

async fn list_report_files_async(report_dir: &Path) -> Vec<ReportFileItem> {
    let Ok(mut dir) = tokio::fs::read_dir(report_dir).await else {
        return Vec::new();
    };
    let mut items: Vec<(SystemTime, ReportFileItem)> = Vec::new();
    while let Ok(Some(entry)) = dir.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_safe_report_filename(&name) {
            continue;
        }
        let Ok(sym_meta) = tokio::fs::symlink_metadata(entry.path()).await else {
            continue;
        };
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            continue;
        }
        let modified = sym_meta.modified().unwrap_or(UNIX_EPOCH);
        let dt: DateTime<Local> = modified.into();
        items.push((
            modified,
            ReportFileItem {
                name,
                size_bytes: sym_meta.len(),
                modified_at: dt.format("%Y-%m-%d %H:%M:%S").to_string(),
            },
        ));
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.0));
    items.into_iter().map(|(_, item)| item).take(100).collect()
}

/// 原子写入归档报告（毫秒时间戳 + 随机 hex 防同秒碰撞，`.tmp` -> `rename` 防半写损坏）。
async fn save_report_atomically(report_dir: &Path, prefix: &str, html: &str) -> Option<String> {
    let suffix = random_hex_4().ok()?;
    let filename = format!(
        "{prefix}_{}_{suffix}.html",
        Local::now().format("%Y%m%d_%H%M%S_%3f")
    );
    let tmp_name = format!(".tmp_{filename}_{suffix}");
    let tmp_path = report_dir.join(tmp_name);
    let final_path = report_dir.join(&filename);

    if tokio::fs::write(&tmp_path, html.as_bytes()).await.is_err() {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return None;
    }
    if tokio::fs::rename(&tmp_path, &final_path).await.is_err() {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return None;
    }
    Some(filename)
}

async fn handle_connection(mut stream: TcpStream, state: WebServerState) -> std::io::Result<()> {
    state.handled_requests.fetch_add(1, Ordering::Relaxed);

    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err((code, msg)) => {
            let body = json_bytes(&serde_json::json!({ "error": msg }));
            return write_http_response(
                &mut stream,
                code,
                "application/json; charset=utf-8",
                "",
                &body,
            )
            .await;
        }
    };

    if !is_valid_host_header(&req.headers, state.bound_port) {
        return write_http_response(
            &mut stream,
            403,
            "text/plain; charset=utf-8",
            "",
            b"Forbidden host",
        )
        .await;
    }

    // 仅对真实用户交互刷新活跃时间；前端后台心跳 GET /api/status?poll=1 不重置空闲计时器
    if !is_background_poll_request(&req) {
        touch_activity(&state);
    }

    if !check_rate_limit(&state).await {
        let body = json_bytes(&serde_json::json!({ "error": "请求过于频繁，请稍后再试" }));
        return write_http_response(
            &mut stream,
            429,
            "application/json; charset=utf-8",
            "",
            &body,
        )
        .await;
    }

    // 0. 公开只读品牌图标资产（确保浏览器窗口标题栏、任务栏与书签无需 Cookie 即可稳定加载，避免回退为灰色地球）
    if req.method == "GET" {
        let cache_hdr = "Cache-Control: public, max-age=86400\r\n";
        match req.path.as_str() {
            "/favicon.svg" => {
                return write_http_response(
                    &mut stream,
                    200,
                    "image/svg+xml; charset=utf-8",
                    cache_hdr,
                    DESKTOP_FAVICON_SVG.as_bytes(),
                )
                .await;
            }
            "/favicon.ico" => {
                return write_http_response(
                    &mut stream,
                    200,
                    "image/x-icon",
                    cache_hdr,
                    DESKTOP_FAVICON_ICO,
                )
                .await;
            }
            "/assets/icon-32.png" => {
                return write_http_response(
                    &mut stream,
                    200,
                    "image/png",
                    cache_hdr,
                    DESKTOP_ICON_32_PNG,
                )
                .await;
            }
            "/assets/icon-192.png" => {
                return write_http_response(
                    &mut stream,
                    200,
                    "image/png",
                    cache_hdr,
                    DESKTOP_ICON_192_PNG,
                )
                .await;
            }
            _ => {}
        }
    }

    // 1. 首页与一次性引导认证兑换（Cookie 优先：已持合法 Cookie 时直接 302 回 `/` 保留白名单 `?url=`，不报 403）
    if req.method == "GET" && (req.path == "/" || req.path == "/index.html") {
        let has_cookie = has_valid_session_cookie(&req, &state);
        if let Some(code) = req.query.get("auth") {
            let target = build_safe_root_redirect(&req.query);
            if has_cookie {
                let extra = format!("Location: {target}\r\n");
                return write_http_response(
                    &mut stream,
                    302,
                    "text/plain; charset=utf-8",
                    &extra,
                    b"Redirecting...",
                )
                .await;
            }
            let mut boot = state.bootstrap_code.lock().await;
            let matched = boot
                .as_deref()
                .is_some_and(|expected| constant_time_eq(code.as_bytes(), expected.as_bytes()));
            if matched {
                *boot = None;
                let extra = format!(
                    "Location: {target}\r\nSet-Cookie: {COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/\r\n",
                    state.session_cookie
                );
                return write_http_response(
                    &mut stream,
                    302,
                    "text/plain; charset=utf-8",
                    &extra,
                    b"Redirecting...",
                )
                .await;
            }
            let html = forbidden_html_page(
                "一次性引导凭证已失效或无效",
                "为防止凭证在浏览器历史中被重放，引导链接仅允许使用一次。",
            );
            return write_http_response(
                &mut stream,
                403,
                "text/html; charset=utf-8",
                "",
                html.as_bytes(),
            )
            .await;
        }

        if !has_cookie {
            let html = forbidden_html_page(
                "未检测到有效会话凭证",
                "本地工作台需要有效会话 Cookie 方可访问。",
            );
            return write_http_response(
                &mut stream,
                403,
                "text/html; charset=utf-8",
                "",
                html.as_bytes(),
            )
            .await;
        }

        let html = DESKTOP_UI_HTML
            .replace("__PHISHPROBE_TOKEN__", &state.csrf_token)
            .replace("__PHISHPROBE_VERSION__", env!("CARGO_PKG_VERSION"));
        return write_http_response(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            "",
            html.as_bytes(),
        )
        .await;
    }

    // 2. 独立静态资产路由（消除主页面 CSP 'unsafe-inline'）
    if req.method == "GET" && (req.path == "/assets/app.css" || req.path == "/assets/app.js") {
        if !has_valid_session_cookie(&req, &state) {
            return write_http_response(
                &mut stream,
                403,
                "text/plain; charset=utf-8",
                "",
                b"Forbidden",
            )
            .await;
        }
        if req.path == "/assets/app.css" {
            return write_http_response(
                &mut stream,
                200,
                "text/css; charset=utf-8",
                "",
                DESKTOP_APP_CSS.as_bytes(),
            )
            .await;
        }
        return write_http_response(
            &mut stream,
            200,
            "application/javascript; charset=utf-8",
            "",
            DESKTOP_APP_JS.as_bytes(),
        )
        .await;
    }

    // 3. 历史 HTML 报告预览（Cookie 鉴权 + 拒绝 symlink + canonicalize 越界校验 + 独立沙箱 CSP）
    if req.method == "GET" && req.path.starts_with("/reports/") {
        if !has_valid_session_cookie(&req, &state) {
            let html = forbidden_html_page(
                "未授权查看历史报告",
                "请先返回工作台建立有效本地会话后再打开归档报告。",
            );
            return write_http_response(
                &mut stream,
                403,
                "text/html; charset=utf-8",
                "",
                html.as_bytes(),
            )
            .await;
        }
        let raw_filename = &req.path["/reports/".len()..];
        let decoded_filename = percent_decode_str(raw_filename).decode_utf8_lossy();
        if !is_safe_report_filename(raw_filename) || !is_safe_report_filename(&decoded_filename) {
            return write_http_response(
                &mut stream,
                400,
                "text/plain; charset=utf-8",
                "",
                b"Invalid report filename",
            )
            .await;
        }
        let candidate = state.report_dir.join(raw_filename);
        let sym_meta = match tokio::fs::symlink_metadata(&candidate).await {
            Ok(m) => m,
            Err(_) => {
                return write_http_response(
                    &mut stream,
                    404,
                    "text/plain; charset=utf-8",
                    "",
                    b"Report not found",
                )
                .await;
            }
        };
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            return write_http_response(
                &mut stream,
                403,
                "text/plain; charset=utf-8",
                "",
                b"Forbidden report target",
            )
            .await;
        }
        let Ok(canon_file) = tokio::fs::canonicalize(&candidate).await else {
            return write_http_response(
                &mut stream,
                404,
                "text/plain; charset=utf-8",
                "",
                b"Report not found",
            )
            .await;
        };
        if !canon_file.starts_with(&state.canonical_report_dir) {
            return write_http_response(
                &mut stream,
                403,
                "text/plain; charset=utf-8",
                "",
                b"Forbidden report path",
            )
            .await;
        }

        match tokio::fs::read(&canon_file).await {
            Ok(bytes) => {
                let sandbox_csp = report_sandbox_csp_header();
                return write_http_response_with_policy(
                    &mut stream,
                    200,
                    "text/html; charset=utf-8",
                    &sandbox_csp,
                    "SAMEORIGIN",
                    "",
                    &bytes,
                )
                .await;
            }
            Err(_) => {
                return write_http_response(
                    &mut stream,
                    404,
                    "text/plain; charset=utf-8",
                    "",
                    b"Report not found",
                )
                .await;
            }
        }
    }

    // 4. 所有 /api/* 接口强制鉴权
    if req.path.starts_with("/api/") {
        if !check_api_auth(&req, &state) {
            let body = json_bytes(&serde_json::json!({ "error": "Unauthorized" }));
            return write_http_response(
                &mut stream,
                403,
                "application/json; charset=utf-8",
                "",
                &body,
            )
            .await;
        }

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/status") => {
                let snap = state.feed_snapshot.read().await.clone();
                let (feed_age_hours, feed_stale) = snap.age_and_stale();
                let reports = list_report_files_async(&state.report_dir).await;
                let resp = StatusResponse {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    feed_entries: snap.entries,
                    feed_updated_at: snap.updated_at,
                    feed_age_hours,
                    feed_stale,
                    report_count: reports.len(),
                    proxy_detected: state.default_proxy.is_some(),
                    cache_dir: state.cache_dir.display().to_string(),
                    report_dir: state.report_dir.display().to_string(),
                };
                return write_http_response(
                    &mut stream,
                    200,
                    "application/json; charset=utf-8",
                    "",
                    &json_bytes(&resp),
                )
                .await;
            }

            ("GET", "/api/reports") => {
                let reports = list_report_files_async(&state.report_dir).await;
                return write_http_response(
                    &mut stream,
                    200,
                    "application/json; charset=utf-8",
                    "",
                    &json_bytes(&serde_json::json!({ "reports": reports })),
                )
                .await;
            }

            ("POST", "/api/scan") => {
                let parsed: ScanRequest = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        let body =
                            json_bytes(&serde_json::json!({ "error": format!("无效请求体：{e}") }));
                        return write_http_response(
                            &mut stream,
                            400,
                            "application/json; charset=utf-8",
                            "",
                            &body,
                        )
                        .await;
                    }
                };

                let mut cfg = state.engine.config().clone();
                cfg.offline = parsed.offline;
                cfg.enable_perimeter_audit = parsed.include_perimeter;
                cfg.timeout = Duration::from_secs(parsed.timeout_secs.clamp(2, 20));
                cfg.proxy_url = if !parsed.offline && parsed.use_system_proxy {
                    state.default_proxy.clone()
                } else {
                    None
                };

                let report = state.engine.scan_url_with_config(&parsed.url, &cfg).await;
                touch_activity(&state);
                let prefix = if parsed.offline { "offline" } else { "report" };
                let html = render_single_html(&report);
                let saved_file = save_report_atomically(&state.report_dir, prefix, &html).await;

                let payload = serde_json::json!({
                    "report": report,
                    "report_file": saved_file,
                });
                return write_http_response(
                    &mut stream,
                    200,
                    "application/json; charset=utf-8",
                    "",
                    &json_bytes(&payload),
                )
                .await;
            }

            ("POST", "/api/batch") => {
                let Ok(_batch_permit) = Arc::clone(&state.batch_limiter).try_acquire_owned() else {
                    let body = json_bytes(&serde_json::json!({
                        "error": "已有 2 个批量扫描任务正在执行，请等待完成后再提交"
                    }));
                    return write_http_response(
                        &mut stream,
                        429,
                        "application/json; charset=utf-8",
                        "",
                        &body,
                    )
                    .await;
                };

                let parsed: BatchRequest = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        let body =
                            json_bytes(&serde_json::json!({ "error": format!("无效请求体：{e}") }));
                        return write_http_response(
                            &mut stream,
                            400,
                            "application/json; charset=utf-8",
                            "",
                            &body,
                        )
                        .await;
                    }
                };

                let urls: Vec<String> = parsed
                    .urls
                    .into_iter()
                    .map(|u| u.trim().to_string())
                    .filter(|u| !u.is_empty() && !u.starts_with('#'))
                    .take(MAX_BATCH_WEB_URLS)
                    .collect();

                if urls.is_empty() {
                    let body =
                        json_bytes(&serde_json::json!({ "error": "请输入至少 1 条有效 URL" }));
                    return write_http_response(
                        &mut stream,
                        400,
                        "application/json; charset=utf-8",
                        "",
                        &body,
                    )
                    .await;
                }

                let mut cfg = state.engine.config().clone();
                cfg.offline = parsed.offline;
                cfg.proxy_url = if !parsed.offline && parsed.use_system_proxy {
                    state.default_proxy.clone()
                } else {
                    None
                };

                let batch = state
                    .engine
                    .scan_batch_with_config(urls, parsed.concurrency.clamp(1, 32), &cfg)
                    .await;
                touch_activity(&state);

                let html = render_batch_html(&batch);
                let saved_file = save_report_atomically(&state.report_dir, "batch", &html).await;

                let payload = serde_json::json!({
                    "batch": batch,
                    "report_file": saved_file,
                });
                return write_http_response(
                    &mut stream,
                    200,
                    "application/json; charset=utf-8",
                    "",
                    &json_bytes(&payload),
                )
                .await;
            }

            ("POST", "/api/eval") => match run_offline_eval(None, &state.rules).await {
                Ok(summary) => {
                    touch_activity(&state);
                    return write_http_response(
                        &mut stream,
                        200,
                        "application/json; charset=utf-8",
                        "",
                        &json_bytes(&summary),
                    )
                    .await;
                }
                Err(e) => {
                    let body = json_bytes(&serde_json::json!({ "error": e.to_string() }));
                    return write_http_response(
                        &mut stream,
                        500,
                        "application/json; charset=utf-8",
                        "",
                        &body,
                    )
                    .await;
                }
            },

            ("POST", "/api/update-feeds") => {
                let Ok(_single_flight) = state.update_feeds_lock.try_lock() else {
                    let body = json_bytes(&serde_json::json!({
                        "error": "威胁情报库正在更新中，请稍候"
                    }));
                    return write_http_response(
                        &mut stream,
                        429,
                        "application/json; charset=utf-8",
                        "",
                        &body,
                    )
                    .await;
                };

                match update_urlhaus_feed(&state.cache_dir, state.default_proxy.as_deref()).await {
                    Ok(summary) => {
                        state.engine.reload_feeds().await;
                        let fresh_snap = inspect_feed_cache_async(&state.cache_dir).await;
                        *state.feed_snapshot.write().await = fresh_snap;
                        touch_activity(&state);

                        let payload = serde_json::json!({
                            "total_entries": summary.total_entries,
                            "source_counts": summary.source_counts,
                            "warnings": summary.warnings,
                        });
                        return write_http_response(
                            &mut stream,
                            200,
                            "application/json; charset=utf-8",
                            "",
                            &json_bytes(&payload),
                        )
                        .await;
                    }
                    Err(e) => {
                        let body = json_bytes(&serde_json::json!({ "error": e.to_string() }));
                        return write_http_response(
                            &mut stream,
                            500,
                            "application/json; charset=utf-8",
                            "",
                            &body,
                        )
                        .await;
                    }
                }
            }

            ("POST", "/api/shutdown") => {
                let _ = write_http_response(
                    &mut stream,
                    200,
                    "application/json; charset=utf-8",
                    "",
                    br#"{"ok":true}"#,
                )
                .await;
                let _ = state.shutdown_tx.send(true);
                return Ok(());
            }

            _ => {
                let body = json_bytes(&serde_json::json!({ "error": "Not found" }));
                return write_http_response(
                    &mut stream,
                    404,
                    "application/json; charset=utf-8",
                    "",
                    &body,
                )
                .await;
            }
        }
    }

    write_http_response(
        &mut stream,
        404,
        "text/plain; charset=utf-8",
        "",
        b"Not Found",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn report_filename_whitelist_blocks_traversal_and_reserved_names() {
        assert!(is_safe_report_filename(
            "report_20261229_112000_123_ab12.html"
        ));
        assert!(is_safe_report_filename("batch_20261229.html"));
        assert!(!is_safe_report_filename("../secret.html"));
        assert!(!is_safe_report_filename("sub/report.html"));
        assert!(!is_safe_report_filename("sub\\report.html"));
        assert!(!is_safe_report_filename("CON.html"));
        assert!(!is_safe_report_filename("nul.html"));
        assert!(!is_safe_report_filename("report.txt"));
        assert!(!is_safe_report_filename(".hidden.html"));
    }

    #[test]
    fn generates_64_char_hex_session_token() {
        let t1 = generate_session_token();
        let t2 = generate_session_token();
        assert_eq!(t1.len(), 64);
        assert!(t1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(t1, t2);
    }

    #[tokio::test]
    async fn web_server_hardening_assets_sandbox_csp_cookie_priority_and_reissue() {
        let tmp_reports = std::env::temp_dir().join(format!(
            "phishprobe_web_hardening_{}_{}",
            std::process::id(),
            random_hex_4().unwrap()
        ));
        let _ = tokio::fs::remove_dir_all(&tmp_reports).await;

        let cfg = ScanConfig::builder().offline(true).build();
        let server = start_local_server(0, cfg, BrandRules::builtin(), tmp_reports.clone(), None)
            .await
            .unwrap();
        let base = format!("http://127.0.0.1:{}", server.addr.port());
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 1. 引导换 Cookie，并保留 ?url= 分享参数
        let boot_with_url = format!("{}&url=https%3A%2F%2Fwww.ncepu.edu.cn%2F", server.url);
        let resp = client.get(&boot_with_url).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 302);
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(loc.starts_with("/?url=https"));
        let cookie_pair = resp
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 2. 已持合法 Cookie 再次访问过期 ?auth= 时应 302 回 / 而非 403
        let back_resp = client
            .get(&server.url)
            .header("Cookie", &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(back_resp.status().as_u16(), 302);
        assert_eq!(back_resp.headers().get("location").unwrap(), "/");

        // 3. 主页 CSP 不含 'unsafe-inline'，且 /assets/app.css 与 /assets/app.js 正常下发
        let home_resp = client
            .get(format!("{base}/"))
            .header("Cookie", &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(home_resp.status().as_u16(), 200);
        let csp = home_resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(!csp.contains("unsafe-inline"));
        assert!(csp.contains("frame-src 'self'"));

        let css_resp = client
            .get(format!("{base}/assets/app.css"))
            .header("Cookie", &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(css_resp.status().as_u16(), 200);
        let js_resp = client
            .get(format!("{base}/assets/app.js"))
            .header("Cookie", &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(js_resp.status().as_u16(), 200);

        // 4. 恶意跨端口 Origin 被拒绝 403
        let evil_origin = client
            .get(format!("{base}/api/status"))
            .header("Cookie", &cookie_pair)
            .header("X-Phishprobe-Token", &server.token)
            .header("Origin", "http://127.0.0.1:9999")
            .send()
            .await
            .unwrap();
        assert_eq!(evil_origin.status().as_u16(), 403);

        // 5. /reports/* 响应头强制下发无 allow-same-origin 的独立沙箱 CSP 且允许 SAMEORIGIN 抽屉嵌入
        let scan_json: serde_json::Value = client
            .post(format!("{base}/api/scan"))
            .header("Cookie", &cookie_pair)
            .header("X-Phishprobe-Token", &server.token)
            .json(&serde_json::json!({ "url": "https://www.ncepu.edu.cn/", "offline": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let report_file = scan_json["report_file"].as_str().unwrap();
        let rep_resp = client
            .get(format!("{base}/reports/{report_file}"))
            .header("Cookie", &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(rep_resp.status().as_u16(), 200);
        let rep_csp = rep_resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(rep_csp.contains("sandbox allow-scripts"));
        assert!(!rep_csp.contains("allow-same-origin"));
        assert_eq!(
            rep_resp.headers().get("x-frame-options").unwrap(),
            "SAMEORIGIN"
        );

        // 6. 无停服重签引导码可被新客户端兑换
        let fresh_url = server.reissue_bootstrap_url().await;
        assert_ne!(fresh_url, server.url);
        let fresh_resp = client.get(&fresh_url).send().await.unwrap();
        assert_eq!(fresh_resp.status().as_u16(), 302);

        // 7. 原始 TCP 测试：拒绝缺失 Host、重复 Content-Length 与 Transfer-Encoding: chunked
        for bad_raw in [
            "GET / HTTP/1.1\r\n\r\n",
            &format!("POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}", server.addr.port()),
            &format!("POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", server.addr.port()),
            &format!("POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: abc\r\n\r\n", server.addr.port()),
        ] {
            let mut s = TcpStream::connect(server.addr).await.unwrap();
            s.write_all(bad_raw.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out).await;
            let text = String::from_utf8_lossy(&out);
            assert!(
                text.starts_with("HTTP/1.1 400")
                    || text.starts_with("HTTP/1.1 403")
                    || text.starts_with("HTTP/1.1 501"),
                "unexpected response for bad request: {text}"
            );
        }

        // 8. 后台轮询 ?poll=1 不重置 last_activity_epoch
        server.last_activity_epoch.store(100, Ordering::Relaxed);
        let poll_resp = client
            .get(format!("{base}/api/status?poll=1"))
            .header("Cookie", &cookie_pair)
            .header("X-Phishprobe-Token", &server.token)
            .send()
            .await
            .unwrap();
        assert_eq!(poll_resp.status().as_u16(), 200);
        assert_eq!(server.last_activity_epoch.load(Ordering::Relaxed), 100);

        server.shutdown().await;
        let _ = tokio::fs::remove_dir_all(&tmp_reports).await;
    }

    #[tokio::test]
    async fn http_parser_merges_multiple_cookies_and_rejects_oversized_headers_and_truncated_body()
    {
        let tmp_reports = std::env::temp_dir().join(format!(
            "phishprobe_web_parser_{}_{}",
            std::process::id(),
            random_hex_4().unwrap()
        ));
        let _ = tokio::fs::remove_dir_all(&tmp_reports).await;

        let cfg = ScanConfig::builder().offline(true).build();
        let server = start_local_server(0, cfg, BrandRules::builtin(), tmp_reports.clone(), None)
            .await
            .unwrap();
        let port = server.addr.port();

        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let boot = client.get(&server.url).send().await.unwrap();
        let cookie_pair = boot
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 1. 多行 Cookie 头合并
        let multi_cookie_req = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: foo=1\r\nCookie: {cookie_pair}\r\n\r\n"
        );
        let mut s = TcpStream::connect(server.addr).await.unwrap();
        s.write_all(multi_cookie_req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        assert!(
            String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"),
            "merged Cookie headers should authenticate"
        );

        // 2. 超过 64 个请求头必须返回 431
        let mut too_many = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
        for i in 0..66 {
            too_many.push_str(&format!("X-H-{i}: v\r\n"));
        }
        too_many.push_str("\r\n");
        let mut s2 = TcpStream::connect(server.addr).await.unwrap();
        s2.write_all(too_many.as_bytes()).await.unwrap();
        let mut out2 = Vec::new();
        let _ = s2.read_to_end(&mut out2).await;
        assert!(String::from_utf8_lossy(&out2).starts_with("HTTP/1.1 431"));

        // 3. 超过 16 KiB 请求头必须返回 431
        let huge_hdr = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Big: {}\r\n\r\n",
            "a".repeat(17 * 1024)
        );
        let mut s3 = TcpStream::connect(server.addr).await.unwrap();
        s3.write_all(huge_hdr.as_bytes()).await.unwrap();
        let mut out3 = Vec::new();
        let _ = s3.read_to_end(&mut out3).await;
        assert!(String::from_utf8_lossy(&out3).starts_with("HTTP/1.1 431"));

        // 4. 提前 EOF 截断 Body 必须返回 400
        let trunc = format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 50\r\n\r\n{{\"url\":\"a\"}}"
        );
        let mut s4 = TcpStream::connect(server.addr).await.unwrap();
        s4.write_all(trunc.as_bytes()).await.unwrap();
        s4.shutdown().await.unwrap();
        let mut out4 = Vec::new();
        let _ = s4.read_to_end(&mut out4).await;
        assert!(String::from_utf8_lossy(&out4).starts_with("HTTP/1.1 400"));

        // 5. 并发多次离线扫描，验证报告文件名毫秒+随机 hex 零覆盖
        let mut futs = Vec::new();
        for _ in 0..4 {
            let c = client.clone();
            let u = format!("http://127.0.0.1:{port}/api/scan");
            let ck = cookie_pair.clone();
            let tk = server.token.clone();
            futs.push(async move {
                let v: serde_json::Value = c
                    .post(&u)
                    .header("Cookie", &ck)
                    .header("X-Phishprobe-Token", &tk)
                    .json(&serde_json::json!({
                        "url": "https://www.ncepu.edu.cn/",
                        "offline": true
                    }))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                v["report_file"].as_str().unwrap().to_string()
            });
        }
        let files = futures::future::join_all(futs).await;
        let unique: std::collections::HashSet<&String> = files.iter().collect();
        assert_eq!(
            unique.len(),
            4,
            "concurrent reports must not collide: {files:?}"
        );

        // 6. 品牌图标路由无需 Cookie 即可返回 200，保证桌面 App 标题栏与任务栏显示自定义图标
        for (path, expected_ct) in [
            ("/favicon.svg", "image/svg+xml"),
            ("/favicon.ico", "image/x-icon"),
            ("/assets/icon-32.png", "image/png"),
            ("/assets/icon-192.png", "image/png"),
        ] {
            let resp = client
                .get(format!("http://127.0.0.1:{port}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200, "icon route {path} must return 200");
            let ct = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            assert!(
                ct.starts_with(expected_ct),
                "icon route {path} content-type mismatch: {ct}"
            );
            assert!(!resp.bytes().await.unwrap().is_empty());
        }

        server.shutdown().await;
        let _ = tokio::fs::remove_dir_all(&tmp_reports).await;
    }
}
