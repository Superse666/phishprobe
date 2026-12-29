//! Android 进程内 phishprobe 本地回环服务管理器（与 JNI 解耦，可在宿主机完整单测）。

use phishprobe::analyzers::brand_zh::BrandRules;
use phishprobe::config::ScanConfig;
use phishprobe::web::{start_local_server_with_idle, RunningServer};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use tokio::sync::RwLock;

/// 服务启动/查询后返回给宿主端的结构化快照。
#[derive(Debug, Clone, Serialize)]
pub struct ServerLaunchInfo {
    /// 一次性引导 URL（`http://127.0.0.1:<port>/?auth=<code>`）。
    /// 复用已有服务时通过 `RunningServer::reissue_bootstrap_url()` 在原端口无停服签发新引导码，
    /// 配合服务端的 Cookie 优先策略，无论 WebView Cookie 是否留存均可平滑恢复会话。
    pub url: String,
    /// 本机服务根地址（不含尾部斜杠），如 `http://127.0.0.1:42135`，供 WebView 做严格同源校验。
    pub base_url: String,
    /// 监听端口号。
    pub port: u16,
    /// 本次是否复用了已在运行的本地服务实例。
    pub reused: bool,
}

struct ManagedServer {
    server: RunningServer,
    port: u16,
    base_url: String,
}

static TOKIO_RT: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
static ACTIVE_SERVER: OnceLock<RwLock<Option<ManagedServer>>> = OnceLock::new();
static PENDING_SHARED_URL: OnceLock<Mutex<Option<String>>> = OnceLock::new();

/// 初始化 Android/宿主机共享的日志与 rustls CryptoProvider（幂等调用）。
pub fn init_runtime_once() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        #[cfg(target_os = "android")]
        {
            android_logger::init_once(
                android_logger::Config::default()
                    .with_max_level(log::LevelFilter::Info)
                    .with_tag("PhishProbeNative"),
            );
        }

        // 复用主库幂等安装的 ring CryptoProvider，零 OpenSSL 依赖
        phishprobe::install_crypto_provider();
    });
}

fn runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    init_runtime_once();
    TOKIO_RT
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .max_blocking_threads(4)
                .thread_name("phishprobe-android-rt")
                .enable_all()
                .build()
                .map_err(|e| format!("初始化 Tokio 运行时失败: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn server_slot() -> &'static RwLock<Option<ManagedServer>> {
    ACTIVE_SERVER.get_or_init(|| RwLock::new(None))
}

fn pending_url_slot() -> &'static Mutex<Option<String>> {
    PENDING_SHARED_URL.get_or_init(|| Mutex::new(None))
}

fn sanitize_optional_str(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

/// 验证并规范化来自 Android 侧的目录路径（必须为非空绝对路径，防误写根目录）。
fn validate_android_dir(label: &str, raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} 不能为空"));
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(format!("{label} 必须为绝对路径: {trimmed}"));
    }
    std::fs::create_dir_all(&path)
        .map_err(|e| format!("无法创建 {label} 目录 ({}): {e}", path.display()))?;
    Ok(path)
}

/// 暂存来自 Android「分享/打开方式」的待检 URL（长度受限，防异常超大文本）。
pub fn set_pending_shared_url(raw: Option<&str>) {
    let sanitized = sanitize_optional_str(raw).map(|s| s.chars().take(8192).collect::<String>());
    if let Ok(mut guard) = pending_url_slot().lock() {
        *guard = sanitized;
    }
}

/// 取出并清空暂存的待检 URL。
pub fn take_pending_shared_url() -> Option<String> {
    pending_url_slot().lock().ok().and_then(|mut g| g.take())
}

/// 在不关闭当前监听端口的前提下，为已运行的本地服务签发新的一次性引导 URL。
/// 适用于 Android Activity 重建或 WebView Cookie 被清理触发 403 时的零停服恢复。
pub fn reissue_bootstrap_url() -> Result<Option<String>, String> {
    let rt = runtime()?;
    rt.block_on(async {
        let guard = server_slot().read().await;
        let Some(active) = guard.as_ref() else {
            return Ok(None);
        };
        if active.server.handle.is_finished() {
            return Ok(None);
        }
        Ok(Some(active.server.reissue_bootstrap_url().await))
    })
}

/// 启动（或按策略复用/重启）phishprobe 本地回环服务。
///
/// - `force_restart = false`：若已有存活实例则复用并在原端口调用 `reissue_bootstrap_url()`
///   签发全新一次性引导 URL（`reused = true`），无需重启监听端口；
/// - `force_restart = true`：先优雅停止旧实例，再启动全新实例并返回带一次性 `?auth=<code>` 的引导 URL。
pub fn start_or_reuse_server(
    cache_dir: &str,
    report_dir: &str,
    proxy_url: Option<&str>,
    initial_url: Option<&str>,
    force_restart: bool,
) -> Result<ServerLaunchInfo, String> {
    let rt = runtime()?;

    if let Some(u) = sanitize_optional_str(initial_url) {
        set_pending_shared_url(Some(&u));
    }

    let cache_path = validate_android_dir("cacheDir", cache_dir)?;
    let report_path = validate_android_dir("reportDir", report_dir)?;
    let proxy = sanitize_optional_str(proxy_url);

    rt.block_on(async move {
        // 1. 快路径：非强制重启且已有存活实例时，仅持读锁无停服重签一次性引导码
        if !force_restart {
            let guard = server_slot().read().await;
            if let Some(existing) = guard.as_ref() {
                if !existing.server.handle.is_finished() {
                    let fresh_url = existing.server.reissue_bootstrap_url().await;
                    return Ok(ServerLaunchInfo {
                        url: fresh_url,
                        base_url: existing.base_url.clone(),
                        port: existing.port,
                        reused: true,
                    });
                }
            }
        }

        // 2. 写路径：取出待清理的旧实例（释放写锁后再执行停服与启服，防止长时间持锁阻塞查询）
        let stale_to_shutdown = {
            let mut guard = server_slot().write().await;
            if !force_restart {
                if let Some(existing) = guard.as_ref() {
                    if !existing.server.handle.is_finished() {
                        let fresh_url = existing.server.reissue_bootstrap_url().await;
                        return Ok(ServerLaunchInfo {
                            url: fresh_url,
                            base_url: existing.base_url.clone(),
                            port: existing.port,
                            reused: true,
                        });
                    }
                }
            }
            guard.take()
        };

        if let Some(old) = stale_to_shutdown {
            log::info!(
                "Shutting down previous phishprobe local server on port {}",
                old.port
            );
            old.server.shutdown().await;
        }

        // 3. 启动全新随机端口回环服务（127.0.0.1:0），禁用空闲自动退出（由 Android 生命周期托管）
        let cfg = ScanConfig::builder()
            .feed_cache_dir(cache_path)
            .proxy_url(proxy.clone())
            .enable_perimeter_audit(true)
            .build();
        let rules = BrandRules::builtin();

        let running = start_local_server_with_idle(0, cfg, rules, report_path, proxy, None)
            .await
            .map_err(|e| format!("启动 phishprobe 本地服务失败: {e}"))?;

        let port = running.addr.port();
        let base_url = format!("http://127.0.0.1:{port}");
        let bootstrap_url = running.url.clone();

        log::info!("phishprobe local server started on {base_url}");

        // 4. 写入全局槽位；若并发启动产生竞争，优雅关闭被替换的旧句柄
        let replaced = {
            let mut guard = server_slot().write().await;
            guard.replace(ManagedServer {
                server: running,
                port,
                base_url: base_url.clone(),
            })
        };
        if let Some(extra) = replaced {
            extra.server.shutdown().await;
        }

        Ok(ServerLaunchInfo {
            url: bootstrap_url,
            base_url,
            port,
            reused: false,
        })
    })
}

/// 查询当前存活的本地服务根地址（如 `http://127.0.0.1:43210`）。
pub fn current_base_url() -> Option<String> {
    let rt = runtime().ok()?;
    rt.block_on(async {
        let guard = server_slot().read().await;
        let active = guard.as_ref()?;
        if active.server.handle.is_finished() {
            return None;
        }
        Some(active.base_url.clone())
    })
}

/// 查询当前本地服务是否存活。
pub fn is_server_running() -> bool {
    current_base_url().is_some()
}

/// 优雅关闭当前运行中的本地服务并释放监听端口。
pub fn shutdown_server() {
    let Ok(rt) = runtime() else {
        return;
    };
    rt.block_on(async {
        let taken = server_slot().write().await.take();
        if let Some(managed) = taken {
            log::info!(
                "Gracefully stopping phishprobe local server on port {}",
                managed.port
            );
            managed.server.shutdown().await;
        }
    });
}

/// 返回内嵌 phishprobe 引擎版本号。
pub fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    // 串行化共享全局槽位的集成测试，避免并行测试互相关停服务
    static TEST_SERIAL: OnceLock<StdMutex<()>> = OnceLock::new();

    fn lock_test() -> std::sync::MutexGuard<'static, ()> {
        TEST_SERIAL
            .get_or_init(|| StdMutex::new(()))
            .lock()
            .unwrap()
    }

    fn temp_dirs(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "phishprobe_android_test_{}_{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&base);
        let cache = base.join("cache");
        let reports = base.join("reports");
        (cache, reports)
    }

    #[test]
    fn rejects_empty_or_relative_directories() {
        let _guard = lock_test();
        assert!(validate_android_dir("cacheDir", "").is_err());
        assert!(validate_android_dir("cacheDir", "   ").is_err());
        assert!(validate_android_dir("cacheDir", "relative/path").is_err());
    }

    #[test]
    fn server_lifecycle_bootstrap_reissue_reuse_restart_and_shutdown() {
        let _guard = lock_test();
        shutdown_server();
        assert!(!is_server_running());
        assert_eq!(reissue_bootstrap_url().expect("reissue idle"), None);

        let (cache_dir, report_dir) = temp_dirs("lifecycle");
        let cache_str = cache_dir.to_string_lossy().to_string();
        let report_str = report_dir.to_string_lossy().to_string();

        // 1. 首次启动：应返回带 ?auth= 引导码的本地回环 URL，并记录待检 URL
        let first = start_or_reuse_server(
            &cache_str,
            &report_str,
            None,
            Some("https://example.com/shared"),
            false,
        )
        .expect("server should start");

        assert!(!first.reused);
        assert!(first.port > 0);
        assert_eq!(first.base_url, format!("http://127.0.0.1:{}", first.port));
        assert!(first.url.starts_with(&format!("{}/?auth=", first.base_url)));
        assert!(is_server_running());
        assert_eq!(current_base_url().as_deref(), Some(first.base_url.as_str()));
        assert_eq!(
            take_pending_shared_url().as_deref(),
            Some("https://example.com/shared")
        );
        assert_eq!(take_pending_shared_url(), None);

        // 2. 用带 Cookie 的客户端完成一次真实引导与首页加载
        let client_one = reqwest::Client::builder()
            .cookie_store(true)
            .no_proxy()
            .build()
            .expect("client_one");
        let rt = runtime().expect("rt");
        let body = rt.block_on(async {
            let resp = client_one.get(&first.url).send().await.expect("bootstrap");
            assert_eq!(resp.status().as_u16(), 200);
            resp.text().await.expect("html")
        });
        assert!(body.contains("phishprobe"));

        // 3. 复用调用：不应重启端口，而是无停服重签新的一次性引导码（适配 Cookie 被清理的重建 WebView）
        let reused = start_or_reuse_server(&cache_str, &report_str, None, None, false)
            .expect("reuse should succeed");
        assert!(reused.reused);
        assert_eq!(reused.port, first.port);
        assert!(reused
            .url
            .starts_with(&format!("{}/?auth=", first.base_url)));
        assert_ne!(reused.url, first.url);

        // 验证无 Cookie 的全新客户端可以直接通过重签 URL 建立会话（不换端口、不报 403）
        let fresh_client = reqwest::Client::builder()
            .cookie_store(true)
            .no_proxy()
            .build()
            .expect("fresh_client");
        rt.block_on(async {
            let resp = fresh_client
                .get(&reused.url)
                .send()
                .await
                .expect("reissued bootstrap");
            assert_eq!(resp.status().as_u16(), 200);
        });

        // 4. 独立调用 reissue_bootstrap_url：仍在原端口无停服签发全新引导码
        let reissued_again = reissue_bootstrap_url()
            .expect("reissue call")
            .expect("server active");
        assert!(reissued_again.starts_with(&format!("{}/?auth=", first.base_url)));
        assert_ne!(reissued_again, reused.url);

        // 5. 强制重启：应分配全新实例与全新一次性引导码
        let restarted = start_or_reuse_server(&cache_str, &report_str, None, None, true)
            .expect("restart should succeed");
        assert!(!restarted.reused);
        assert!(restarted
            .url
            .starts_with(&format!("{}/?auth=", restarted.base_url)));
        assert_ne!(restarted.url, reissued_again);

        // 6. 优雅停服
        shutdown_server();
        assert!(!is_server_running());
        assert_eq!(current_base_url(), None);

        let _ = std::fs::remove_dir_all(cache_dir.parent().unwrap());
    }
}
