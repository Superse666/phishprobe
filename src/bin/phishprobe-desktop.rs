#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

//! phishprobe 跨平台独立桌面工作台入口（支持 Windows / macOS / Linux）。
//!
//! 特性：
//! - 遵循各平台标准用户数据目录（`.portable` 或开发目录优先，否则落盘标准可写缓存与报告目录），彻底解决系统目录只读崩溃；
//! - 优先探测三端 Chromium 系浏览器以无地址栏独立 App 窗口启动，临时 Profile 放置于用户缓存目录（兼容 Linux Snap/Flatpak）并在退出时指数退避清理；
//! - `tokio::select!` 联立子进程退出、网页“退出后台服务”与 `SIGINT`/`SIGTERM`；若浏览器 2 秒内秒退且未连接后端（单实例移交场景），动态启用真正的 30 分钟无活动空闲超时（非固定硬杀）防止误杀后端；
//! - 若无 Chromium 回退三端安全默认浏览器拉起（Windows `ShellExecuteW` / macOS `open` / Linux `xdg-open`），零 `cmd /C start` 命令注入风险；
//! - CLI 参数解析失败或启动异常时弹出各平台原生错误提示框，绝不静默秒退。

use clap::{error::ErrorKind, Parser};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use phishprobe::analyzers::brand_zh::BrandRules;
use phishprobe::config::{
    default_cache_dir, default_report_dir, detect_system_proxy, ScanConfig, MAX_URL_LENGTH,
};
use phishprobe::web::browser::{
    chromium_profile_base_dir, cleanup_stale_browser_profiles, find_chromium_app_runtime,
    open_in_default_browser, remove_dir_with_retry, show_native_error,
};
use phishprobe::web::start_local_server_with_idle;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::process::Command as TokioCommand;

const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

#[derive(Parser, Debug)]
#[command(
    name = "phishprobe-desktop",
    version,
    about = "phishprobe 跨平台独立桌面网址安全体检工作台"
)]
struct DesktopArgs {
    /// 本地回环监听端口（默认 0 自动分配空闲安全端口）
    #[arg(long, default_value_t = 0)]
    port: u16,

    /// 可选：打开工作台后立即填入并检测指定 URL
    #[arg(long)]
    url: Option<String>,

    /// 仅启动本地回环服务并打印访问地址，不自动打开窗口
    #[arg(long)]
    no_open: bool,

    /// 可选：自定义威胁情报缓存目录
    #[arg(long)]
    cache_dir: Option<PathBuf>,

    /// 可选：自定义历史报告保存目录
    #[arg(long)]
    report_dir: Option<PathBuf>,

    /// 可选：覆盖自动探测的系统代理地址
    #[arg(long)]
    proxy: Option<String>,
}

fn build_launch_url(bootstrap_url: &str, initial_url: Option<&str>) -> String {
    let Some(raw) = initial_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return bootstrap_url.to_string();
    };
    if raw.len() > MAX_URL_LENGTH || raw.chars().any(char::is_control) {
        return bootstrap_url.to_string();
    }
    let encoded = utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string();
    format!("{bootstrap_url}&url={encoded}")
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() {
    phishprobe::install_crypto_provider();
    let args = match DesktopArgs::try_parse() {
        Ok(a) => a,
        Err(err) => {
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                std::process::exit(0);
            }
            show_native_error("phishprobe 参数错误", &err.to_string());
            std::process::exit(2);
        }
    };

    let cache_dir = args.cache_dir.unwrap_or_else(default_cache_dir);
    let report_dir = args.report_dir.unwrap_or_else(default_report_dir);
    let proxy = args.proxy.or_else(detect_system_proxy);

    if let Err(err) = tokio::fs::create_dir_all(&cache_dir).await {
        show_native_error(
            "phishprobe 启动失败",
            &format!("无法创建缓存目录（{}）：{err}", cache_dir.display()),
        );
        std::process::exit(1);
    }
    if let Err(err) = tokio::fs::create_dir_all(&report_dir).await {
        show_native_error(
            "phishprobe 启动失败",
            &format!("无法创建报告目录（{}）：{err}", report_dir.display()),
        );
        std::process::exit(1);
    }

    cleanup_stale_browser_profiles();

    let browser_opt = if args.no_open {
        None
    } else {
        find_chromium_app_runtime()
    };

    // 默认浏览器回退模式启用真正的 30 分钟无活动空闲自动退出；
    // Chromium 独立窗口模式由子进程生命周期托管，若 2 秒内秒退再动态开启空闲超时。
    let idle_timeout = if !args.no_open && browser_opt.is_none() {
        Some(FALLBACK_IDLE_TIMEOUT)
    } else {
        None
    };

    let rules = BrandRules::builtin();
    let cfg = ScanConfig::builder()
        .feed_cache_dir(cache_dir)
        .enable_perimeter_audit(true)
        .build();

    let mut server =
        match start_local_server_with_idle(args.port, cfg, rules, report_dir, proxy, idle_timeout)
            .await
        {
            Ok(srv) => srv,
            Err(err) => {
                show_native_error(
                    "phishprobe 启动失败",
                    &format!("无法启动本地安全工作台服务：{err}"),
                );
                std::process::exit(1);
            }
        };

    let launch_url = build_launch_url(&server.url, args.url.as_deref());

    if args.no_open {
        println!("phishprobe 桌面工作台服务已启动：{launch_url}");
        tokio::select! {
            _ = wait_shutdown_signal() => {
                server.shutdown().await;
            }
            _ = &mut server.handle => {}
        }
        return;
    }

    if let Some(browser) = browser_opt {
        let profile_base = chromium_profile_base_dir();
        let profile_dir =
            profile_base.join(format!("phishprobe_app_profile_{}", std::process::id()));
        if let Err(err) = tokio::fs::create_dir_all(&profile_dir).await {
            show_native_error(
                "phishprobe 启动警告",
                &format!(
                    "无法创建隔离浏览器配置目录（{}）：{err}，将回退系统默认浏览器。",
                    profile_dir.display()
                ),
            );
            if let Err(open_err) = open_in_default_browser(&launch_url) {
                show_native_error("phishprobe 启动失败", &open_err.to_string());
                server.shutdown().await;
                std::process::exit(1);
            }
            server.enable_idle_timeout(FALLBACK_IDLE_TIMEOUT);
            tokio::select! {
                _ = wait_shutdown_signal() => { server.shutdown().await; }
                _ = &mut server.handle => {}
            }
            return;
        }

        let mut cmd = TokioCommand::new(&browser);
        cmd.arg(format!("--app={launch_url}"))
            .arg(format!("--user-data-dir={}", profile_dir.display()))
            .arg("--window-size=1280,840")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-extensions");

        let spawned_at = Instant::now();
        match cmd.spawn() {
            Ok(mut child) => {
                let mut degraded_to_idle = false;
                let mut server_already_exited = false;

                tokio::select! {
                    _ = child.wait() => {
                        // 单实例浏览器（如 macOS/Edge 进程移交）可能在 2 秒内立即返回且尚未请求后端：
                        // 此时绝不误杀后端，动态开启真正的 30 分钟空闲超时等待用户使用或关闭。
                        if spawned_at.elapsed() < Duration::from_secs(2)
                            && server.handled_request_count() == 0
                        {
                            degraded_to_idle = true;
                        }
                    }
                    _ = &mut server.handle => {
                        server_already_exited = true;
                        let _ = child.start_kill();
                        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    }
                    _ = wait_shutdown_signal() => {
                        let _ = child.start_kill();
                        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    }
                }

                if degraded_to_idle {
                    server.enable_idle_timeout(FALLBACK_IDLE_TIMEOUT);
                    tokio::select! {
                        _ = wait_shutdown_signal() => {
                            server.shutdown().await;
                        }
                        _ = &mut server.handle => {}
                    }
                } else if !server_already_exited {
                    server.shutdown().await;
                }
            }
            Err(_) => {
                // Chromium 启动失败时平滑降级为系统默认浏览器并启用真正的 30 分钟空闲退出
                if let Err(open_err) = open_in_default_browser(&launch_url) {
                    show_native_error("phishprobe 启动失败", &open_err.to_string());
                    server.shutdown().await;
                    remove_dir_with_retry(profile_dir).await;
                    std::process::exit(1);
                }
                server.enable_idle_timeout(FALLBACK_IDLE_TIMEOUT);
                tokio::select! {
                    _ = wait_shutdown_signal() => { server.shutdown().await; }
                    _ = &mut server.handle => {}
                }
            }
        }

        remove_dir_with_retry(profile_dir).await;
    } else {
        if let Err(open_err) = open_in_default_browser(&launch_url) {
            show_native_error("phishprobe 启动失败", &open_err.to_string());
            server.shutdown().await;
            std::process::exit(1);
        }
        tokio::select! {
            _ = wait_shutdown_signal() => {
                server.shutdown().await;
            }
            _ = &mut server.handle => {}
        }
    }
}
