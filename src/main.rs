use anyhow::Result;
use clap::{Parser, Subcommand};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use phishprobe::analyzers::brand_zh::BrandRules;
use phishprobe::analyzers::feeds::update_urlhaus_feed;
use phishprobe::config::{
    default_cache_dir, default_report_dir, detect_system_proxy, ScanConfig, MAX_URL_LENGTH,
};
use phishprobe::engine::ProbeEngine;
use phishprobe::eval::run_offline_eval;
use phishprobe::mcp::run_mcp_stdio;
use phishprobe::report::html::{render_batch_html, render_single_html};
use phishprobe::report::terminal::{render_batch_summary, render_terminal_report};
use phishprobe::web::browser::open_in_default_browser;
use phishprobe::web::start_local_server;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "phishprobe",
    version,
    about = "单文件异步 URL 安全体检、中文反钓鱼与 OWASP 2025 被动周边审计引擎（抗 SSRF/IPv6隧道 + 五维并发 + MCP）"
)]
struct Cli {
    /// 可选：禁用终端彩色输出
    #[arg(long, global = true)]
    no_color: bool,

    /// 可选：加载外部自定义品牌/高校反钓鱼规则库 (TOML)
    #[arg(long, global = true)]
    rules: Option<PathBuf>,

    /// 可选：离线威胁情报缓存目录（默认使用跨平台用户缓存目录或便携目录）
    #[arg(long, global = true)]
    cache_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 对单个 URL 执行五维安全体检与 OWASP 2025 被动周边审计
    Scan {
        /// 待体检的目标网址
        url: String,

        /// 离线零发包模式（仅运行 SSRF 预检、词法/同形字、中文品牌规则与本地缓存情报）
        #[arg(long)]
        offline: bool,

        /// 关闭 OWASP 2025 被动 Web 周边安全头审计
        #[arg(long)]
        no_perimeter: bool,

        /// 仅限本地靶场测试：允许访问回环与私有内网 IP（默认严格拦截 SSRF）
        #[arg(long)]
        allow_private: bool,

        /// 单跳连接与审计超时秒数
        #[arg(long, default_value_t = 6)]
        timeout: u64,

        /// 最大重定向跳数
        #[arg(long, default_value_t = 8)]
        max_hops: usize,

        /// 可选代理地址（注意：启用代理后本地 IP Pinning 抗 DNS Rebinding 保护将降级）
        #[arg(long)]
        proxy: Option<String>,

        /// 将结构化 JSON 体检报告写入指定文件
        #[arg(long)]
        json: Option<PathBuf>,

        /// 将单页零依赖自适应亮暗双主题 HTML 体检报告写入指定文件
        #[arg(long)]
        html: Option<PathBuf>,

        /// 直接在标准输出打印纯 JSON（便于脚本/管道集成）
        #[arg(long)]
        json_stdout: bool,

        /// 显示详细取证信息（完整跳转轨迹、证书链、RDAP、HTML 审计、情报摘要、OWASP 周边态势与证据切片）
        #[arg(short, long)]
        verbose: bool,
    },

    /// 批量异步并发扫描 URL 列表并输出吞吐与 P50/P95 延迟统计
    Batch {
        /// 每行一条 URL 的输入文本文件
        input: PathBuf,

        /// 最大并发任务数
        #[arg(short, long, default_value_t = 16)]
        concurrency: usize,

        /// 离线零发包模式
        #[arg(long)]
        offline: bool,

        /// 关闭 OWASP 2025 被动周边安全审计
        #[arg(long)]
        no_perimeter: bool,

        /// 单跳超时秒数
        #[arg(long, default_value_t = 6)]
        timeout: u64,

        /// 导出汇总 JSON 报告
        #[arg(long)]
        json: Option<PathBuf>,

        /// 导出汇总 HTML 报告
        #[arg(long)]
        html: Option<PathBuf>,
    },

    /// 运行离线评测基准集，输出 Precision / Recall / F1 / FPR 与微秒级延迟
    Eval {
        /// 可选：自定义 JSONL 评测集路径（默认使用内置脱敏评测集）
        #[arg(long)]
        dataset: Option<PathBuf>,

        /// 以 JSON 格式输出评测结果
        #[arg(long)]
        json: bool,
    },

    /// 免 API Key 拉取最新 URLhaus/OpenPhish/Phishing Filter 在线恶意 URL 情报到本地离线缓存（原子写入）
    UpdateFeeds {
        /// 可选代理地址（未传时默认直连，如需代理请显式指定）
        #[arg(long)]
        proxy: Option<String>,
    },

    /// 启动标准 MCP (JSON-RPC 2.0 over async stdio) 安全工具服务供 AI Agent 调用
    Mcp {
        /// 可选代理地址
        #[arg(long)]
        proxy: Option<String>,
    },

    /// 启动本地图形化安全工作台（默认跨平台自动打开浏览器，支持网页按钮或 Ctrl+C 优雅退出）
    Ui {
        /// 本地监听端口（默认 0 自动分配空闲安全端口）
        #[arg(long, default_value_t = 0)]
        port: u16,

        /// 历史报告保存目录（默认使用跨平台标准用户数据目录或便携目录）
        #[arg(long)]
        report_dir: Option<PathBuf>,

        /// 可选代理地址（未传时自动探测系统代理供情报更新与手动开关使用）
        #[arg(long)]
        proxy: Option<String>,

        /// 可选：打开工作台后立即检测指定 URL
        #[arg(long)]
        url: Option<String>,

        /// 仅打印访问地址而不自动打开浏览器窗口
        #[arg(long)]
        no_open: bool,
    },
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
async fn main() -> Result<()> {
    phishprobe::install_crypto_provider();
    #[cfg(target_os = "windows")]
    {
        let _ = colored::control::set_virtual_terminal(true);
    }

    let cli = Cli::parse();
    if cli.no_color {
        colored::control::set_override(false);
    }

    let cache_dir = cli.cache_dir.unwrap_or_else(default_cache_dir);
    let rules = BrandRules::load(cli.rules.as_deref())?;

    match cli.command {
        Commands::Scan {
            url,
            offline,
            no_perimeter,
            allow_private,
            timeout,
            max_hops,
            proxy,
            json,
            html,
            json_stdout,
            verbose,
        } => {
            let cfg = ScanConfig::builder()
                .offline(offline)
                .allow_private(allow_private)
                .timeout(Duration::from_secs(timeout))
                .max_hops(max_hops)
                .proxy_url(proxy)
                .rules_path(cli.rules)
                .feed_cache_dir(cache_dir)
                .enable_perimeter_audit(!no_perimeter)
                .build();

            let engine = ProbeEngine::new(cfg, rules);
            let report = engine.scan_url(&url).await;

            if let Some(json_path) = &json {
                tokio::fs::write(json_path, serde_json::to_string_pretty(&report)?).await?;
            }
            if let Some(html_path) = &html {
                tokio::fs::write(html_path, render_single_html(&report)).await?;
            }

            if json_stdout {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", render_terminal_report(&report, verbose));
                if let Some(p) = &json {
                    println!("JSON: {}", p.display());
                }
                if let Some(p) = &html {
                    println!("报告: {}", p.display());
                }
            }
        }

        Commands::Batch {
            input,
            concurrency,
            offline,
            no_perimeter,
            timeout,
            json,
            html,
        } => {
            let raw = tokio::fs::read_to_string(&input).await?;
            let urls: Vec<String> = raw
                .trim_start_matches('\u{FEFF}')
                .lines()
                .map(|l| l.trim_start_matches('\u{FEFF}').trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(ToString::to_string)
                .collect();

            let cfg = ScanConfig::builder()
                .offline(offline)
                .timeout(Duration::from_secs(timeout))
                .rules_path(cli.rules)
                .feed_cache_dir(cache_dir)
                .enable_perimeter_audit(!no_perimeter)
                .build();

            let engine = ProbeEngine::new(cfg, rules);
            let batch = engine.scan_batch(urls, concurrency).await;

            if let Some(p) = &json {
                tokio::fs::write(p, serde_json::to_string_pretty(&batch)?).await?;
            }
            if let Some(p) = &html {
                tokio::fs::write(p, render_batch_html(&batch)).await?;
            }

            println!("{}", render_batch_summary(&batch));
            if let Some(p) = &json {
                println!("已导出汇总 JSON: {}", p.display());
            }
            if let Some(p) = &html {
                println!("已导出汇总 HTML: {}", p.display());
            }
        }

        Commands::Eval { dataset, json } => {
            let summary = run_offline_eval(dataset.as_deref(), &rules).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "离线评测: {} 条样本 | 耗时 {:.2}ms | {:.0} URLs/s (P50={}us P95={}us)",
                    summary.total_samples,
                    summary.total_ms,
                    summary.throughput_urls_per_sec,
                    summary.p50_us,
                    summary.p95_us
                );
                println!(
                    "钓鱼识别: Precision={:.1}% Recall={:.1}% F1={:.1}% FPR={:.1}% (TP={} FP={} TN={} FN={})",
                    summary.precision * 100.0,
                    summary.recall * 100.0,
                    summary.f1 * 100.0,
                    summary.fpr * 100.0,
                    summary.tp,
                    summary.fp,
                    summary.tn,
                    summary.fn_count,
                );
                println!(
                    "SSRF拦截: {}/{} ({:.1}%)",
                    summary.ssrf_blocked_correct,
                    summary.ssrf_blocked_total,
                    if summary.ssrf_blocked_total > 0 {
                        (summary.ssrf_blocked_correct as f64 / summary.ssrf_blocked_total as f64)
                            * 100.0
                    } else {
                        100.0
                    }
                );
                for m in &summary.misses {
                    println!("  偏差: {m}");
                }
            }
        }

        Commands::UpdateFeeds { proxy } => {
            let summary = update_urlhaus_feed(&cache_dir, proxy.as_deref()).await?;
            let breakdown = summary
                .source_counts
                .iter()
                .map(|(name, n)| format!("{name}: {n} 条"))
                .collect::<Vec<_>>()
                .join("，");
            println!(
                "已刷新开源威胁情报缓存：共写入 {} 条活跃恶意记录（{}）-> {}",
                summary.total_entries,
                breakdown,
                cache_dir.display()
            );
            for warn in &summary.warnings {
                println!("  提示: {warn}");
            }
        }

        Commands::Mcp { proxy } => {
            let cfg = ScanConfig::builder()
                .proxy_url(proxy)
                .rules_path(cli.rules)
                .feed_cache_dir(cache_dir)
                .build();
            run_mcp_stdio(cfg, rules).await?;
        }

        Commands::Ui {
            port,
            report_dir,
            proxy,
            url,
            no_open,
        } => {
            let report_dir = report_dir.unwrap_or_else(default_report_dir);
            let effective_proxy = proxy.or_else(detect_system_proxy);
            let cfg = ScanConfig::builder()
                .rules_path(cli.rules)
                .feed_cache_dir(cache_dir)
                .enable_perimeter_audit(true)
                .build();
            let mut server =
                start_local_server(port, cfg, rules, report_dir, effective_proxy).await?;

            let launch_url = match url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) if raw.len() <= MAX_URL_LENGTH && !raw.chars().any(char::is_control) => {
                    format!(
                        "{}&url={}",
                        server.url,
                        utf8_percent_encode(raw, NON_ALPHANUMERIC)
                    )
                }
                _ => server.url.clone(),
            };

            println!("phishprobe 图形工作台已启动：{launch_url}");
            println!("按 Ctrl+C 或点击页面“退出后台服务”即可停止服务。");
            if !no_open {
                if let Err(err) = open_in_default_browser(&launch_url) {
                    eprintln!("自动打开浏览器失败（{err}），请手动复制上方地址到浏览器访问。");
                }
            }

            tokio::select! {
                _ = wait_shutdown_signal() => {
                    server.shutdown().await;
                }
                _ = &mut server.handle => {}
            }
        }
    }

    Ok(())
}
