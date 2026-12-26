use anyhow::Result;
use chrono::Utc;
use clap::{Parser, Subcommand};
use futures::stream::{self, StreamExt};
use phishprobe::analyzers::brand_zh::BrandRules;
use phishprobe::analyzers::feeds::update_urlhaus_feed;
use phishprobe::analyzers::scan_single_url;
use phishprobe::config::ScanConfig;
use phishprobe::eval::run_offline_eval;
use phishprobe::mcp::run_mcp_stdio;
use phishprobe::models::{BatchReport, Verdict};
use phishprobe::report::html::{render_batch_html, render_single_html};
use phishprobe::report::terminal::{render_batch_summary, render_terminal_report};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(
    name = "phishprobe",
    version,
    about = "单文件异步 URL 安全体检与中文反钓鱼取证引擎（抗 SSRF/DNS Rebinding + 五维并发审计 + MCP）"
)]
struct Cli {
    /// 可选：禁用终端彩色输出
    #[arg(long, global = true)]
    no_color: bool,

    /// 可选：加载外部自定义品牌/高校反钓鱼规则库 (TOML)
    #[arg(long, global = true)]
    rules: Option<PathBuf>,

    /// 可选：离线威胁情报缓存目录
    #[arg(long, global = true, default_value = ".phishprobe_cache")]
    cache_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 对单个 URL 执行五维安全体检并输出可解释证据链
    Scan {
        /// 待体检的目标网址
        url: String,

        /// 离线零发包模式（仅运行 SSRF 预检、词法/同形字、中文品牌规则与本地缓存情报）
        #[arg(long)]
        offline: bool,

        /// 仅限本地靶场测试：允许访问回环与私有内网 IP（默认严格拦截 SSRF）
        #[arg(long)]
        allow_private: bool,

        /// 单跳连接与审计超时秒数
        #[arg(long, default_value_t = 6)]
        timeout: u64,

        /// 最大重定向跳数
        #[arg(long, default_value_t = 8)]
        max_hops: usize,

        /// 可选代理地址（默认直连已 Pin 公网 IP 以防代理二次解析绕过抗 DNS Rebinding）
        #[arg(long)]
        proxy: Option<String>,

        /// 将结构化 JSON 体检报告写入指定文件
        #[arg(long)]
        json: Option<PathBuf>,

        /// 将单页零依赖 HTML 体检报告写入指定文件
        #[arg(long)]
        html: Option<PathBuf>,

        /// 直接在标准输出打印纯 JSON（便于脚本/管道集成）
        #[arg(long)]
        json_stdout: bool,

        /// 显示详细取证信息（完整跳转轨迹、证书链、RDAP 与证据切片）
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
        /// 可选：自定义 JSONL 评测集路径（默认使用内置 45 条脱敏评测集）
        #[arg(long)]
        dataset: Option<PathBuf>,

        /// 以 JSON 格式输出评测结果
        #[arg(long)]
        json: bool,
    },

    /// 免 API Key 拉取最新 URLhaus 在线恶意 URL 情报到本地离线缓存
    UpdateFeeds {
        /// 可选代理地址
        #[arg(long)]
        proxy: Option<String>,
    },

    /// 启动标准 MCP (JSON-RPC 2.0 over stdio) 安全工具服务供 AI Agent 调用
    Mcp {
        /// 可选代理地址
        #[arg(long)]
        proxy: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.no_color {
        colored::control::set_override(false);
    }

    let rules = BrandRules::load(cli.rules.as_deref())?;

    match cli.command {
        Commands::Scan {
            url,
            offline,
            allow_private,
            timeout,
            max_hops,
            proxy,
            json,
            html,
            json_stdout,
            verbose,
        } => {
            let cfg = ScanConfig {
                offline,
                allow_private,
                timeout: Duration::from_secs(timeout),
                max_hops,
                proxy_url: proxy,
                rules_path: cli.rules,
                feed_cache_dir: cli.cache_dir,
                ..ScanConfig::default()
            };

            let report = scan_single_url(&url, &cfg, &rules).await;

            if let Some(json_path) = &json {
                std::fs::write(json_path, serde_json::to_string_pretty(&report)?)?;
            }
            if let Some(html_path) = &html {
                std::fs::write(html_path, render_single_html(&report))?;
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
            timeout,
            json,
            html,
        } => {
            let raw = std::fs::read_to_string(&input)?;
            let urls: Vec<String> = raw
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(ToString::to_string)
                .collect();

            let cfg = Arc::new(ScanConfig {
                offline,
                timeout: Duration::from_secs(timeout),
                rules_path: cli.rules,
                feed_cache_dir: cli.cache_dir,
                ..ScanConfig::default()
            });
            let rules_arc = Arc::new(rules);

            let started = Instant::now();
            let reports: Vec<_> = stream::iter(urls)
                .map(|u| {
                    let c = cfg.clone();
                    let r = rules_arc.clone();
                    async move { scan_single_url(&u, &c, &r).await }
                })
                .buffer_unordered(concurrency.max(1))
                .collect()
                .await;
            let total_ms = started.elapsed().as_millis() as u64;
            let total_secs = started.elapsed().as_secs_f64().max(1e-6);

            let mut safe_count = 0;
            let mut suspicious_count = 0;
            let mut high_count = 0;
            let mut critical_count = 0;
            let mut blocked_count = 0;
            let mut lats: Vec<u64> = reports.iter().map(|r| r.duration_ms).collect();
            for r in &reports {
                match r.verdict {
                    Verdict::Safe => safe_count += 1,
                    Verdict::Suspicious => suspicious_count += 1,
                    Verdict::High => high_count += 1,
                    Verdict::Critical => critical_count += 1,
                    Verdict::Blocked => blocked_count += 1,
                }
            }
            lats.sort_unstable();
            let p50_ms = lats.get(lats.len() / 2).copied().unwrap_or(0);
            let p95_idx = ((lats.len() as f64) * 0.95).ceil() as usize;
            let p95_ms = lats
                .get(p95_idx.saturating_sub(1).min(lats.len().saturating_sub(1)))
                .copied()
                .unwrap_or(0);

            let batch = BatchReport {
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                scanned_at: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                total: reports.len(),
                safe_count,
                suspicious_count,
                high_count,
                critical_count,
                blocked_count,
                total_duration_ms: total_ms,
                p50_ms,
                p95_ms,
                throughput_urls_per_sec: reports.len() as f64 / total_secs,
                reports,
            };

            if let Some(p) = &json {
                std::fs::write(p, serde_json::to_string_pretty(&batch)?)?;
            }
            if let Some(p) = &html {
                std::fs::write(p, render_batch_html(&batch))?;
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
            let count = update_urlhaus_feed(&cli.cache_dir, proxy.as_deref()).await?;
            println!(
                "已刷新 URLhaus 开源威胁情报缓存：共写入 {} 条活跃恶意 URL -> {}",
                count,
                cli.cache_dir.display()
            );
        }

        Commands::Mcp { proxy } => {
            let cfg = ScanConfig {
                proxy_url: proxy,
                rules_path: cli.rules,
                feed_cache_dir: cli.cache_dir,
                ..ScanConfig::default()
            };
            run_mcp_stdio(cfg, rules).await?;
        }
    }

    Ok(())
}
