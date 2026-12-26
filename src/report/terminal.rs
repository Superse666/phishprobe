use crate::models::{BatchReport, ScanReport, Severity, Verdict};
use colored::Colorize;

fn verdict_badge(verdict: Verdict) -> String {
    let label = match verdict {
        Verdict::Safe => "[安全]".green().bold(),
        Verdict::Suspicious => "[可疑]".yellow().bold(),
        Verdict::High => "[高危]".red().bold(),
        Verdict::Critical => "[极高危]".red().bold(),
        Verdict::Blocked => "[已拦截]".red().bold(),
    };
    label.to_string()
}

/// 终端体检单渲染：
/// - `verbose = false`（默认）：极简版，3~6 行一眼看清结论与核心原因；
/// - `verbose = true`（`-v`）：详细取证版，展示完整跳转轨迹、证书/RDAP 与证据切片。
pub fn render_terminal_report(report: &ScanReport, verbose: bool) -> String {
    if !verbose {
        return render_compact(report);
    }
    render_verbose(report)
}

fn render_compact(report: &ScanReport) -> String {
    let mut lines = Vec::new();

    if report.verdict == Verdict::Blocked {
        lines.push(format!(
            "结论: {}  受限/内网地址  ({}ms)",
            verdict_badge(report.verdict),
            report.duration_ms
        ));
        lines.push(format!("网址: {}", report.input_url));
        if let Some(first) = report.evidences.first() {
            lines.push(format!("原因: {}", first.detail));
        }
        return lines.join("\n");
    }

    lines.push(format!(
        "结论: {}  {}/100  ({}ms)",
        verdict_badge(report.verdict),
        report.risk_score.to_string().bold(),
        report.duration_ms
    ));
    lines.push(format!("网址: {}", report.input_url));
    if report.final_url != report.input_url {
        lines.push(format!("跳转: -> {}", report.final_url));
    }

    let mut meta = Vec::new();
    if let Some(ref ip) = report.final_ip {
        meta.push(format!("IP {ip}"));
    }
    if let Some(ref tls) = report.tls {
        meta.push(if tls.verified {
            "证书有效".green().to_string()
        } else {
            "证书异常".red().to_string()
        });
    }
    if let Some(ref rdap) = report.rdap {
        if let Some(days) = rdap.domain_age_days {
            meta.push(format!("域龄 {days} 天"));
        }
    }
    if !meta.is_empty() {
        lines.push(format!("概要: {}", meta.join(" | ")));
    }

    let risky: Vec<_> = report.evidences.iter().filter(|e| e.score > 0).collect();
    if risky.is_empty() {
        lines.push(format!("原因: {}", "未发现钓鱼或恶意风险".green()));
    } else {
        lines.push("原因:".to_string());
        for ev in risky.iter().take(4) {
            let pts = format!("(+{})", ev.score);
            let pts_colored = match ev.severity {
                Severity::Critical | Severity::High => pts.red().to_string(),
                Severity::Medium => pts.yellow().to_string(),
                _ => pts.cyan().to_string(),
            };
            lines.push(format!("  - {} {}", ev.title, pts_colored));
        }
        if risky.len() > 4 {
            lines.push(
                format!(
                    "  ... 另有 {} 项细节，加 -v 或看 HTML 报告",
                    risky.len() - 4
                )
                .bright_black()
                .to_string(),
            );
        }
    }

    lines.join("\n")
}

fn render_verbose(report: &ScanReport) -> String {
    let mut lines = Vec::new();
    let sep = "────────────────────────────────────────────────────────────────".bright_black();
    lines.push(sep.to_string());

    let mode_tag = if report.offline_mode {
        "离线零发包"
    } else {
        "五维在线并发"
    };

    lines.push(format!(
        "结论: {} {}  风险分: {}/100  耗时: {}ms  模式: {}",
        verdict_badge(report.verdict),
        report.verdict.code(),
        report.risk_score.to_string().bold(),
        report.duration_ms,
        mode_tag
    ));
    lines.push(format!("输入: {}", report.input_url));
    if report.final_url != report.input_url {
        lines.push(format!("落点: {}", report.final_url));
    }
    lines.push(format!(
        "归属: 根域 {} | IP {}",
        report.effective_domain.as_deref().unwrap_or("-"),
        report.final_ip.as_deref().unwrap_or("-")
    ));

    if !report.hops.is_empty() {
        let hop_summary = report
            .hops
            .iter()
            .map(|h| {
                let code = h
                    .status_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "ERR".to_string());
                format!("HOP-{:02}({code}, {}ms)", h.hop_index, h.latency_ms)
            })
            .collect::<Vec<_>>()
            .join(" -> ");
        lines.push(format!("轨迹: {} 跳  {hop_summary}", report.hops.len()));
    }

    if let Some(ref tls) = report.tls {
        let tls_state = if tls.verified {
            "有效".green().to_string()
        } else {
            "异常".red().to_string()
        };
        lines.push(format!(
            "证书: {} | {} | 生效 {} | 剩余 {} 天",
            tls_state,
            tls.issuer.as_deref().unwrap_or("-"),
            tls.not_before.as_deref().unwrap_or("-"),
            tls.days_remaining
                .map(|d| d.to_string())
                .unwrap_or_else(|| "-".to_string())
        ));
    }

    if let Some(ref rdap) = report.rdap {
        if let Some(days) = rdap.domain_age_days {
            lines.push(format!(
                "域龄: {} 天 (注册 {}, {})",
                days,
                rdap.registered_at.as_deref().unwrap_or("-"),
                rdap.registrar.as_deref().unwrap_or("-")
            ));
        }
    }

    lines.push(sep.to_string());
    if report.evidences.is_empty() {
        lines.push(format!("{}", "未命中风险特征，链接表现正常。".green()));
    } else {
        for ev in &report.evidences {
            let sev_tag = match ev.severity {
                Severity::Critical | Severity::High => {
                    format!("[{} +{}]", ev.severity.zh_label(), ev.score)
                        .red()
                        .bold()
                        .to_string()
                }
                Severity::Medium => format!("[{} +{}]", ev.severity.zh_label(), ev.score)
                    .yellow()
                    .bold()
                    .to_string(),
                Severity::Low => format!("[{} +{}]", ev.severity.zh_label(), ev.score)
                    .cyan()
                    .to_string(),
                Severity::Info => format!("[{}]", ev.severity.zh_label())
                    .bright_black()
                    .to_string(),
            };
            lines.push(format!(
                "{} {} {}",
                ev.id.bright_black(),
                sev_tag,
                ev.title.bold()
            ));
            lines.push(format!("  {}", ev.detail));
            if let Some(ref art) = ev.artifact {
                lines.push(format!("  证据: {}", art.bright_black()));
            }
        }
    }
    lines.push(sep.to_string());
    lines.join("\n")
}

pub fn render_batch_summary(batch: &BatchReport) -> String {
    let mut out = Vec::new();
    out.push(format!(
        "批量检测完成: 共 {} 条 | 安全 {} | 可疑 {} | 高危 {} | 拦截 {}",
        batch.total,
        batch.safe_count,
        batch.suspicious_count,
        batch.high_count + batch.critical_count,
        batch.blocked_count
    ));
    out.push(format!(
        "耗时: {}ms | 吞吐 {:.1} URLs/s | P50={}ms P95={}ms",
        batch.total_duration_ms, batch.throughput_urls_per_sec, batch.p50_ms, batch.p95_ms
    ));
    out.push(String::new());
    for r in &batch.reports {
        out.push(format!(
            "  {} {:>3}/100  {}",
            verdict_badge(r.verdict),
            r.risk_score,
            r.input_url
        ));
    }
    out.join("\n")
}
