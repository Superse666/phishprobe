use crate::models::{BatchReport, PerimeterGrade, ScanReport, Severity, Verdict};
use colored::Colorize;

/// 严格清洗任何来自外部目标（URL、证书、标题、响应头、证据切片等）的终端输出文本：
/// 1. 完整剥离 ANSI CSI (`ESC [`), OSC (`ESC ]`), DCS/APC/PM (`ESC P`/`_`/`^`) 与 8-bit C1 控制序列；
/// 2. 彻底移除所有 C0 (`< 0x20`，将空白控制符折叠为空格防止 `\r` 回车覆盖判定行)、DEL (`0x7F`)、C1 (`0x80..=0x9F`)；
/// 3. 彻底移除 Unicode BiDi 方向覆盖与隔离控制字符 (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E/F`, `U+061C`)。
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        let code = ch as u32;

        // 7-bit ESC 转义序列（CSI / OSC / DCS / APC / PM / 单字符转义）
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    // CSI: 参数字节 0x30..=0x3F，中间字节 0x20..=0x2F，终结字节 0x40..=0x7E
                    for c in chars.by_ref() {
                        let b = c as u32;
                        if (0x40..=0x7E).contains(&b) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    chars.next();
                    // OSC / DCS / APC / PM / SOS：以 BEL (\x07) 或 ST (ESC \) 终止
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    // 两字节 ESC 序列
                    chars.next();
                }
                None => {}
            }
            continue;
        }

        // 8-bit C1 CSI (U+009B) 与 OSC/DCS/APC/PM/SOS (U+009D/90/9F/9E/98)
        if code == 0x9B {
            for c in chars.by_ref() {
                let b = c as u32;
                if (0x40..=0x7E).contains(&b) {
                    break;
                }
            }
            continue;
        }
        if matches!(code, 0x90 | 0x98 | 0x9D | 0x9E | 0x9F) {
            while let Some(c) = chars.next() {
                if c == '\x07' || c == '\u{009C}' {
                    break;
                }
                if c == '\x1b' && chars.peek() == Some(&'\\') {
                    chars.next();
                    break;
                }
            }
            continue;
        }

        // 剔除 Unicode BiDi 方向欺骗控制符
        if matches!(
            code,
            0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
        ) {
            continue;
        }

        // 折叠换行/回车/制表符为单个普通空格，杜绝 \r 覆盖判定行或伪造多行输出
        if matches!(ch, '\r' | '\n' | '\t') {
            if !out.ends_with(' ') {
                out.push(' ');
            }
            continue;
        }

        // 剔除其余全部 C0、DEL、C1 控制符
        if code < 0x20 || code == 0x7F || (0x80..=0x9F).contains(&code) {
            continue;
        }

        out.push(ch);
    }

    out
}

fn terminal_rule_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|cols| cols.saturating_sub(2).clamp(48, 72))
        .unwrap_or(64)
}

fn verdict_raw_badge(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Safe => "[未发现风险]",
        Verdict::Suspicious => "[可疑]",
        Verdict::High => "[高危]",
        Verdict::Critical => "[极高危]",
        Verdict::Blocked => "[已拦截]",
        Verdict::Unreachable => "[无法检测]",
        Verdict::InvalidInput => "[输入无效]",
    }
}

fn display_width(text: &str) -> usize {
    text.chars()
        .map(|ch| {
            let c = ch as u32;
            if (0x2E80..=0x303F).contains(&c)
                || (0x3040..=0x9FFF).contains(&c)
                || (0xAC00..=0xD7A3).contains(&c)
                || (0xF900..=0xFAFF).contains(&c)
                || (0xFE10..=0xFE6F).contains(&c)
                || (0xFF00..=0xFF60).contains(&c)
                || (0xFFE0..=0xFFE6).contains(&c)
            {
                2
            } else {
                1
            }
        })
        .sum()
}

fn colorize_verdict(verdict: Verdict, text: &str) -> String {
    match verdict {
        Verdict::Safe => text.green().bold().to_string(),
        Verdict::Suspicious | Verdict::Unreachable | Verdict::InvalidInput => {
            text.yellow().bold().to_string()
        }
        Verdict::High | Verdict::Critical | Verdict::Blocked => text.red().bold().to_string(),
    }
}

fn verdict_badge(verdict: Verdict) -> String {
    colorize_verdict(verdict, verdict_raw_badge(verdict))
}

/// 等宽对齐的批量判定徽章（按 `[未发现风险]` 12 列显示宽度右补空格）。
fn verdict_badge_aligned(verdict: Verdict) -> String {
    let raw = verdict_raw_badge(verdict);
    let pad = 12usize.saturating_sub(display_width(raw));
    format!("{}{}", colorize_verdict(verdict, raw), " ".repeat(pad))
}

fn perimeter_badge(grade: PerimeterGrade) -> String {
    let label = match grade {
        PerimeterGrade::A => format!("周边 {}", grade.code()).green(),
        PerimeterGrade::B => format!("周边 {}", grade.code()).cyan(),
        PerimeterGrade::C => format!("周边 {}", grade.code()).yellow(),
        PerimeterGrade::D => format!("周边 {}", grade.code()).red(),
    };
    label.to_string()
}

/// 终端体检单渲染：
/// - `verbose = false`（默认）：紧凑版，明确区分未发现风险/无法检测/输入无效/SSRF拦截并展示覆盖度；
/// - `verbose = true`（`-v`）：详细取证版，展示完整跳转轨迹、证书/RDAP、HTML 审计、情报摘要、OWASP 周边态势与证据切片。
pub fn render_terminal_report(report: &ScanReport, verbose: bool) -> String {
    if !verbose {
        return render_compact(report);
    }
    render_verbose(report)
}

fn render_compact(report: &ScanReport) -> String {
    let mut lines = Vec::new();
    let input_url = sanitize_terminal_text(&report.input_url);
    let final_url = sanitize_terminal_text(&report.final_url);
    let cov_summary = sanitize_terminal_text(&report.coverage.summary);

    match report.verdict {
        Verdict::InvalidInput => {
            lines.push(format!(
                "结论: {}  URL 格式有误  ({}ms)",
                verdict_badge(report.verdict),
                report.duration_ms
            ));
            lines.push(format!("输入: {input_url}"));
            if let Some(first) = report.evidences.first() {
                lines.push(format!("原因: {}", sanitize_terminal_text(&first.detail)));
            }
            return lines.join("\n");
        }
        Verdict::Blocked => {
            lines.push(format!(
                "结论: {}  受限/内网地址或非法协议  ({}ms)",
                verdict_badge(report.verdict),
                report.duration_ms
            ));
            lines.push(format!("网址: {input_url}"));
            if let Some(first) = report.evidences.first() {
                lines.push(format!("原因: {}", sanitize_terminal_text(&first.detail)));
            }
            return lines.join("\n");
        }
        Verdict::Unreachable => {
            lines.push(format!(
                "结论: {}  目标无法连通  ({}ms)",
                verdict_badge(report.verdict),
                report.duration_ms
            ));
            lines.push(format!("网址: {input_url}"));
            lines.push(format!("覆盖: {}", cov_summary.dimmed()));
            if let Some(first) = report
                .evidences
                .iter()
                .find(|e| e.title.contains("不可达") || e.score > 0)
            {
                lines.push(format!("说明: {}", sanitize_terminal_text(&first.detail)));
            }
            return lines.join("\n");
        }
        _ => {}
    }

    lines.push(format!(
        "结论: {}  {}/100  ({}ms)",
        verdict_badge(report.verdict),
        report.risk_score.to_string().bold(),
        report.duration_ms
    ));
    lines.push(format!("网址: {input_url}"));
    if report.final_url != report.input_url {
        lines.push(format!("跳转: -> {final_url}"));
    }
    lines.push(format!("覆盖: {}", cov_summary.dimmed()));

    if let Some(ref sp) = report.site_profile {
        let tags = if sp.sub_tags.is_empty() {
            String::new()
        } else {
            let clean_tags: Vec<String> = sp
                .sub_tags
                .iter()
                .map(|t| sanitize_terminal_text(t))
                .collect();
            format!("  [{}]", clean_tags.join(" · "))
        };
        lines.push(format!(
            "类型: {} ({}%){}",
            sanitize_terminal_text(&sp.primary_type).cyan().bold(),
            sp.confidence,
            tags.dimmed()
        ));
    }

    let mut meta = Vec::new();
    if let Some(ref ip) = report.final_ip {
        meta.push(format!("IP {}", sanitize_terminal_text(ip)));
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
    if let Some(ref p) = report.perimeter {
        meta.push(format!(
            "{} ({}/100)",
            perimeter_badge(p.grade),
            p.posture_score
        ));
    }
    if !meta.is_empty() {
        lines.push(format!("概要: {}", meta.join(" | ")));
    }

    for warn in &report.warnings {
        lines.push(format!("提示: {}", sanitize_terminal_text(warn).yellow()));
    }

    let risky: Vec<_> = report.evidences.iter().filter(|e| e.score > 0).collect();
    if risky.is_empty() {
        lines.push(format!(
            "原因: {}",
            "在当前已覆盖维度下未发现钓鱼或恶意特征（不代表绝对安全）".green()
        ));
    } else {
        lines.push("原因:".to_string());
        for ev in risky.iter().take(4) {
            let pts = format!("(+{})", ev.score);
            let pts_colored = match ev.severity {
                Severity::Critical | Severity::High => pts.red().to_string(),
                Severity::Medium => pts.yellow().to_string(),
                _ => pts.cyan().to_string(),
            };
            lines.push(format!(
                "  - {} {}",
                sanitize_terminal_text(&ev.title),
                pts_colored
            ));
        }
        if risky.len() > 4 {
            lines.push(
                format!(
                    "  ... 另有 {} 项细节，加 -v 或看 HTML 报告",
                    risky.len() - 4
                )
                .dimmed()
                .to_string(),
            );
        }
    }

    lines.join("\n")
}

fn render_verbose(report: &ScanReport) -> String {
    let mut lines = Vec::new();
    let sep = "─".repeat(terminal_rule_width()).dimmed().to_string();
    lines.push(sep.clone());

    let mode_tag = if report.offline_mode {
        "离线零发包"
    } else {
        "在线静态并发"
    };

    lines.push(format!(
        "结论: {} {}  风险分: {}/100  耗时: {}ms  模式: {}",
        verdict_badge(report.verdict),
        report.verdict.code(),
        report.risk_score.to_string().bold(),
        report.duration_ms,
        mode_tag
    ));
    lines.push(format!(
        "覆盖: {}",
        sanitize_terminal_text(&report.coverage.summary)
    ));
    if !report.coverage.skipped_names.is_empty() {
        let skipped: Vec<String> = report
            .coverage
            .skipped_names
            .iter()
            .map(|s| sanitize_terminal_text(s))
            .collect();
        lines.push(format!("跳过: {}", skipped.join("、").dimmed()));
    }
    lines.push(format!(
        "输入: {}",
        sanitize_terminal_text(&report.input_url)
    ));
    if report.final_url != report.input_url {
        lines.push(format!(
            "落点: {}",
            sanitize_terminal_text(&report.final_url)
        ));
    }
    lines.push(format!(
        "归属: 根域 {} | IP {}",
        sanitize_terminal_text(report.effective_domain.as_deref().unwrap_or("-")),
        sanitize_terminal_text(report.final_ip.as_deref().unwrap_or("-"))
    ));

    if let Some(ref sp) = report.site_profile {
        let tags = if sp.sub_tags.is_empty() {
            String::new()
        } else {
            let clean_tags: Vec<String> = sp
                .sub_tags
                .iter()
                .map(|t| sanitize_terminal_text(t))
                .collect();
            format!(" | {}", clean_tags.join(" · "))
        };
        lines.push(format!(
            "类型: {} (置信度 {}%){}",
            sanitize_terminal_text(&sp.primary_type).cyan().bold(),
            sp.confidence,
            tags
        ));
        if let Some(ref stack) = sp.tech_stack {
            lines.push(format!("技术: {}", sanitize_terminal_text(stack)));
        }
        if let Some(ref desc) = sp.description {
            lines.push(format!("简介: {}", sanitize_terminal_text(desc).dimmed()));
        }
    }

    for warn in &report.warnings {
        lines.push(format!("提示: {}", sanitize_terminal_text(warn).yellow()));
    }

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
            sanitize_terminal_text(tls.issuer.as_deref().unwrap_or("-")),
            sanitize_terminal_text(tls.not_before.as_deref().unwrap_or("-")),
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
                sanitize_terminal_text(rdap.registered_at.as_deref().unwrap_or("-")),
                sanitize_terminal_text(rdap.registrar.as_deref().unwrap_or("-"))
            ));
        }
    }

    if let Some(ref h) = report.html {
        let mut html_parts = vec![
            format!("{} 字节", h.body_bytes),
            if h.has_password_input {
                "含密码框".yellow().to_string()
            } else {
                "无密码框".to_string()
            },
        ];
        if !h.cross_domain_form_actions.is_empty() {
            html_parts.push(
                format!("跨域表单 {} 个", h.cross_domain_form_actions.len())
                    .red()
                    .to_string(),
            );
        }
        if h.hidden_iframes > 0 {
            html_parts.push(format!("隐蔽 iframe {} 个", h.hidden_iframes));
        }
        if let Some(ref dl) = h.suspicious_download {
            html_parts.push(
                format!("可疑下载 {}", sanitize_terminal_text(dl))
                    .red()
                    .to_string(),
            );
        }
        if !h.obfuscated_js_hits.is_empty() {
            html_parts.push(format!("混淆脚本 {} 处", h.obfuscated_js_hits.len()));
        }
        if let Some(ref title) = h.title {
            lines.push(format!(
                "页面: {} | {}",
                sanitize_terminal_text(title),
                html_parts.join(" | ")
            ));
        } else {
            lines.push(format!("页面: {}", html_parts.join(" | ")));
        }
    }

    if !report.feeds.hits.is_empty() {
        let hit_desc: Vec<String> = report
            .feeds
            .hits
            .iter()
            .map(|h| {
                format!(
                    "{}: {}",
                    sanitize_terminal_text(&h.source),
                    sanitize_terminal_text(&h.threat)
                )
            })
            .collect();
        lines.push(format!(
            "情报: {} ({})",
            format!("命中 {} 条", report.feeds.hits.len()).red().bold(),
            hit_desc.join("；")
        ));
    } else if !report.feeds.checked_sources.is_empty() || !report.feeds.notes.is_empty() {
        let src_txt = if report.feeds.checked_sources.is_empty() {
            "本地缓存".to_string()
        } else {
            report
                .feeds
                .checked_sources
                .iter()
                .map(|s| sanitize_terminal_text(s))
                .collect::<Vec<_>>()
                .join("/")
        };
        let note_txt = if report.feeds.notes.is_empty() {
            "未命中黑名单".to_string()
        } else {
            report
                .feeds
                .notes
                .iter()
                .map(|n| sanitize_terminal_text(n))
                .collect::<Vec<_>>()
                .join("；")
        };
        let stale_tag = if report.feeds.cache_stale {
            " [缓存已过期]".yellow().to_string()
        } else {
            String::new()
        };
        lines.push(format!("情报: {src_txt} | {note_txt}{stale_tag}"));
    }

    if let Some(ref p) = report.perimeter {
        lines.push(format!(
            "周边: {} ({}/100, {}) | 发现 {} 项 OWASP 2025 边缘观察",
            perimeter_badge(p.grade),
            p.posture_score,
            p.grade.zh_label(),
            p.findings.len()
        ));
        for f in &p.findings {
            lines.push(format!(
                "  [{}] {} — {}",
                sanitize_terminal_text(&f.owasp_ref).dimmed(),
                sanitize_terminal_text(&f.title),
                f.severity.zh_label()
            ));
        }
    }

    lines.push(sep.clone());
    if report.evidences.is_empty() {
        lines.push(format!(
            "{}",
            "在当前已覆盖维度下未命中钓鱼或恶意风险特征。".green()
        ));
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
                Severity::Info => format!("[{}]", ev.severity.zh_label()).dimmed().to_string(),
            };
            lines.push(format!(
                "{} {} {}",
                sanitize_terminal_text(&ev.id).dimmed(),
                sev_tag,
                sanitize_terminal_text(&ev.title).bold()
            ));
            lines.push(format!("  {}", sanitize_terminal_text(&ev.detail)));
            if let Some(ref art) = ev.artifact {
                lines.push(format!("  证据: {}", sanitize_terminal_text(art).dimmed()));
            }
        }
    }
    lines.push(sep);
    lines.join("\n")
}

pub fn render_batch_summary(batch: &BatchReport) -> String {
    let mut out = Vec::new();
    out.push(format!(
        "批量检测完成: 共 {} 条 | 未发现风险 {} | 可疑 {} | 高危 {} | SSRF拦截 {} | 不可达 {} | 无效 {}",
        batch.total,
        batch.safe_count,
        batch.suspicious_count,
        batch.high_count + batch.critical_count,
        batch.blocked_count,
        batch.unreachable_count,
        batch.invalid_count
    ));
    out.push(format!(
        "耗时: {}ms | 吞吐 {:.1} URLs/s | P50={}ms P95={}ms",
        batch.total_duration_ms, batch.throughput_urls_per_sec, batch.p50_ms, batch.p95_ms
    ));
    out.push(String::new());
    for r in &batch.reports {
        let p_str = r
            .perimeter
            .as_ref()
            .map(|p| format!(" [周边:{}]", p.grade.code()))
            .unwrap_or_default();
        out.push(format!(
            "  {} {:>3}/100{}  {}",
            verdict_badge_aligned(r.verdict),
            r.risk_score,
            p_str,
            sanitize_terminal_text(&r.input_url)
        ));
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_terminal_text_strips_ansi_csi_osc_cr_and_bidi() {
        let attack = "safe\x1b[2J\x1b[32m[未发现风险]\x1b[0m\x1b]0;pwned\x07\rFAKE\u{202E}moc.evil\u{009B}31m";
        let clean = sanitize_terminal_text(attack);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\u{009B}'));
        assert!(!clean.contains("pwned"));
        assert!(!clean.contains("[2J"));
        assert!(clean.contains("safe"));
        assert!(clean.contains("FAKE"));
    }

    #[test]
    fn aligned_batch_badges_have_equal_visible_width() {
        colored::control::set_override(false);
        let widths: Vec<usize> = [
            Verdict::Safe,
            Verdict::Suspicious,
            Verdict::High,
            Verdict::Critical,
            Verdict::Blocked,
            Verdict::Unreachable,
            Verdict::InvalidInput,
        ]
        .iter()
        .map(|v| display_width(&verdict_badge_aligned(*v)))
        .collect();
        assert!(widths.iter().all(|&w| w == 12), "widths={widths:?}");
    }
}
