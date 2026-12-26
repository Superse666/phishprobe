//! 单页零外部依赖 HTML 网址安全体检报告生成器。
//!
//! 视觉 Direction（遵循 unslop + cjk.md）：
//! - Product：面向安全工程师与开发者的可解释网址安全体检报告，把五维取证压缩为一页清晰证据档案。
//! - Character：克制、精密、冷峻的实验室取证质感。
//! - World：安检化验单与安全应急响应台账（暖白纸面留白 + 仪表读数等宽数字对齐）。
//! - Moments：顶部「风险判定与五维得分拆解条」与水平「重定向跳步轨迹链路图」为唯二视觉焦点。
//! - Signature：等宽证据编号签（EV-01 / HOP-01）与单像素实线状态点。
//!
//! 安全红线：所有外部目标字符串全部通过 `escape_html` 严格实体转义，杜绝报告内存储型 XSS。

use crate::models::{BatchReport, Category, ScanReport, Severity, Verdict};

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn verdict_tone_class(v: Verdict) -> &'static str {
    match v {
        Verdict::Safe => "tone-safe",
        Verdict::Suspicious => "tone-warn",
        Verdict::High | Verdict::Critical | Verdict::Blocked => "tone-danger",
    }
}

fn severity_tone_class(s: Severity) -> &'static str {
    match s {
        Severity::Info => "tone-neutral",
        Severity::Low => "tone-accent",
        Severity::Medium => "tone-warn",
        Severity::High | Severity::Critical => "tone-danger",
    }
}

const SHARED_CSS: &str = r#"
:root {
  --bg-canvas: #F7F7F5;
  --bg-surface: #FFFFFF;
  --bg-subtle: #EFEFED;
  --text-primary: #111315;
  --text-secondary: #4A5058;
  --text-muted: #6E7681;
  --border-hairline: rgba(17, 19, 21, 0.09);
  --border-strong: rgba(17, 19, 21, 0.16);
  --accent: #0F766E;
  --accent-tint: #ECFDF5;
  --safe: #047857;
  --safe-tint: #ECFDF5;
  --warn: #B45309;
  --warn-tint: #FFFBEB;
  --danger: #B91C1C;
  --danger-tint: #FEF2F2;
  --font-sans: "Noto Sans SC", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
  --font-mono: "JetBrains Mono", "Cascadia Mono", "Consolas", monospace;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
html {
  background: var(--bg-canvas);
  color: var(--text-primary);
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.65;
  line-break: strict;
  -webkit-font-smoothing: antialiased;
}
body { padding: 32px 24px 48px; }
.wrap { max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 24px; }
.topbar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 12px; padding-bottom: 16px; border-bottom: 1px solid var(--border-hairline);
}
.brand { display: flex; align-items: center; gap: 10px; }
.brand-name { font-size: 18px; font-weight: 700; letter-spacing: -0.01em; color: var(--text-primary); }
.brand-sub { font-size: 13px; color: var(--text-muted); }
.meta-row { display: flex; flex-wrap: wrap; align-items: center; gap: 16px; font-family: var(--font-mono); font-size: 12px; color: var(--text-muted); font-variant-numeric: tabular-nums; }
.grid-12 { display: grid; grid-template-columns: repeat(12, minmax(0, 1fr)); gap: 20px; }
.col-5 { grid-column: span 5; }
.col-6 { grid-column: span 6; }
.col-7 { grid-column: span 7; }
.col-12 { grid-column: span 12; }
@media (max-width: 860px) {
  .col-5, .col-6, .col-7 { grid-column: span 12; }
  body { padding: 20px 16px 36px; }
}
.card {
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
  border-radius: 12px;
  padding: 24px;
}
.card-head {
  display: flex; align-items: center; justify-content: space-between;
  gap: 12px; margin-bottom: 16px;
}
.card-title {
  display: inline-flex; align-items: center; gap: 8px;
  font-size: 15px; font-weight: 700; color: var(--text-primary);
  text-wrap: balance;
}
.card-meta { font-family: var(--font-mono); font-size: 12px; color: var(--text-muted); font-variant-numeric: tabular-nums; }
.icon { width: 16px; height: 16px; color: var(--text-secondary); flex-shrink: 0; }
.score-hero { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; margin-top: 8px; }
.score-num {
  font-family: var(--font-mono); font-size: 44px; font-weight: 700;
  line-height: 1; letter-spacing: -0.02em; font-variant-numeric: tabular-nums;
}
.score-max { font-size: 15px; font-weight: 400; color: var(--text-muted); margin-left: 4px; }
.badge {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 4px 10px; border-radius: 6px; font-size: 12px; font-weight: 500;
  border: 1px solid transparent; white-space: nowrap;
}
.dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
.tone-safe { color: var(--safe); background: var(--safe-tint); border-color: rgba(4, 120, 87, 0.18); }
.tone-warn { color: var(--warn); background: var(--warn-tint); border-color: rgba(180, 83, 9, 0.2); }
.tone-danger { color: var(--danger); background: var(--danger-tint); border-color: rgba(185, 28, 28, 0.2); }
.tone-accent { color: var(--accent); background: var(--accent-tint); border-color: rgba(15, 118, 110, 0.18); }
.tone-neutral { color: var(--text-secondary); background: var(--bg-subtle); border-color: var(--border-hairline); }
.meter-track { width: 100%; height: 6px; border-radius: 999px; background: var(--bg-subtle); overflow: hidden; margin: 16px 0; }
.meter-fill { height: 100%; border-radius: 999px; }
.fill-safe { background: var(--safe); }
.fill-warn { background: var(--warn); }
.fill-danger { background: var(--danger); }
.fill-accent { background: var(--accent); }
.kv-list { display: flex; flex-direction: column; gap: 10px; }
.kv-row { display: grid; grid-template-columns: 96px minmax(0, 1fr); gap: 12px; font-size: 13px; align-items: start; }
.kv-k { color: var(--text-muted); }
.kv-v { color: var(--text-primary); font-family: var(--font-mono); font-size: 12px; overflow-wrap: anywhere; font-variant-numeric: tabular-nums; }
.kv-v-sans { color: var(--text-primary); font-family: var(--font-sans); font-size: 13px; overflow-wrap: anywhere; }
.bar-list { display: flex; flex-direction: column; gap: 12px; }
.bar-row { display: grid; grid-template-columns: 112px minmax(0, 1fr) 48px; gap: 12px; align-items: center; }
.bar-label { font-size: 13px; color: var(--text-secondary); }
.bar-track { height: 8px; background: var(--bg-subtle); border-radius: 4px; overflow: hidden; }
.bar-val { font-family: var(--font-mono); font-size: 12px; text-align: right; color: var(--text-secondary); font-variant-numeric: tabular-nums; }
.hops-track { display: flex; flex-wrap: wrap; align-items: stretch; gap: 12px; }
.hop-node {
  flex: 1 1 220px; min-width: 220px; background: var(--bg-canvas);
  border: 1px solid var(--border-hairline); border-radius: 8px; padding: 12px 16px;
  display: flex; flex-direction: column; gap: 6px;
}
.hop-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.code-tag {
  font-family: var(--font-mono); font-size: 11px; font-weight: 500;
  padding: 2px 6px; border-radius: 6px; background: var(--bg-surface);
  border: 1px solid var(--border-strong); color: var(--text-secondary);
  font-variant-numeric: tabular-nums;
}
.hop-url { font-family: var(--font-mono); font-size: 12px; color: var(--text-primary); overflow-wrap: anywhere; }
.hop-meta { font-family: var(--font-mono); font-size: 11px; color: var(--text-muted); font-variant-numeric: tabular-nums; }
table { width: 100%; border-collapse: collapse; }
th {
  text-align: left; font-size: 12px; font-weight: 500; color: var(--text-muted);
  padding: 10px 12px; border-bottom: 1px solid var(--border-strong);
}
td {
  padding: 12px; border-bottom: 1px solid var(--border-hairline);
  vertical-align: top; font-size: 13px;
}
tr:last-child td { border-bottom: none; }
.ev-title { font-weight: 600; color: var(--text-primary); margin-bottom: 4px; }
.ev-detail { color: var(--text-secondary); font-size: 13px; }
.ev-artifact {
  margin-top: 6px; padding: 6px 10px; border-radius: 6px; background: var(--bg-canvas);
  border: 1px solid var(--border-hairline); font-family: var(--font-mono); font-size: 12px;
  color: var(--text-secondary); overflow-wrap: anywhere;
}
.num-col { text-align: right; font-family: var(--font-mono); font-variant-numeric: tabular-nums; white-space: nowrap; }
.empty-state { padding: 20px; border-radius: 8px; background: var(--safe-tint); color: var(--safe); font-size: 13px; border: 1px solid rgba(4, 120, 87, 0.16); }
.footer { font-size: 12px; color: var(--text-muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-top: 8px; border-top: 1px solid var(--border-hairline); }
"#;

const ICON_SHIELD: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>"#;
const ICON_ACTIVITY: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>"#;
const ICON_ROUTE: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="19" r="3"/><path d="M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15"/><circle cx="18" cy="5" r="3"/></svg>"#;
const ICON_LIST: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>"#;
const ICON_LOCK: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>"#;
const ICON_FILE: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>"#;

pub fn render_single_html(report: &ScanReport) -> String {
    let tone = verdict_tone_class(report.verdict);
    let fill_cls = match report.verdict {
        Verdict::Safe => "fill-safe",
        Verdict::Suspicious => "fill-warn",
        Verdict::High | Verdict::Critical | Verdict::Blocked => "fill-danger",
    };

    let categories = [
        (Category::Ssrf, "抗 SSRF 安全"),
        (Category::BrandImpersonation, "品牌与高校仿冒"),
        (Category::Lexical, "词法与同形字"),
        (Category::HtmlContent, "页面凭据嗅探"),
        (Category::Tls, "TLS 证书审计"),
        (Category::Rdap, "RDAP 域名年龄"),
        (Category::Redirect, "重定向轨迹"),
        (Category::ThreatFeed, "威胁情报库"),
    ];

    let max_cat_score = report.category_scores.values().copied().max().unwrap_or(0);
    let mut bars_html = String::new();
    for (cat, label) in categories {
        let val = *report.category_scores.get(cat.key()).unwrap_or(&0);
        let pct = val.min(100);
        let bar_color = if val > 0 && val == max_cat_score {
            if report.verdict == Verdict::Safe {
                "var(--accent)"
            } else {
                "var(--danger)"
            }
        } else if val > 0 {
            "var(--accent)"
        } else {
            "transparent"
        };
        bars_html.push_str(&format!(
            r#"<div class="bar-row"><div class="bar-label">{label}</div><div class="bar-track"><div class="meter-fill" style="width:{pct}%;background:{bar_color};"></div></div><div class="bar-val">+{val}</div></div>"#
        ));
    }

    let hops_html = if report.hops.is_empty() {
        if report.offline_mode {
            r#"<div class="kv-v-sans" style="color:var(--text-muted);">离线零发包模式下未发起网络请求，仅完成本地词法、同形字、品牌规则与离线情报检测。</div>"#.to_string()
        } else {
            r#"<div class="kv-v-sans" style="color:var(--text-muted);">未产生网络跳步记录（请求已前置拦截或未能建立连接）。</div>"#.to_string()
        }
    } else {
        let mut s = String::from(r#"<div class="hops-track">"#);
        for hop in &report.hops {
            let status_txt = hop
                .status_code
                .map(|c| format!("HTTP {c}"))
                .unwrap_or_else(|| "中断".to_string());
            let rtype = hop
                .redirect_type
                .as_deref()
                .map(|r| format!(" · {}", escape_html(r)))
                .unwrap_or_default();
            let ip = hop.resolved_ip.as_deref().unwrap_or("-");
            let err_html = hop
                .error
                .as_deref()
                .map(|e| {
                    format!(
                        r#"<div class="hop-meta" style="color:var(--danger);">{}</div>"#,
                        escape_html(e)
                    )
                })
                .unwrap_or_default();
            s.push_str(&format!(
                r#"<div class="hop-node"><div class="hop-head"><span class="code-tag">HOP-{:02}</span><span class="hop-meta">{status_txt}{rtype} · {}ms</span></div><div class="hop-url">{}</div><div class="hop-meta">IP: {}</div>{err_html}</div>"#,
                hop.hop_index,
                hop.latency_ms,
                escape_html(&hop.url),
                escape_html(ip)
            ));
        }
        s.push_str("</div>");
        s
    };

    let evidences_html = if report.evidences.is_empty() {
        r#"<div class="empty-state">本次体检未触发风险证据项，当前链接在已开启的检查维度下表现正常。</div>"#.to_string()
    } else {
        let mut rows = String::from(
            r#"<table><thead><tr><th style="width:76px;">编号</th><th style="width:88px;">级别</th><th style="width:128px;">维度</th><th>判定说明与证据切片</th><th class="num-col" style="width:72px;">权重</th></tr></thead><tbody>"#,
        );
        for ev in &report.evidences {
            let art_html = ev
                .artifact
                .as_deref()
                .map(|a| format!(r#"<div class="ev-artifact">{}</div>"#, escape_html(a)))
                .unwrap_or_default();
            rows.push_str(&format!(
                r#"<tr><td><span class="code-tag">{}</span></td><td><span class="badge {}"><span class="dot"></span>{}</span></td><td style="color:var(--text-secondary);">{}</td><td><div class="ev-title">{}</div><div class="ev-detail">{}</div>{art_html}</td><td class="num-col">+{}</td></tr>"#,
                escape_html(&ev.id),
                severity_tone_class(ev.severity),
                ev.severity.zh_label(),
                ev.category.zh_label(),
                escape_html(&ev.title),
                escape_html(&ev.detail),
                ev.score
            ));
        }
        rows.push_str("</tbody></table>");
        rows
    };

    let tls_block = if let Some(ref tls) = report.tls {
        let status_txt = if tls.verified {
            "WebPKI 信任链验证通过"
        } else {
            "证书验证未通过"
        };
        format!(
            r#"<div class="kv-list">
              <div class="kv-row"><div class="kv-k">校验状态</div><div class="kv-v-sans">{}</div></div>
              <div class="kv-row"><div class="kv-k">证书主体</div><div class="kv-v">{}</div></div>
              <div class="kv-row"><div class="kv-k">签发机构</div><div class="kv-v-sans">{}</div></div>
              <div class="kv-row"><div class="kv-k">有效期</div><div class="kv-v">{} 至 {} (剩余 {} 天)</div></div>
              <div class="kv-row"><div class="kv-k">证书链长度</div><div class="kv-v">{} (自签名: {})</div></div>
              <div class="kv-row"><div class="kv-k">SAN 域名</div><div class="kv-v">{}</div></div>
            </div>"#,
            escape_html(tls.verify_error.as_deref().unwrap_or(status_txt)),
            escape_html(tls.subject_cn.as_deref().unwrap_or("-")),
            escape_html(tls.issuer.as_deref().unwrap_or("-")),
            escape_html(tls.not_before.as_deref().unwrap_or("-")),
            escape_html(tls.not_after.as_deref().unwrap_or("-")),
            tls.days_remaining
                .map(|d| d.to_string())
                .unwrap_or_else(|| "-".to_string()),
            tls.chain_len,
            if tls.self_signed { "是" } else { "否" },
            escape_html(&if tls.san_list.is_empty() {
                "-".to_string()
            } else {
                tls.san_list
                    .iter()
                    .take(6)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            })
        )
    } else {
        r#"<div class="kv-v-sans" style="color:var(--text-muted);">未执行原生 TLS 审计（非 HTTPS 链接、离线模式或连接已拦截）。</div>"#.to_string()
    };

    let rdap_block = if let Some(ref rdap) = report.rdap {
        let age_txt = rdap
            .domain_age_days
            .map(|d| {
                format!(
                    "{d} 天 (注册于 {})",
                    rdap.registered_at.as_deref().unwrap_or("-")
                )
            })
            .unwrap_or_else(|| {
                rdap.error
                    .clone()
                    .unwrap_or_else(|| "未返回注册时间".to_string())
            });
        format!(
            r#"<div class="kv-list" style="margin-top:16px;padding-top:16px;border-top:1px solid var(--border-hairline);">
              <div class="kv-row"><div class="kv-k">RDAP 根域</div><div class="kv-v">{}</div></div>
              <div class="kv-row"><div class="kv-k">注册时长</div><div class="kv-v-sans">{}</div></div>
              <div class="kv-row"><div class="kv-k">注册商</div><div class="kv-v-sans">{}</div></div>
            </div>"#,
            escape_html(rdap.domain.as_deref().unwrap_or("-")),
            escape_html(&age_txt),
            escape_html(rdap.registrar.as_deref().unwrap_or("-"))
        )
    } else {
        String::new()
    };

    let html_block = if let Some(ref h) = report.html {
        format!(
            r#"<div class="kv-list">
              <div class="kv-row"><div class="kv-k">页面标题</div><div class="kv-v-sans">{}</div></div>
              <div class="kv-row"><div class="kv-k">内容类型</div><div class="kv-v">{} ({} 字节)</div></div>
              <div class="kv-row"><div class="kv-k">密码输入框</div><div class="kv-v-sans">{}</div></div>
              <div class="kv-row"><div class="kv-k">跨域表单提交</div><div class="kv-v">{}</div></div>
              <div class="kv-row"><div class="kv-k">隐蔽 iframe</div><div class="kv-v">{} 个</div></div>
            </div>"#,
            escape_html(h.title.as_deref().unwrap_or("-")),
            escape_html(h.content_type.as_deref().unwrap_or("-")),
            h.body_bytes,
            if h.has_password_input {
                "检测到"
            } else {
                "未发现"
            },
            escape_html(&if h.cross_domain_form_actions.is_empty() {
                "无".to_string()
            } else {
                h.cross_domain_form_actions.join(", ")
            }),
            h.hidden_iframes
        )
    } else {
        r#"<div class="kv-v-sans" style="color:var(--text-muted);">未拉取目标 HTML 文档（离线模式或已前置阻断）。</div>"#.to_string()
    };

    let feeds_note = if !report.feeds.hits.is_empty() {
        report
            .feeds
            .hits
            .iter()
            .map(|h| format!("{}：{}", h.source, h.threat))
            .collect::<Vec<_>>()
            .join("；")
    } else if !report.feeds.notes.is_empty() {
        report.feeds.notes.join("；")
    } else {
        "已核验开源情报源，未命中已知黑名单。".to_string()
    };

    let mode_text = if report.offline_mode {
        "离线零发包模式"
    } else {
        "在线五维并发模式"
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-Hans">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>phishprobe 网址安全体检报告</title>
  <style>{SHARED_CSS}</style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        {ICON_SHIELD}
        <span class="brand-name">phishprobe</span>
        <span class="brand-sub">网址安全体检报告</span>
      </div>
      <div class="meta-row">
        <span>v{}</span>
        <span>{}</span>
        <span>{}</span>
      </div>
    </header>

    <section class="grid-12">
      <div class="card col-5">
        <div class="card-head">
          <div class="card-title">{ICON_SHIELD} 综合判定</div>
          <span class="badge {tone}"><span class="dot"></span>{} · {}</span>
        </div>
        <div class="score-hero">
          <div class="score-num">{}<span class="score-max">/ 100</span></div>
          <div class="card-meta">耗时 {} ms</div>
        </div>
        <div class="meter-track"><div class="meter-fill {fill_cls}" style="width:{}%;"></div></div>
        <div class="kv-list">
          <div class="kv-row"><div class="kv-k">输入链接</div><div class="kv-v">{}</div></div>
          <div class="kv-row"><div class="kv-k">最终落点</div><div class="kv-v">{}</div></div>
          <div class="kv-row"><div class="kv-k">有效根域</div><div class="kv-v">{}</div></div>
          <div class="kv-row"><div class="kv-k">落点 IP</div><div class="kv-v">{}</div></div>
        </div>
      </div>

      <div class="card col-7">
        <div class="card-head">
          <div class="card-title">{ICON_ACTIVITY} 多维风险分值拆解</div>
          <span class="card-meta">命中 {} 条证据</span>
        </div>
        <div class="bar-list">{bars_html}</div>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title">{ICON_ROUTE} 重定向跳转轨迹链</div>
        <span class="card-meta">共 {} 跳（每跳均经抗 SSRF 校验）</span>
      </div>
      {hops_html}
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title">{ICON_LIST} 可解释证据链明细</div>
        <span class="card-meta">按风险权重降序排列</span>
      </div>
      {evidences_html}
    </section>

    <section class="grid-12">
      <div class="card col-6">
        <div class="card-head">
          <div class="card-title">{ICON_LOCK} TLS 证书链与 RDAP 档案</div>
        </div>
        {tls_block}
        {rdap_block}
      </div>

      <div class="card col-6">
        <div class="card-head">
          <div class="card-title">{ICON_FILE} HTML 静态审计与威胁情报</div>
        </div>
        {html_block}
        <div class="kv-list" style="margin-top:16px;padding-top:16px;border-top:1px solid var(--border-hairline);">
          <div class="kv-row"><div class="kv-k">情报核验</div><div class="kv-v-sans">{}</div></div>
        </div>
      </div>
    </section>

    <footer class="footer">
      <span>由 phishprobe 单文件 Rust 安全引擎生成，全部动态字段已做 HTML 实体转义防 XSS。</span>
      <span>本报告仅供安全分析与防钓鱼辅助决策。</span>
    </footer>
  </div>
</body>
</html>"#,
        escape_html(&report.tool_version),
        escape_html(&report.scanned_at),
        mode_text,
        report.verdict.code(),
        report.verdict.zh_label(),
        report.risk_score,
        report.duration_ms,
        report.risk_score.min(100),
        escape_html(&report.input_url),
        escape_html(&report.final_url),
        escape_html(report.effective_domain.as_deref().unwrap_or("-")),
        escape_html(report.final_ip.as_deref().unwrap_or("-")),
        report.evidences.len(),
        report.hops.len(),
        escape_html(&feeds_note),
    )
}

pub fn render_batch_html(batch: &BatchReport) -> String {
    let mut rows = String::new();
    for (idx, r) in batch.reports.iter().enumerate() {
        let top_reason = r
            .evidences
            .first()
            .map(|e| e.title.as_str())
            .unwrap_or("未命中风险特征");
        rows.push_str(&format!(
            r#"<tr><td><span class="code-tag">#{:03}</span></td><td><span class="badge {}"><span class="dot"></span>{}</span></td><td class="num-col">{}/100</td><td class="kv-v">{}</td><td class="ev-detail">{}</td><td class="num-col">{} ms</td></tr>"#,
            idx + 1,
            verdict_tone_class(r.verdict),
            r.verdict.zh_label(),
            r.risk_score,
            escape_html(&r.input_url),
            escape_html(top_reason),
            r.duration_ms
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-Hans">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>phishprobe 批量 URL 体检报告</title>
  <style>{SHARED_CSS}</style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        {ICON_SHIELD}
        <span class="brand-name">phishprobe</span>
        <span class="brand-sub">批量并发安全体检报告</span>
      </div>
      <div class="meta-row">
        <span>v{}</span>
        <span>{}</span>
        <span>吞吐 {:.1} URLs/s</span>
      </div>
    </header>
    <section class="card">
      <div class="card-head">
        <div class="card-title">{ICON_ACTIVITY} 批量体检概览</div>
        <span class="card-meta">总耗时 {} ms · P50 {} ms · P95 {} ms</span>
      </div>
      <div class="meta-row" style="font-size:13px;color:var(--text-primary);">
        <span>总计: {}</span>
        <span style="color:var(--safe);">安全: {}</span>
        <span style="color:var(--warn);">可疑: {}</span>
        <span style="color:var(--danger);">高危/极高危: {}</span>
        <span style="color:var(--danger);">SSRF 阻断: {}</span>
      </div>
    </section>
    <section class="card">
      <div class="card-head">
        <div class="card-title">{ICON_LIST} 逐条体检结果</div>
      </div>
      <table>
        <thead><tr><th style="width:68px;">序号</th><th style="width:120px;">判定</th><th class="num-col" style="width:82px;">分值</th><th>目标 URL</th><th>首要命中依据</th><th class="num-col" style="width:84px;">耗时</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </section>
  </div>
</body>
</html>"#,
        escape_html(&batch.tool_version),
        escape_html(&batch.scanned_at),
        batch.throughput_urls_per_sec,
        batch.total_duration_ms,
        batch.p50_ms,
        batch.p95_ms,
        batch.total,
        batch.safe_count,
        batch.suspicious_count,
        batch.high_count + batch.critical_count,
        batch.blocked_count,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Category, Evidence, FeedAudit};
    use std::collections::BTreeMap;

    #[test]
    fn html_report_escapes_xss_payloads() {
        let report = ScanReport {
            tool_version: "0.1.0".to_string(),
            scanned_at: "2026-12-25 14:00:00 UTC".to_string(),
            input_url: "https://evil.top/?q=<script>alert(1)</script>".to_string(),
            final_url: "https://evil.top/?q=<script>alert(1)</script>".to_string(),
            effective_domain: Some("evil.top".to_string()),
            final_ip: None,
            offline_mode: true,
            verdict: Verdict::High,
            risk_score: 60,
            duration_ms: 1,
            category_scores: BTreeMap::new(),
            hops: Vec::new(),
            evidences: vec![Evidence {
                id: "EV-01".to_string(),
                category: Category::HtmlContent,
                severity: Severity::High,
                score: 60,
                title: "<img src=x onerror=alert(1)>".to_string(),
                detail: "test".to_string(),
                artifact: Some("\"><svg onload=alert(1)>".to_string()),
            }],
            tls: None,
            rdap: None,
            html: None,
            feeds: FeedAudit::default(),
        };

        let html = render_single_html(&report);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(!html.contains("<svg onload=alert(1)>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }
}
