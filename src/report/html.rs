//! 单页零外部依赖 HTML 网址安全体检报告生成器（v3 自适应亮暗双主题 + 移动端卡片 + Hash-Pinned CSP）。
//!
//! 视觉 Direction（遵循 unslop + cjk.md）：
//! - Product：面向个人与安全工程师的可解释单页 URL 安全体检与 OWASP 2025 周边态势报告。
//! - Character：克制、精密、冷峻的实验室取证质感。
//! - World：浅色为暖白纸面化验单，深色为 Graphite 暗色安全应急台；等宽数字精准对齐。
//! - Moments：顶部“风险判定与多维分值拆解条”与水平“重定向跳转轨迹链”为唯二焦点，其余安静留白。
//! - Signature：等宽编号签（EV-01 / HOP-01 / A04:2025）与单像素状态点。
//!
//! 安全红线：
//! - 所有来自外部目标的字段全部通过 `escape_html` 严格实体转义，并同步剔除 C0/C1 控制符与 Unicode BiDi 方向覆盖字符；
//! - 主题切换脚本为单行纯静态常量并绑定精确 SHA-256 CSP 哈希，杜绝存储型 XSS 与换行符漂移。

use crate::models::{BatchReport, Category, PerimeterGrade, ScanReport, Severity, Verdict};

/// 纯静态单行主题切换脚本正文（单行保证 Windows/Linux/macOS 换行一致，SHA-256 恒定）。
pub const REPORT_THEME_SCRIPT_BODY: &str = r#"(function(){var r=document.documentElement,b=document.getElementById("theme-toggle"),l=document.getElementById("theme-label");function d(){var s=r.getAttribute("data-theme");if(s==="dark")return true;if(s==="light")return false;return window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches;}function u(){var x=d();if(l)l.textContent=x?"浅色纸面":"深色值守";if(b)b.setAttribute("aria-pressed",x?"true":"false");}try{var t=localStorage.getItem("phishprobe-theme");if(t==="dark"||t==="light")r.setAttribute("data-theme",t);}catch(e){}u();if(b){b.addEventListener("click",function(){var n=d()?"light":"dark";r.setAttribute("data-theme",n);try{localStorage.setItem("phishprobe-theme",n);}catch(e){}u();});}})();"#;

/// `REPORT_THEME_SCRIPT_BODY` 的精确 UTF-8 SHA-256 Base64 摘要（由单元测试强断言校验）。
pub const REPORT_THEME_SCRIPT_SHA256: &str = "FDYTAcKaS/YM0FWuaRgkYkBeX3RpX2nC+lVpPtEq/QI=";

/// 供 `src/web/mod.rs` 对 `/reports/*` 下发的独立沙箱 HTTP CSP 响应头（不授予 `allow-same-origin`）。
pub fn report_sandbox_csp_header() -> String {
    format!(
        "sandbox allow-scripts; default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{REPORT_THEME_SCRIPT_SHA256}'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
    )
}

fn report_meta_csp_content() -> String {
    format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{REPORT_THEME_SCRIPT_SHA256}'; img-src data:; base-uri 'none'; form-action 'none'"
    )
}

fn is_forbidden_control_or_bidi(ch: char) -> bool {
    let code = ch as u32;
    let is_c0 = code < 0x20 && ch != '\t' && ch != '\n';
    let is_del_or_c1 = code == 0x7F || (0x80..=0x9F).contains(&code);
    let is_bidi = matches!(
        code,
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    );
    is_c0 || is_del_or_c1 || is_bidi
}

/// HTML 实体转义 + 剥离 C0/C1 控制字符与 Unicode BiDi 方向覆盖字符，阻断 XSS 与视觉欺骗。
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        if is_forbidden_control_or_bidi(ch) {
            continue;
        }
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
        Verdict::Suspicious | Verdict::Unreachable | Verdict::InvalidInput => "tone-warn",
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

fn grade_tone_class(g: PerimeterGrade) -> &'static str {
    match g {
        PerimeterGrade::A => "tone-safe",
        PerimeterGrade::B => "tone-accent",
        PerimeterGrade::C => "tone-warn",
        PerimeterGrade::D => "tone-danger",
    }
}

const SHARED_CSS: &str = r#"
:root {
  color-scheme: light dark;
  --bg-canvas: #F7F7F5;
  --bg-surface: #FFFFFF;
  --bg-raised: #EFEFED;
  --text-primary: #171717;
  --text-secondary: #525252;
  --text-muted: #595F69;
  --border-hairline: rgba(23, 23, 23, 0.08);
  --border-strong: rgba(23, 23, 23, 0.16);
  --accent: #0F766E;
  --accent-tint: rgba(15, 118, 110, 0.09);
  --bar-muted: #A3A3A3;
  --safe: #047857;
  --safe-tint: rgba(4, 120, 87, 0.09);
  --warn: #B45309;
  --warn-tint: rgba(180, 83, 9, 0.09);
  --danger: #B91C1C;
  --danger-tint: rgba(185, 28, 28, 0.09);
  --shadow-card: 0 1px 2px rgba(0, 0, 0, 0.04);
  --focus-ring: 0 0 0 2px var(--bg-surface), 0 0 0 4px var(--accent);
  --font-sans: system-ui, -apple-system, "Noto Sans SC", "Noto Sans CJK SC", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
  --font-mono: "JetBrains Mono", "SF Mono", "Menlo", "Cascadia Mono", "Roboto Mono", "Consolas", monospace;
}

@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg-canvas: #141415;
    --bg-surface: #19191B;
    --bg-raised: #232325;
    --text-primary: #EDEDED;
    --text-secondary: #A1A1A6;
    --text-muted: #94949C;
    --border-hairline: rgba(237, 237, 237, 0.08);
    --border-strong: rgba(237, 237, 237, 0.16);
    --accent: #2DD4BF;
    --accent-tint: rgba(45, 212, 191, 0.12);
    --bar-muted: #52525B;
    --safe: #4CC38A;
    --safe-tint: rgba(76, 195, 138, 0.12);
    --warn: #F0B429;
    --warn-tint: rgba(240, 180, 41, 0.12);
    --danger: #F87171;
    --danger-tint: rgba(248, 113, 113, 0.13);
    --shadow-card: none;
  }
}

:root[data-theme="dark"] {
  --bg-canvas: #141415;
  --bg-surface: #19191B;
  --bg-raised: #232325;
  --text-primary: #EDEDED;
  --text-secondary: #A1A1A6;
  --text-muted: #94949C;
  --border-hairline: rgba(237, 237, 237, 0.08);
  --border-strong: rgba(237, 237, 237, 0.16);
  --accent: #2DD4BF;
  --accent-tint: rgba(45, 212, 191, 0.12);
  --bar-muted: #52525B;
  --safe: #4CC38A;
  --safe-tint: rgba(76, 195, 138, 0.12);
  --warn: #F0B429;
  --warn-tint: rgba(240, 180, 41, 0.12);
  --danger: #F87171;
  --danger-tint: rgba(248, 113, 113, 0.13);
  --shadow-card: none;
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
body {
  padding: calc(24px + env(safe-area-inset-top)) calc(24px + env(safe-area-inset-right)) calc(48px + env(safe-area-inset-bottom)) calc(24px + env(safe-area-inset-left));
}
.wrap { max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 24px; }

.topbar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 16px; padding-bottom: 16px; border-bottom: 1px solid var(--border-hairline);
}
.brand { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.brand-name { font-size: 18px; font-weight: 700; letter-spacing: -0.01em; color: var(--text-primary); }
.brand-mark-svg { width: 24px; height: 24px; flex-shrink: 0; border-radius: 6px; display: block; }
.brand-sub { font-size: 13px; color: var(--text-muted); padding-left: 8px; border-left: 1px solid var(--border-strong); }
.topbar-right { display: flex; flex-wrap: wrap; align-items: center; gap: 16px; }
.meta-row {
  display: flex; flex-wrap: wrap; align-items: center; gap: 16px;
  font-family: var(--font-mono); font-size: 12px; color: var(--text-muted);
  font-variant-numeric: tabular-nums;
}
.theme-btn {
  display: inline-flex; align-items: center; gap: 8px;
  height: 36px; padding: 0 12px; border-radius: 8px;
  background: var(--bg-surface); color: var(--text-secondary);
  border: 1px solid var(--border-strong); font-family: var(--font-sans);
  font-size: 12px; font-weight: 500; cursor: pointer;
  transition: background-color 150ms cubic-bezier(0.22, 1, 0.36, 1), color 150ms cubic-bezier(0.22, 1, 0.36, 1), border-color 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.theme-btn:hover { background: var(--bg-raised); color: var(--text-primary); }
.theme-btn:focus-visible { outline: none; box-shadow: var(--focus-ring); }
.icon { width: 16px; height: 16px; color: var(--text-secondary); flex-shrink: 0; }
.icon-accent { color: var(--accent); }

.notice-bar {
  padding: 12px 16px; border-radius: 8px; background: var(--warn-tint);
  border: 1px solid var(--border-strong);
  border-color: color-mix(in srgb, var(--warn) 26%, transparent);
  color: var(--warn); font-size: 13px;
}

.grid-12 { display: grid; grid-template-columns: repeat(12, minmax(0, 1fr)); gap: 20px; }
.col-5 { grid-column: span 5; }
.col-6 { grid-column: span 6; }
.col-7 { grid-column: span 7; }
.col-12 { grid-column: span 12; }

.card {
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
  border-radius: 12px;
  padding: 24px;
  box-shadow: var(--shadow-card);
  min-width: 0;
}
.card-head {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 12px; margin-bottom: 16px;
}
.card-head-right {
  display: flex; flex-wrap: wrap; align-items: center; gap: 12px;
}
.card-title {
  font-size: 15px; font-weight: 700; color: var(--text-primary);
  text-wrap: balance;
}
.card-meta {
  font-family: var(--font-mono); font-size: 12px; color: var(--text-muted);
  font-variant-numeric: tabular-nums;
}

.score-hero { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; margin-top: 4px; }
.score-num {
  font-family: var(--font-mono); font-size: 44px; font-weight: 700;
  line-height: 1; letter-spacing: -0.02em; font-variant-numeric: tabular-nums;
}
.score-max { font-size: 14px; font-weight: 400; color: var(--text-muted); margin-left: 4px; }

.badge {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 4px 8px; border-radius: 4px; font-size: 12px; font-weight: 500;
  border: 1px solid var(--border-strong);
  border-color: color-mix(in srgb, currentColor 24%, transparent);
  white-space: nowrap;
}
.dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; flex-shrink: 0; }
.tone-safe { color: var(--safe); background: var(--safe-tint); }
.tone-warn { color: var(--warn); background: var(--warn-tint); }
.tone-danger { color: var(--danger); background: var(--danger-tint); }
.tone-accent { color: var(--accent); background: var(--accent-tint); }
.tone-neutral { color: var(--text-secondary); background: var(--bg-raised); border-color: var(--border-hairline); }

.meter-track { width: 100%; height: 8px; border-radius: 4px; background: var(--bg-raised); overflow: hidden; margin: 16px 0; }
.meter-fill { height: 100%; border-radius: 4px; }
.fill-safe { background: var(--safe); }
.fill-warn { background: var(--warn); }
.fill-danger { background: var(--danger); }
.fill-accent { background: var(--accent); }
.fill-muted { background: var(--bar-muted); }

.kv-list { display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: grid; grid-template-columns: 96px minmax(0, 1fr); gap: 12px; font-size: 13px; align-items: start; }
.kv-k { color: var(--text-muted); }
.kv-v { color: var(--text-primary); font-family: var(--font-mono); font-size: 12px; overflow-wrap: anywhere; font-variant-numeric: tabular-nums; }
.kv-v-sans { color: var(--text-primary); font-family: var(--font-sans); font-size: 13px; overflow-wrap: anywhere; }
.text-muted { color: var(--text-muted); }
.text-secondary { color: var(--text-secondary); }
.text-danger { color: var(--danger); }
.text-safe { color: var(--safe); }
.text-warn { color: var(--warn); }
.inline-meta-gap { margin-left: 8px; }
.coverage-tags { display: flex; flex-wrap: wrap; gap: 8px; }

.bar-list { display: flex; flex-direction: column; gap: 12px; }
.bar-row { display: grid; grid-template-columns: 112px minmax(0, 1fr) 48px; gap: 12px; align-items: center; }
.bar-label { font-size: 13px; color: var(--text-secondary); }
.bar-track { height: 8px; background: var(--bg-raised); border-radius: 4px; overflow: hidden; }
.bar-val { font-family: var(--font-mono); font-size: 12px; text-align: right; color: var(--text-secondary); font-variant-numeric: tabular-nums; }

.hops-track { display: flex; flex-wrap: wrap; align-items: stretch; gap: 12px; }
.hop-node {
  flex: 1 1 224px; min-width: 224px; background: var(--bg-canvas);
  border: 1px solid var(--border-hairline); border-radius: 8px; padding: 12px 16px;
  display: flex; flex-direction: column; gap: 8px;
}
.hop-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.code-tag {
  font-family: var(--font-mono); font-size: 11px; font-weight: 500;
  padding: 2px 6px; border-radius: 4px; background: var(--bg-raised);
  border: 1px solid var(--border-strong); color: var(--text-secondary);
  font-variant-numeric: tabular-nums; white-space: nowrap;
}
.hop-url { font-family: var(--font-mono); font-size: 12px; color: var(--text-primary); overflow-wrap: anywhere; }
.hop-meta { font-family: var(--font-mono); font-size: 11px; color: var(--text-muted); font-variant-numeric: tabular-nums; }

.header-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 16px; }
.header-item {
  padding: 12px; border-radius: 8px; background: var(--bg-canvas);
  border: 1px solid var(--border-hairline); display: flex; flex-direction: column; gap: 4px;
}
.header-item-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.header-name { font-family: var(--font-mono); font-size: 12px; font-weight: 500; color: var(--text-primary); overflow-wrap: anywhere; }
.header-val { font-size: 12px; color: var(--text-muted); overflow-wrap: anywhere; }

.scope-note {
  margin-top: 16px; padding: 12px 16px; border-radius: 8px;
  background: var(--bg-canvas); border: 1px solid var(--border-hairline);
  font-size: 12px; color: var(--text-muted);
}

.table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }
table { width: 100%; border-collapse: collapse; }
th {
  text-align: left; font-size: 12px; font-weight: 500; color: var(--text-muted);
  padding: 8px 12px; border-bottom: 1px solid var(--border-strong); white-space: nowrap;
}
td {
  padding: 12px; border-bottom: 1px solid var(--border-hairline);
  vertical-align: top; font-size: 13px;
}
tr:last-child td { border-bottom: none; }
.col-w-id { width: 76px; }
.col-w-sev { width: 88px; }
.col-w-owasp { width: 96px; }
.col-w-cat { width: 128px; }
.col-w-score { width: 80px; }
.col-w-perim { width: 72px; }
.col-w-verdict { width: 136px; }
.ev-title { font-weight: 700; color: var(--text-primary); margin-bottom: 4px; }
.ev-detail { color: var(--text-secondary); font-size: 13px; overflow-wrap: anywhere; }
.ev-artifact {
  margin-top: 8px; padding: 8px 12px; border-radius: 8px; background: var(--bg-canvas);
  border: 1px solid var(--border-hairline); font-family: var(--font-mono); font-size: 12px;
  color: var(--text-secondary); overflow-wrap: anywhere;
}
.num-col { text-align: right; font-family: var(--font-mono); font-variant-numeric: tabular-nums; white-space: nowrap; }
.empty-state {
  padding: 16px; border-radius: 8px; background: var(--safe-tint);
  color: var(--safe); font-size: 13px;
  border: 1px solid var(--border-strong);
  border-color: color-mix(in srgb, var(--safe) 24%, transparent);
}
.divider-section { margin-top: 16px; padding-top: 16px; border-top: 1px solid var(--border-hairline); }
.summary-strip { font-size: 13px; color: var(--text-primary); }
.footer {
  font-size: 12px; color: var(--text-muted);
  display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px;
  padding-top: 12px; border-top: 1px solid var(--border-hairline);
}

@media (max-width: 860px) {
  .col-5, .col-6, .col-7 { grid-column: span 12; }
  body { padding: calc(16px + env(safe-area-inset-top)) calc(16px + env(safe-area-inset-right)) calc(32px + env(safe-area-inset-bottom)) calc(16px + env(safe-area-inset-left)); }
  .card { padding: 16px; }
}

@media (max-width: 640px) {
  .kv-row { grid-template-columns: 80px minmax(0, 1fr); gap: 8px; }
  .bar-row { grid-template-columns: 92px minmax(0, 1fr) 40px; gap: 8px; }
  .hop-node { min-width: 0; flex-basis: 100%; }
  .responsive-table thead { display: none; }
  .responsive-table, .responsive-table tbody { display: block; width: 100%; }
  .responsive-table tr {
    display: flex; flex-direction: column; gap: 8px;
    padding: 12px; margin-bottom: 12px; border-radius: 8px;
    background: var(--bg-canvas); border: 1px solid var(--border-hairline);
  }
  .responsive-table tr:last-child { margin-bottom: 0; }
  .responsive-table td {
    display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between;
    gap: 8px; padding: 0; border: none; text-align: left; white-space: normal;
  }
  .responsive-table td::before {
    content: attr(data-label); font-size: 12px; color: var(--text-muted);
    flex-shrink: 0; min-width: 64px;
  }
  .responsive-table td.cell-block { flex-direction: column; }
  .responsive-table td.num-col { text-align: left; }
}

@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    transition-duration: 0.01ms !important;
    animation-duration: 0.01ms !important;
  }
}

@media print {
  :root, :root[data-theme="dark"], :root[data-theme="light"] {
    color-scheme: light;
    --bg-canvas: #FFFFFF;
    --bg-surface: #FFFFFF;
    --bg-raised: #F4F4F5;
    --text-primary: #111111;
    --text-secondary: #3F3F46;
    --text-muted: #52525B;
    --border-hairline: rgba(17, 17, 17, 0.14);
    --border-strong: rgba(17, 17, 17, 0.26);
    --accent: #0F766E;
    --accent-tint: rgba(15, 118, 110, 0.08);
    --bar-muted: #71717A;
    --safe: #047857;
    --safe-tint: rgba(4, 120, 87, 0.08);
    --warn: #B45309;
    --warn-tint: rgba(180, 83, 9, 0.08);
    --danger: #B91C1C;
    --danger-tint: rgba(185, 28, 28, 0.08);
    --shadow-card: none;
  }
  body { padding: 0; }
  .theme-btn { display: none; }
  .card { break-inside: avoid; }
}
"#;

const REPORT_FAVICON_DATA_URI: &str = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect x='2' y='2' width='60' height='60' rx='15' fill='%2311161D' stroke='%23334155' stroke-width='2'/%3E%3Cpath d='M47 16.2 L32 10.6 L14.8 16.9 C13.7 17.3 13 18.3 13 19.5 V31.6 C13 38.6 16.3 44.6 21.8 48.8 L26.5 43.2 C22.5 40.3 20.2 36.4 20.2 31.6 V22.4 L32 18.1 L41.5 21.6 Z' fill='%23F1F5F9'/%3E%3Cpath d='M51 20.8 V31.6 C51 42.6 43.2 50.6 32.6 54.1 C32.2 54.2 31.8 54.2 31.4 54.1 C28.8 53.2 26.4 52 24.3 50.5 L29.2 44.8 C30.1 45.3 31 45.8 32 46.1 C39.4 43.3 43.8 37.9 43.8 31.6 V25.8 L32 37.6 L24.8 30.4 L29.5 25.7 L32 28.2 L46.2 14 Z' fill='%232DD4BF'/%3E%3C/svg%3E";
const ICON_SHIELD: &str = r##"<svg class="brand-mark-svg" viewBox="0 0 64 64" fill="none" aria-hidden="true"><rect x="2" y="2" width="60" height="60" rx="15" fill="#11161D" stroke="#334155" stroke-width="2"/><path d="M47 16.2 L32 10.6 L14.8 16.9 C13.7 17.3 13 18.3 13 19.5 V31.6 C13 38.6 16.3 44.6 21.8 48.8 L26.5 43.2 C22.5 40.3 20.2 36.4 20.2 31.6 V22.4 L32 18.1 L41.5 21.6 L47 16.2 Z" fill="#F1F5F9"/><path d="M51 20.8 V31.6 C51 42.6 43.2 50.6 32.6 54.1 C32.2 54.2 31.8 54.2 31.4 54.1 C28.8 53.2 26.4 52 24.3 50.5 L29.2 44.8 C30.1 45.3 31 45.8 32 46.1 C39.4 43.3 43.8 37.9 43.8 31.6 V25.8 L32 37.6 L24.8 30.4 L29.5 25.7 L32 28.2 L46.2 14 L51 20.8 Z" fill="#2DD4BF"/></svg>"##;
const ICON_THEME: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>"#;

pub fn render_single_html(report: &ScanReport) -> String {
    let meta_csp = report_meta_csp_content();
    let tone = verdict_tone_class(report.verdict);
    let fill_cls = match report.verdict {
        Verdict::Safe => "fill-safe",
        Verdict::Suspicious | Verdict::Unreachable | Verdict::InvalidInput => "fill-warn",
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

    let max_cat_score = categories
        .iter()
        .map(|(cat, _)| *report.category_scores.get(cat.key()).unwrap_or(&0))
        .max()
        .unwrap_or(0);

    let mut bars_html = String::new();
    for (cat, label) in categories {
        let val = *report.category_scores.get(cat.key()).unwrap_or(&0);
        let pct = val.min(100);
        let bar_cls = if val > 0 && val == max_cat_score {
            match report.verdict {
                Verdict::Safe => "fill-accent",
                Verdict::Suspicious | Verdict::Unreachable | Verdict::InvalidInput => "fill-warn",
                Verdict::High | Verdict::Critical | Verdict::Blocked => "fill-danger",
            }
        } else if val > 0 {
            "fill-muted"
        } else {
            ""
        };
        bars_html.push_str(&format!(
            r#"<div class="bar-row"><div class="bar-label">{label}</div><div class="bar-track"><div class="meter-fill {bar_cls}" style="width:{pct}%;"></div></div><div class="bar-val">+{val}</div></div>"#
        ));
    }

    let warnings_html = if report.warnings.is_empty() {
        String::new()
    } else {
        let joined = report
            .warnings
            .iter()
            .map(|w| escape_html(w))
            .collect::<Vec<_>>()
            .join("；");
        format!(r#"<div class="notice-bar">安全边界提示：{joined}</div>"#)
    };

    let hops_html = if report.hops.is_empty() {
        if report.offline_mode {
            r#"<div class="kv-v-sans text-muted">离线零发包模式下未发起网络请求，仅完成本地词法、同形字、品牌规则与离线情报检测。</div>"#.to_string()
        } else {
            r#"<div class="kv-v-sans text-muted">未产生网络跳步记录（请求已前置拦截或未能建立连接）。</div>"#.to_string()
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
                        r#"<div class="hop-meta text-danger">{}</div>"#,
                        escape_html(e)
                    )
                })
                .unwrap_or_default();
            s.push_str(&format!(
                r#"<div class="hop-node"><div class="hop-head"><span class="code-tag">HOP-{:02}</span><span class="hop-meta">{status_txt}{rtype} · {} ms</span></div><div class="hop-url">{}</div><div class="hop-meta">IP {}</div>{err_html}</div>"#,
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
        r#"<div class="empty-state">本次体检未触发钓鱼或恶意风险证据，当前链接在已开启的检查维度下表现正常。</div>"#.to_string()
    } else {
        let mut rows = String::from(
            r#"<div class="table-wrap"><table class="responsive-table"><thead><tr><th class="col-w-id">编号</th><th class="col-w-sev">级别</th><th class="col-w-cat">维度</th><th>判定说明与证据切片</th><th class="num-col col-w-score">权重</th></tr></thead><tbody>"#,
        );
        for ev in &report.evidences {
            let art_html = ev
                .artifact
                .as_deref()
                .map(|a| format!(r#"<div class="ev-artifact">{}</div>"#, escape_html(a)))
                .unwrap_or_default();
            rows.push_str(&format!(
                r#"<tr><td data-label="编号"><span class="code-tag">{}</span></td><td data-label="级别"><span class="badge {}"><span class="dot"></span>{}</span></td><td data-label="维度" class="text-secondary">{}</td><td data-label="判定说明" class="cell-block"><div class="ev-title">{}</div><div class="ev-detail">{}</div>{art_html}</td><td data-label="权重" class="num-col">+{}</td></tr>"#,
                escape_html(&ev.id),
                severity_tone_class(ev.severity),
                ev.severity.zh_label(),
                ev.category.zh_label(),
                escape_html(&ev.title),
                escape_html(&ev.detail),
                ev.score
            ));
        }
        rows.push_str("</tbody></table></div>");
        rows
    };

    let perimeter_section = if let Some(ref p) = report.perimeter {
        let mut hcards = String::from(r#"<div class="header-grid">"#);
        for hc in &p.headers {
            let (badge_cls, badge_txt) = if hc.healthy {
                ("tone-safe", "正常")
            } else if hc.present {
                ("tone-warn", "需收紧")
            } else {
                ("tone-neutral", "缺失")
            };
            hcards.push_str(&format!(
                r#"<div class="header-item"><div class="header-item-top"><span class="header-name">{}</span><span class="badge {badge_cls}"><span class="dot"></span>{badge_txt}</span></div><div class="header-val">{}</div></div>"#,
                escape_html(&hc.name),
                escape_html(hc.summary.as_deref().unwrap_or("-"))
            ));
        }
        hcards.push_str("</div>");

        let findings_html = if p.findings.is_empty() {
            r#"<div class="empty-state">已检查的 HTTP 响应头、会话 Cookie 标志、第三方脚本 SRI 与错误面均未发现明显薄弱项。</div>"#.to_string()
        } else {
            let mut rows = String::from(
                r#"<div class="table-wrap"><table class="responsive-table"><thead><tr><th class="col-w-owasp">OWASP 映射</th><th class="col-w-sev">级别</th><th>边缘安全观察与加固建议</th></tr></thead><tbody>"#,
            );
            for f in &p.findings {
                let art_html = f
                    .artifact
                    .as_deref()
                    .map(|a| format!(r#"<div class="ev-artifact">{}</div>"#, escape_html(a)))
                    .unwrap_or_default();
                rows.push_str(&format!(
                    r#"<tr><td data-label="OWASP"><span class="code-tag">{}</span></td><td data-label="级别"><span class="badge {}"><span class="dot"></span>{}</span></td><td data-label="观察建议" class="cell-block"><div class="ev-title">{}</div><div class="ev-detail">{}</div>{art_html}</td></tr>"#,
                    escape_html(&f.owasp_ref),
                    severity_tone_class(f.severity),
                    f.severity.zh_label(),
                    escape_html(&f.title),
                    escape_html(&f.detail),
                ));
            }
            rows.push_str("</tbody></table></div>");
            rows
        };

        format!(
            r#"<section class="card">
      <div class="card-head">
        <div class="card-title">OWASP Top 10:2025 被动周边安全态势</div>
        <div class="card-head-right">
          <span class="card-meta">姿态分 {} / 100（独立于钓鱼风险分）</span>
          <span class="badge {}"><span class="dot"></span>评级 {} · {}</span>
        </div>
      </div>
      {hcards}
      {findings_html}
      <div class="scope-note">{}</div>
    </section>"#,
            p.posture_score,
            grade_tone_class(p.grade),
            p.grade.code(),
            p.grade.zh_label(),
            escape_html(&p.unverified_scope_note),
        )
    } else {
        String::new()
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
              <div class="kv-row"><div class="kv-k">有效期</div><div class="kv-v">{} 至 {}（剩余 {} 天）</div></div>
              <div class="kv-row"><div class="kv-k">证书链长度</div><div class="kv-v">{}（自签名：{}）</div></div>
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
                    .join("，")
            })
        )
    } else {
        r#"<div class="kv-v-sans text-muted">未执行原生 TLS 审计（非 HTTPS 链接、离线模式或连接已拦截）。</div>"#.to_string()
    };

    let rdap_block = if let Some(ref rdap) = report.rdap {
        let age_txt = rdap
            .domain_age_days
            .map(|d| {
                format!(
                    "{d} 天（注册于 {}）",
                    rdap.registered_at.as_deref().unwrap_or("-")
                )
            })
            .unwrap_or_else(|| {
                rdap.error
                    .clone()
                    .unwrap_or_else(|| "未返回注册时间".to_string())
            });
        format!(
            r#"<div class="kv-list divider-section">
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
        let cross_forms = if h.cross_domain_form_actions.is_empty() {
            "无".to_string()
        } else {
            h.cross_domain_form_actions.join("，")
        };
        let obf_js = if h.obfuscated_js_hits.is_empty() {
            "未发现".to_string()
        } else {
            h.obfuscated_js_hits.join("；")
        };
        let claimed = if h.claimed_brands.is_empty() {
            "无".to_string()
        } else {
            h.claimed_brands.join("、")
        };
        format!(
            r#"<div class="kv-list">
              <div class="kv-row"><div class="kv-k">页面标题</div><div class="kv-v-sans">{}</div></div>
              <div class="kv-row"><div class="kv-k">内容类型</div><div class="kv-v">{}（{} 字节）</div></div>
              <div class="kv-row"><div class="kv-k">密码输入框</div><div class="kv-v-sans">{}</div></div>
              <div class="kv-row"><div class="kv-k">跨域表单提交</div><div class="kv-v">{}</div></div>
              <div class="kv-row"><div class="kv-k">隐蔽 iframe</div><div class="kv-v">{} 个</div></div>
              <div class="kv-row"><div class="kv-k">可疑下载</div><div class="kv-v">{}</div></div>
              <div class="kv-row"><div class="kv-k">混淆脚本</div><div class="kv-v-sans">{}</div></div>
              <div class="kv-row"><div class="kv-k">宣称品牌</div><div class="kv-v-sans">{}</div></div>
            </div>"#,
            escape_html(h.title.as_deref().unwrap_or("-")),
            escape_html(h.content_type.as_deref().unwrap_or("-")),
            h.body_bytes,
            if h.has_password_input {
                "检测到"
            } else {
                "未发现"
            },
            escape_html(&cross_forms),
            h.hidden_iframes,
            escape_html(h.suspicious_download.as_deref().unwrap_or("无")),
            escape_html(&obf_js),
            escape_html(&claimed),
        )
    } else {
        r#"<div class="kv-v-sans text-muted">未拉取目标 HTML 文档（离线模式或已前置阻断）。</div>"#
            .to_string()
    };

    let coverage_detail_row = if report.coverage.completed_names.is_empty()
        && report.coverage.skipped_names.is_empty()
    {
        String::new()
    } else {
        let mut tags = String::new();
        for name in &report.coverage.completed_names {
            tags.push_str(&format!(
                r#"<span class="badge tone-safe"><span class="dot"></span>{}</span>"#,
                escape_html(name)
            ));
        }
        for name in &report.coverage.skipped_names {
            tags.push_str(&format!(
                r#"<span class="badge tone-neutral">{}</span>"#,
                escape_html(name)
            ));
        }
        format!(
            r#"<div class="kv-row"><div class="kv-k">覆盖明细</div><div class="coverage-tags">{tags}</div></div>"#
        )
    };

    let site_type_row = if let Some(ref sp) = report.site_profile {
        format!(
            r#"<div class="kv-row"><div class="kv-k">网站类型</div><div class="kv-v-sans"><span class="badge tone-accent"><span class="dot"></span>{}</span><span class="card-meta inline-meta-gap">置信度 {}%</span></div></div>"#,
            escape_html(&sp.primary_type),
            sp.confidence
        )
    } else {
        String::new()
    };

    let site_profile_block = if let Some(ref sp) = report.site_profile {
        let tags_str = if sp.sub_tags.is_empty() {
            "-".to_string()
        } else {
            sp.sub_tags.join(" · ")
        };
        let signals_str = if sp.signals.is_empty() {
            "-".to_string()
        } else {
            sp.signals.join("；")
        };
        format!(
            r#"<div class="kv-list divider-section">
              <div class="kv-row"><div class="kv-k">站点画像</div><div class="kv-v-sans">{}（{}%）</div></div>
              <div class="kv-row"><div class="kv-k">功能标签</div><div class="kv-v-sans">{}</div></div>
              <div class="kv-row"><div class="kv-k">技术指纹</div><div class="kv-v">{}</div></div>
              <div class="kv-row"><div class="kv-k">站点简介</div><div class="kv-v-sans">{}</div></div>
              <div class="kv-row"><div class="kv-k">分类依据</div><div class="kv-v-sans text-secondary">{}</div></div>
            </div>"#,
            escape_html(&sp.primary_type),
            sp.confidence,
            escape_html(&tags_str),
            escape_html(sp.tech_stack.as_deref().unwrap_or("-")),
            escape_html(sp.description.as_deref().unwrap_or("-")),
            escape_html(&signals_str),
        )
    } else {
        String::new()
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
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta http-equiv="Content-Security-Policy" content="{meta_csp}">
  <title>链盾 · phishprobe 网址安全体检报告</title>
  <link rel="icon" type="image/svg+xml" href="{REPORT_FAVICON_DATA_URI}">
  <style>{SHARED_CSS}</style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        {ICON_SHIELD}
        <span class="brand-name">链盾 · phishprobe</span>
        <span class="brand-sub">网址安全体检与周边态势报告</span>
      </div>
      <div class="topbar-right">
        <div class="meta-row">
          <span>v{}</span>
          <span>{}</span>
          <span>{}</span>
        </div>
        <button id="theme-toggle" class="theme-btn" type="button" aria-pressed="false">{ICON_THEME}<span id="theme-label">深色值守</span></button>
      </div>
    </header>

    {warnings_html}

    <section class="grid-12">
      <div class="card col-5">
        <div class="card-head">
          <div class="card-title">钓鱼与恶意综合判定</div>
          <span class="badge {tone}"><span class="dot"></span>{} · {}</span>
        </div>
        <div class="score-hero">
          <div class="score-num">{}<span class="score-max">/ 100</span></div>
          <div class="card-meta">耗时 {} ms</div>
        </div>
        <div class="meter-track"><div class="meter-fill {fill_cls}" style="width:{}%;"></div></div>
        <div class="kv-list">
          <div class="kv-row"><div class="kv-k">检测覆盖</div><div class="kv-v-sans">{}</div></div>
          {coverage_detail_row}
          {site_type_row}
          <div class="kv-row"><div class="kv-k">输入链接</div><div class="kv-v">{}</div></div>
          <div class="kv-row"><div class="kv-k">最终落点</div><div class="kv-v">{}</div></div>
          <div class="kv-row"><div class="kv-k">有效根域</div><div class="kv-v">{}</div></div>
          <div class="kv-row"><div class="kv-k">落点 IP</div><div class="kv-v">{}</div></div>
        </div>
      </div>

      <div class="card col-7">
        <div class="card-head">
          <div class="card-title">多维风险分值拆解</div>
          <span class="card-meta">命中 {} 条去重证据（单维封顶）</span>
        </div>
        <div class="bar-list">{bars_html}</div>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title">重定向跳转轨迹链</div>
        <span class="card-meta">共 {} 跳（每跳经抗 SSRF 校验与凭据剥离）</span>
      </div>
      {hops_html}
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title">可解释证据链明细</div>
        <span class="card-meta">按风险权重降序排列</span>
      </div>
      {evidences_html}
    </section>

    {perimeter_section}

    <section class="grid-12">
      <div class="card col-6">
        <div class="card-head">
          <div class="card-title">TLS 证书链与 RDAP 档案</div>
        </div>
        {tls_block}
        {rdap_block}
      </div>

      <div class="card col-6">
        <div class="card-head">
          <div class="card-title">HTML 静态审计、站点画像与情报</div>
        </div>
        {html_block}
        {site_profile_block}
        <div class="kv-list divider-section">
          <div class="kv-row"><div class="kv-k">情报核验</div><div class="kv-v-sans">{}</div></div>
        </div>
      </div>
    </section>

    <footer class="footer">
      <span>由 phishprobe 单文件 Rust 安全引擎生成，全部动态字段已做 HTML 实体转义与 BiDi 清洗。</span>
      <span>支持亮暗双主题与打印 PDF 归档，仅供安全分析与防钓鱼辅助决策。</span>
    </footer>
  </div>
  <script>{REPORT_THEME_SCRIPT_BODY}</script>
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
        escape_html(&report.coverage.summary),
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
    let meta_csp = report_meta_csp_content();
    let mut rows = String::new();
    for (idx, r) in batch.reports.iter().enumerate() {
        let top_reason = r
            .evidences
            .first()
            .map(|e| e.title.as_str())
            .unwrap_or("未命中风险特征");
        let perim_badge = r
            .perimeter
            .as_ref()
            .map(|p| {
                format!(
                    r#"<span class="badge {}"><span class="dot"></span>{}</span>"#,
                    grade_tone_class(p.grade),
                    p.grade.code()
                )
            })
            .unwrap_or_else(|| r#"<span class="card-meta">-</span>"#.to_string());
        rows.push_str(&format!(
            r#"<tr><td data-label="序号"><span class="code-tag">#{:03}</span></td><td data-label="判定"><span class="badge {}"><span class="dot"></span>{}</span></td><td data-label="风险分" class="num-col">{}/100</td><td data-label="周边">{perim_badge}</td><td data-label="目标 URL" class="kv-v cell-block">{}</td><td data-label="首要依据" class="ev-detail cell-block">{}</td><td data-label="耗时" class="num-col">{} ms</td></tr>"#,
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
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta http-equiv="Content-Security-Policy" content="{meta_csp}">
  <title>链盾 · phishprobe 批量 URL 体检报告</title>
  <link rel="icon" type="image/svg+xml" href="{REPORT_FAVICON_DATA_URI}">
  <style>{SHARED_CSS}</style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        {ICON_SHIELD}
        <span class="brand-name">链盾 · phishprobe</span>
        <span class="brand-sub">批量并发安全体检报告</span>
      </div>
      <div class="topbar-right">
        <div class="meta-row">
          <span>v{}</span>
          <span>{}</span>
          <span>吞吐 {:.1} URLs/s</span>
        </div>
        <button id="theme-toggle" class="theme-btn" type="button" aria-pressed="false">{ICON_THEME}<span id="theme-label">深色值守</span></button>
      </div>
    </header>
    <section class="card">
      <div class="card-head">
        <div class="card-title">批量体检概览</div>
        <span class="card-meta">总耗时 {} ms · P50 {} ms · P95 {} ms</span>
      </div>
      <div class="meta-row summary-strip">
        <span>总计 {}</span>
        <span class="text-safe">未发现风险 {}</span>
        <span class="text-warn">可疑 {}</span>
        <span class="text-danger">高危与极高危 {}</span>
        <span class="text-danger">SSRF 阻断 {}</span>
        <span class="text-warn">无法检测与无效 {}</span>
      </div>
    </section>
    <section class="card">
      <div class="card-head">
        <div class="card-title">逐条体检结果</div>
      </div>
      <div class="table-wrap">
        <table class="responsive-table">
          <thead><tr><th class="col-w-id">序号</th><th class="col-w-verdict">判定</th><th class="num-col col-w-score">风险分</th><th class="col-w-perim">周边</th><th>目标 URL</th><th>首要命中依据</th><th class="num-col col-w-score">耗时</th></tr></thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
    </section>
  </div>
  <script>{REPORT_THEME_SCRIPT_BODY}</script>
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
        batch.unreachable_count + batch.invalid_count,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        Category, Evidence, FeedAudit, HeaderCheck, HtmlAudit, PerimeterAudit, PerimeterFinding,
        ScanCoverage,
    };
    use std::collections::BTreeMap;

    /// 纯 Rust FIPS 180-4 SHA-256，仅用于单元测试验证 CSP 脚本哈希零漂移。
    fn sha256_bytes(msg: &[u8]) -> [u8; 32] {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let bit_len = (msg.len() as u64) * 8;
        let mut padded = msg.to_vec();
        padded.push(0x80);
        while (padded.len() % 64) != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&bit_len.to_be_bytes());

        for chunk in padded.chunks_exact(64) {
            let mut w = [0u32; 64];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
            h[5] = h[5].wrapping_add(f);
            h[6] = h[6].wrapping_add(g);
            h[7] = h[7].wrapping_add(hh);
        }
        let mut out = [0u8; 32];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        let mut chunks = input.chunks_exact(3);
        for c in chunks.by_ref() {
            let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push(TABLE[(n & 0x3F) as usize] as char);
        }
        match chunks.remainder() {
            [a] => {
                let n = (*a as u32) << 16;
                out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
                out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
                out.push_str("==");
            }
            [a, b] => {
                let n = ((*a as u32) << 16) | ((*b as u32) << 8);
                out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
                out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
                out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
                out.push('=');
            }
            _ => {}
        }
        out
    }

    #[test]
    fn report_theme_script_sha256_matches_constant() {
        let digest = sha256_bytes(REPORT_THEME_SCRIPT_BODY.as_bytes());
        assert_eq!(base64_encode(&digest), REPORT_THEME_SCRIPT_SHA256);
    }

    #[test]
    fn escape_html_strips_bidi_and_control_characters() {
        let malicious = "https://\u{202E}moc.evil\u{0000}\u{0007}\u{001B}[31m/<script>";
        let escaped = escape_html(malicious);
        assert!(!escaped.contains('\u{202E}'));
        assert!(!escaped.contains('\u{0000}'));
        assert!(!escaped.contains('\u{0007}'));
        assert!(!escaped.contains('\u{001B}'));
        assert!(escaped.contains("&lt;script&gt;"));
    }

    #[test]
    fn html_report_escapes_xss_includes_csp_coverage_html_fields_and_print_reset() {
        let report = ScanReport {
            tool_version: "0.3.0".to_string(),
            scanned_at: "2026-12-29 10:00:00 UTC".to_string(),
            input_url: "https://evil.top/?q=<script>alert(1)</script>".to_string(),
            final_url: "https://evil.top/?q=<script>alert(1)</script>".to_string(),
            effective_domain: Some("evil.top".to_string()),
            final_ip: None,
            offline_mode: false,
            verdict: Verdict::High,
            risk_score: 60,
            duration_ms: 1,
            coverage: ScanCoverage {
                completed_checks: 4,
                total_checks: 5,
                summary: "已完成 4/5 维度".to_string(),
                completed_names: vec!["词法分析".to_string(), "HTML 审计".to_string()],
                skipped_names: vec!["RDAP（超时跳过）".to_string()],
            },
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
            site_profile: None,
            tls: None,
            rdap: None,
            html: Some(HtmlAudit {
                fetched: true,
                content_type: Some("text/html".to_string()),
                title: Some("登录验证\u{202E}evil".to_string()),
                body_bytes: 2048,
                has_password_input: true,
                cross_domain_form_actions: vec!["https://steal.xyz/post".to_string()],
                hidden_iframes: 1,
                suspicious_download: Some("update.exe".to_string()),
                obfuscated_js_hits: vec!["eval(atob(...))".to_string()],
                claimed_brands: vec!["支付宝".to_string()],
            }),
            perimeter: Some(PerimeterAudit {
                grade: PerimeterGrade::C,
                posture_score: 68,
                headers: vec![HeaderCheck {
                    name: "X-Test".to_string(),
                    present: true,
                    healthy: false,
                    summary: Some("<script>xss_hdr()</script>".to_string()),
                }],
                insecure_session_cookies: Vec::new(),
                missing_sri_scripts: Vec::new(),
                sourcemap_refs: Vec::new(),
                stack_trace_leaks: Vec::new(),
                findings: vec![PerimeterFinding {
                    owasp_ref: "A05:2025".to_string(),
                    severity: Severity::Medium,
                    title: "CSP <b>test</b>".to_string(),
                    detail: "detail".to_string(),
                    artifact: Some("<svg/onload=alert(2)>".to_string()),
                }],
                unverified_scope_note: "scope".to_string(),
            }),
            feeds: FeedAudit::default(),
            warnings: Vec::new(),
        };

        let html = render_single_html(&report);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<script>xss_hdr()</script>"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(!html.contains("<svg onload=alert(1)>"));
        assert!(!html.contains("<svg/onload=alert(2)>"));
        assert!(!html.contains('\u{202E}'));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains(&format!("'sha256-{REPORT_THEME_SCRIPT_SHA256}'")));
        assert!(html.contains("class=\"table-wrap\""));
        assert!(html.contains("update.exe"));
        assert!(html.contains("eval(atob(...))"));
        assert!(html.contains("RDAP（超时跳过）"));
        assert!(html.contains("@media print"));
    }
}
