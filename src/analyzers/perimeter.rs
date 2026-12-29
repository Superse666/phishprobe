//! OWASP Top 10:2025 被动 Web 周边安全审计模块。
//!
//! 设计原则（对齐 `web-perimeter-owasp-2025-audit` 规范）：
//! 1. **零额外侵入发包**：仅分析追踪最终落点已返回的 HTTP 响应头与 HTML 文本；
//! 2. **与钓鱼风险分严格解耦**：输出独立周边安全态势评级（A/B/C/D）；
//! 3. **降低误报**：精确区分认证会话 Cookie 与普通访客追踪 Cookie，同品牌静态 CDN 识别为一方资源，
//!    堆栈泄露排除 `<code>`/`<pre>` 示例块；
//! 4. **完整覆盖**：聚合多条 CSP、`Max-Age` 大小写无关、`frame-ancestors *`、`script-src-elem`/通配源、
//!    `Referrer-Policy` 不安全策略、`Permissions-Policy` 与托管平台租户级 SRI 边界。

use crate::analyzers::brand_zh::{is_same_trust_boundary, BrandRules};
use crate::models::{HeaderCheck, PerimeterAudit, PerimeterFinding, PerimeterGrade, Severity};
use crate::net::http_client::CapturedHeaders;
use scraper::{Html, Node, Selector};
use std::sync::OnceLock;
use url::Url;

const UNVERIFIED_SCOPE_NOTE: &str = "本项仅基于公开 HTTP 响应头与静态 HTML 做被动边缘审计，不替代应用层代码审计或认证测试（A01 越权访问控制、A07 认证与会话生命周期、A05/A06 注入与业务逻辑、A09 内部安全日志告警均属于未验证范围）。";

/// 常见访客追踪 / 统计类非认证 Cookie 黑名单（避免把 BIDUPSID 等误判为会话凭据）
const NON_AUTH_TRACKING_COOKIES: &[&str] = &[
    "bidupsid",
    "baiduid",
    "baiduid_bfess",
    "h_ps_pssid",
    "pssid",
    "pstm",
    "_ga",
    "_gid",
    "_gat",
    "bd_home",
    "bd_upn",
    "delper",
    "zfy",
];

/// 明确的认证/会话 Cookie 精确名称
const EXACT_SESSION_COOKIE_NAMES: &[&str] = &[
    "sid",
    "session",
    "sessionid",
    "session_id",
    "jsessionid",
    "phpsessid",
    "aspsessionid",
    "asp.net_sessionid",
    "connect.sid",
    "jwt",
    "token",
    "auth",
    "auth_token",
    "access_token",
    "refresh_token",
    "id_token",
    "csrf_token",
    "csrftoken",
    "xsrf-token",
    "__host-session",
    "__secure-session",
];

/// 认证/会话 Cookie 的词元级前缀/后缀模式
const SESSION_COOKIE_TOKENS: &[&str] = &[
    "session",
    "sessid",
    "jsessionid",
    "phpsessid",
    "auth",
    "token",
    "jwt",
    "csrf",
    "xsrf",
];

const STACK_TRACE_SIGNATURES: &[(&str, &str)] = &[
    ("java.sql.sqlexception", "Java SQL 异常堆栈"),
    ("prismaclientknownrequesterror", "Prisma 数据库错误详情"),
    (
        "traceback (most recent call last):",
        "Python Traceback 堆栈",
    ),
    ("at object.<anonymous>", "Node.js 源码调用栈"),
    ("/var/task/", "云函数内部路径泄露 (/var/task/)"),
    ("fatal error: uncaught", "PHP 未捕获致命错误详情"),
];

const SAFE_REFERRER_POLICIES: &[&str] = &[
    "no-referrer",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
];

fn script_src_selector() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("script[src]").expect("valid script[src] selector"))
}

/// 大小写无关解析 HSTS `max-age` 指令（完整支持 `Max-Age=31536000`、`max-age="31536000"`）。
fn parse_hsts_max_age(value: &str) -> Option<u64> {
    for part in value.split(';') {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("max-age") {
            if let Ok(secs) = v.trim().trim_matches('"').parse::<u64>() {
                return Some(secs);
            }
        }
    }
    None
}

fn parse_csp_directives(csp: &str) -> Vec<(String, String)> {
    csp.split(';')
        .filter_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut parts = trimmed.splitn(2, char::is_whitespace);
            let name = parts.next()?.trim().to_ascii_lowercase();
            let val = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
            Some((name, val))
        })
        .collect()
}

/// 提取多条 CSP 策略（兼容单独通过 `content_security_policy` 构造的场景及 `headers.get_all` 多头聚合）。
fn collect_csp_policies(headers: &CapturedHeaders) -> Vec<String> {
    if !headers.content_security_policies.is_empty() {
        return headers
            .content_security_policies
            .iter()
            .flat_map(|h| h.split(','))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    headers
        .content_security_policy
        .as_deref()
        .map(|h| {
            h.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn is_effective_frame_ancestors(val: &str) -> bool {
    let tokens: Vec<&str> = val.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }
    // `frame-ancestors *`、`http:`、`https:` 等同允许任意第三方网站嵌入，不具备防点击劫持能力
    !tokens
        .iter()
        .any(|t| matches!(*t, "*" | "http:" | "https:"))
}

fn has_wildcard_script_source(val: &str) -> Option<&'static str> {
    for tok in val.split_whitespace() {
        match tok {
            "*" => return Some("*"),
            "http:" => return Some("http:"),
            "https:" => return Some("https:"),
            "data:" => return Some("data:"),
            _ => {}
        }
    }
    None
}

fn evaluate_referrer_policy(raw: &str) -> (bool, String) {
    // 浏览器按逗号分隔列表取最后一个可识别的策略值
    let effective = raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .rfind(|s| !s.is_empty())
        .unwrap_or_default();
    let healthy = SAFE_REFERRER_POLICIES.contains(&effective.as_str());
    (healthy, effective)
}

fn is_session_like_cookie(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() || NON_AUTH_TRACKING_COOKIES.contains(&lower.as_str()) {
        return false;
    }
    if EXACT_SESSION_COOKIE_NAMES.contains(&lower.as_str()) {
        return true;
    }
    let tokens: Vec<&str> = lower
        .split(['_', '-', '.'])
        .filter(|t| !t.is_empty())
        .collect();
    tokens
        .iter()
        .any(|t| *t == "sid" || SESSION_COOKIE_TOKENS.contains(t))
}

/// 提取正文文本，跳过 `<code>`、`<pre>`、`<script>`、`<style>` 内部内容，
/// 防止技术文章/文档页面展示 Python Traceback 或 SQL 异常示例时触发堆栈泄露误报。
fn extract_visible_non_code_text(doc: &Html) -> String {
    let mut out = String::new();
    for node in doc.tree.nodes() {
        let Node::Text(t) = node.value() else {
            continue;
        };
        let inside_code_or_script = node.ancestors().any(|anc| {
            anc.value().as_element().is_some_and(|el| {
                let name = el.name();
                name.eq_ignore_ascii_case("code")
                    || name.eq_ignore_ascii_case("pre")
                    || name.eq_ignore_ascii_case("script")
                    || name.eq_ignore_ascii_case("style")
            })
        });
        if !inside_code_or_script {
            out.push_str(t);
            out.push('\n');
        }
    }
    out
}

/// 精确提取所有 `sourceMappingURL=` 引用，截断至首个空白、引号、注释结束符 `*/`、`<`、`>` 或 `;` 边界。
fn extract_sourcemap_refs(body: &str) -> Vec<String> {
    let mut refs = Vec::new();
    let needle = "sourceMappingURL=";
    let mut search_from = 0usize;

    while let Some(rel_idx) = body[search_from..].find(needle) {
        let val_start = search_from + rel_idx + needle.len();
        let rest = &body[val_start..];
        let trimmed = rest.trim_start();
        let mut end = trimmed.len();
        for (idx, ch) in trimmed.char_indices() {
            if ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | ';' | ')') {
                end = idx;
                break;
            }
            if trimmed[idx..].starts_with("*/") {
                end = idx;
                break;
            }
        }
        let candidate = trimmed[..end].trim();
        if !candidate.is_empty() && !candidate.starts_with("data:") {
            let short: String = candidate.chars().take(120).collect();
            if !refs.contains(&short) {
                refs.push(short);
                if refs.len() >= 3 {
                    break;
                }
            }
        }
        search_from = val_start;
        if search_from >= body.len() {
            break;
        }
    }
    refs
}

/// 对已捕获的 HTTP 响应头与 HTML 正文执行 OWASP Top 10:2025 被动周边安全审计。
pub fn audit_perimeter_passive(
    final_url: &Url,
    headers: &CapturedHeaders,
    body_text: Option<&str>,
    rules: &BrandRules,
) -> PerimeterAudit {
    let is_https = final_url.scheme() == "https";
    let mut score: i32 = 100;
    let mut header_checks = Vec::new();
    let mut findings = Vec::new();
    let mut insecure_session_cookies = Vec::new();
    let mut missing_sri_scripts = Vec::new();
    let mut sourcemap_refs = Vec::new();
    let mut stack_trace_leaks = Vec::new();

    // 1. Strict-Transport-Security (A04:2025)
    if is_https {
        match headers.strict_transport_security.as_deref() {
            Some(hsts) => {
                let max_age = parse_hsts_max_age(hsts);
                let healthy = max_age.is_some_and(|s| s >= 15_552_000);
                let summary = match max_age {
                    Some(secs) => format!("max-age={secs}"),
                    None => "已设置但缺少有效 max-age".to_string(),
                };
                if !healthy {
                    score -= 8;
                    findings.push(PerimeterFinding {
                        owasp_ref: "A04:2025".to_string(),
                        severity: Severity::Low,
                        title: "HSTS max-age 偏短或格式异常".to_string(),
                        detail: "建议将 Strict-Transport-Security 的 max-age 设为至少 31536000（1 年）；includeSubDomains 与 preload 需先确认全部子域支持 HTTPS 后再审慎启用。".to_string(),
                        artifact: Some(hsts.chars().take(120).collect()),
                    });
                }
                header_checks.push(HeaderCheck {
                    name: "Strict-Transport-Security".to_string(),
                    present: true,
                    healthy,
                    summary: Some(summary),
                });
            }
            None => {
                score -= 12;
                header_checks.push(HeaderCheck {
                    name: "Strict-Transport-Security".to_string(),
                    present: false,
                    healthy: false,
                    summary: Some("缺失".to_string()),
                });
                findings.push(PerimeterFinding {
                    owasp_ref: "A04:2025".to_string(),
                    severity: Severity::Low,
                    title: "HTTPS 响应未启用 HSTS (Strict-Transport-Security)".to_string(),
                    detail: "未向浏览器声明强制 HTTPS 策略，首次访问存在协议降级窗口（注意：includeSubDomains/preload 应作为独立部署决策）。".to_string(),
                    artifact: None,
                });
            }
        }
    } else {
        score -= 20;
        header_checks.push(HeaderCheck {
            name: "Strict-Transport-Security".to_string(),
            present: false,
            healthy: false,
            summary: Some("当前为明文 HTTP".to_string()),
        });
        findings.push(PerimeterFinding {
            owasp_ref: "A04:2025".to_string(),
            severity: Severity::Medium,
            title: "最终落点仍使用明文 HTTP 传输".to_string(),
            detail: "未通过 301/308 自动跳转至 HTTPS，传输层缺乏加密与完整性保护。".to_string(),
            artifact: Some(final_url.scheme().to_string()),
        });
    }

    // 2. Content-Security-Policy 聚合多头审计 (A05:2025)
    let csp_policies = collect_csp_policies(headers);
    let mut csp_has_effective_frame_ancestors = false;
    let mut csp_has_wildcard_frame_ancestors = false;

    if !csp_policies.is_empty() {
        let mut any_unsafe_eval = false;
        let mut any_unprotected_unsafe_inline = false;
        let mut wildcard_script_hit: Option<&'static str> = None;

        for policy in &csp_policies {
            let directives = parse_csp_directives(policy);
            // 优先检查 script-src-elem / script-src，最后回退 default-src
            let script_vals: Vec<&str> = directives
                .iter()
                .filter(|(k, _)| k == "script-src-elem" || k == "script-src")
                .map(|(_, v)| v.as_str())
                .collect();
            let effective_script_vals: Vec<&str> = if script_vals.is_empty() {
                directives
                    .iter()
                    .filter(|(k, _)| k == "default-src")
                    .map(|(_, v)| v.as_str())
                    .collect()
            } else {
                script_vals
            };

            for sv in effective_script_vals {
                if sv.contains("'unsafe-eval'") {
                    any_unsafe_eval = true;
                }
                let has_nonce_or_hash = sv.contains("'nonce-")
                    || sv.contains("'sha256-")
                    || sv.contains("'sha384-")
                    || sv.contains("'sha512-")
                    || sv.contains("'strict-dynamic'");
                if sv.contains("'unsafe-inline'") && !has_nonce_or_hash {
                    any_unprotected_unsafe_inline = true;
                }
                if wildcard_script_hit.is_none() {
                    wildcard_script_hit = has_wildcard_script_source(sv);
                }
            }

            for (k, v) in &directives {
                if k == "frame-ancestors" {
                    if is_effective_frame_ancestors(v) {
                        csp_has_effective_frame_ancestors = true;
                    } else {
                        csp_has_wildcard_frame_ancestors = true;
                    }
                }
            }
        }

        let mut csp_healthy = true;
        if any_unsafe_eval {
            csp_healthy = false;
            score -= 10;
            findings.push(PerimeterFinding {
                owasp_ref: "A05:2025".to_string(),
                severity: Severity::Medium,
                title: "CSP 包含 script-src 'unsafe-eval'".to_string(),
                detail: "即使配置了 nonce 或 hash，'unsafe-eval' 仍允许动态代码求值，削弱 XSS 防护纵深。".to_string(),
                artifact: Some("script-src 'unsafe-eval'".to_string()),
            });
        }
        if any_unprotected_unsafe_inline {
            csp_healthy = false;
            score -= 8;
            findings.push(PerimeterFinding {
                owasp_ref: "A05:2025".to_string(),
                severity: Severity::Low,
                title: "CSP 允许无保护的 'unsafe-inline' 脚本执行".to_string(),
                detail: "script-src / script-src-elem 启用了 'unsafe-inline' 且未搭配 nonce/hash 或 'strict-dynamic'。".to_string(),
                artifact: Some("script-src 'unsafe-inline'".to_string()),
            });
        }
        if let Some(wc) = wildcard_script_hit {
            csp_healthy = false;
            score -= 8;
            findings.push(PerimeterFinding {
                owasp_ref: "A05:2025".to_string(),
                severity: Severity::Medium,
                title: format!("CSP 脚本指令包含宽松通配源 `{wc}`"),
                detail: "script-src / script-src-elem / default-src 配置了通配或协议级放行源，攻击者可借助任意托管站加载恶意脚本。".to_string(),
                artifact: Some(format!("script-src {wc}")),
            });
        }

        header_checks.push(HeaderCheck {
            name: "Content-Security-Policy".to_string(),
            present: true,
            healthy: csp_healthy,
            summary: Some(if csp_healthy {
                format!("已配置较严格策略（{} 条）", csp_policies.len())
            } else {
                format!("已配置但含宽松指令（{} 条）", csp_policies.len())
            }),
        });
    } else {
        score -= 14;
        header_checks.push(HeaderCheck {
            name: "Content-Security-Policy".to_string(),
            present: false,
            healthy: false,
            summary: Some("缺失".to_string()),
        });
        findings.push(PerimeterFinding {
            owasp_ref: "A05:2025".to_string(),
            severity: Severity::Low,
            title: "未配置 Content-Security-Policy (CSP)".to_string(),
            detail: "缺少 CSP 策略限制脚本、对象与外联源，浏览器无法在 XSS 发生时提供纵深缓解。"
                .to_string(),
            artifact: None,
        });
    }

    // 3. X-Content-Type-Options (A05:2025)
    match headers.x_content_type_options.as_deref() {
        Some(val) if val.eq_ignore_ascii_case("nosniff") => {
            header_checks.push(HeaderCheck {
                name: "X-Content-Type-Options".to_string(),
                present: true,
                healthy: true,
                summary: Some("nosniff".to_string()),
            });
        }
        Some(val) => {
            score -= 6;
            header_checks.push(HeaderCheck {
                name: "X-Content-Type-Options".to_string(),
                present: true,
                healthy: false,
                summary: Some(val.chars().take(48).collect()),
            });
        }
        None => {
            score -= 6;
            header_checks.push(HeaderCheck {
                name: "X-Content-Type-Options".to_string(),
                present: false,
                healthy: false,
                summary: Some("缺失".to_string()),
            });
        }
    }

    // 4. 点击劫持防护：X-Frame-Options 或有效 CSP frame-ancestors（拒绝 `frame-ancestors *`）(A05:2025)
    let xfo = headers.x_frame_options.as_deref();
    let xfo_healthy = xfo.is_some_and(|v| {
        let up = v.trim().to_ascii_uppercase();
        up == "DENY" || up == "SAMEORIGIN"
    });
    let clickjack_ok = csp_has_effective_frame_ancestors || xfo_healthy;
    header_checks.push(HeaderCheck {
        name: "X-Frame-Options / frame-ancestors".to_string(),
        present: xfo.is_some()
            || csp_has_effective_frame_ancestors
            || csp_has_wildcard_frame_ancestors,
        healthy: clickjack_ok,
        summary: Some(if csp_has_effective_frame_ancestors {
            "由有效 CSP frame-ancestors 覆盖".to_string()
        } else if let Some(v) = xfo {
            v.chars().take(48).collect()
        } else if csp_has_wildcard_frame_ancestors {
            "frame-ancestors *（允许任意站嵌入，不安全）".to_string()
        } else {
            "缺失".to_string()
        }),
    });
    if !clickjack_ok {
        score -= 6;
        if csp_has_wildcard_frame_ancestors {
            findings.push(PerimeterFinding {
                owasp_ref: "A05:2025".to_string(),
                severity: Severity::Low,
                title: "CSP frame-ancestors 配置为通配放行".to_string(),
                detail: "frame-ancestors 使用了 `*` 或泛协议源，无法防御点击劫持，建议改为 `'none'` 或 `'self'`。".to_string(),
                artifact: Some("frame-ancestors *".to_string()),
            });
        }
    }

    // 5. Referrer-Policy（排除 `unsafe-url` / `no-referrer-when-downgrade`）(A05:2025)
    match headers.referrer_policy.as_deref() {
        Some(rp) => {
            let (rp_healthy, effective_rp) = evaluate_referrer_policy(rp);
            header_checks.push(HeaderCheck {
                name: "Referrer-Policy".to_string(),
                present: true,
                healthy: rp_healthy,
                summary: Some(rp.chars().take(64).collect()),
            });
            if !rp_healthy {
                score -= 5;
                findings.push(PerimeterFinding {
                    owasp_ref: "A05:2025".to_string(),
                    severity: Severity::Low,
                    title: format!("Referrer-Policy 策略过于宽松 ({effective_rp})"),
                    detail: "当前策略可能在跨站导航时泄露完整 URL 与查询参数，建议改为 `strict-origin-when-cross-origin` 或 `no-referrer`。".to_string(),
                    artifact: Some(rp.chars().take(64).collect()),
                });
            }
        }
        None => {
            score -= 4;
            header_checks.push(HeaderCheck {
                name: "Referrer-Policy".to_string(),
                present: false,
                healthy: false,
                summary: Some("缺失".to_string()),
            });
        }
    }

    // 6. Permissions-Policy 审计 (A05:2025)
    match headers.permissions_policy.as_deref() {
        Some(pp) => {
            let lower = pp.to_ascii_lowercase();
            let overly_broad = lower.contains("camera=*")
                || lower.contains("microphone=*")
                || lower.contains("geolocation=*")
                || lower.contains("payment=*");
            header_checks.push(HeaderCheck {
                name: "Permissions-Policy".to_string(),
                present: true,
                healthy: !overly_broad,
                summary: Some(pp.chars().take(64).collect()),
            });
            if overly_broad {
                score -= 4;
                findings.push(PerimeterFinding {
                    owasp_ref: "A05:2025".to_string(),
                    severity: Severity::Low,
                    title: "Permissions-Policy 对敏感硬件权限配置了通配放行 (*)".to_string(),
                    detail: "建议收紧 camera / microphone / geolocation / payment 等敏感浏览器能力，避免任意嵌套源滥用。".to_string(),
                    artifact: Some(pp.chars().take(120).collect()),
                });
            }
        }
        None => {
            header_checks.push(HeaderCheck {
                name: "Permissions-Policy".to_string(),
                present: false,
                healthy: false,
                summary: Some("未配置".to_string()),
            });
        }
    }

    // 7. Session Cookie 安全属性审计 (A07:2025) —— 绝不回显 Cookie 值，仅记录名称
    for raw_cookie in &headers.set_cookies {
        let mut parts = raw_cookie.split(';');
        let first = parts.next().unwrap_or_default().trim();
        let cookie_name = first.split('=').next().unwrap_or_default().trim();
        if cookie_name.is_empty() || !is_session_like_cookie(cookie_name) {
            continue;
        }
        let attrs: Vec<String> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();
        let has_httponly = attrs.iter().any(|a| a == "httponly");
        let has_secure = attrs.iter().any(|a| a == "secure");
        let samesite = attrs.iter().find_map(|a| a.strip_prefix("samesite="));

        let mut missing = Vec::new();
        if !has_httponly {
            missing.push("HttpOnly");
        }
        if !has_secure {
            if samesite == Some("none") {
                missing.push("Secure(配合SameSite=None)");
            } else {
                missing.push("Secure");
            }
        }
        if samesite.is_none() {
            missing.push("SameSite");
        }

        if !missing.is_empty() {
            insecure_session_cookies.push(format!("{cookie_name} 缺少 {}", missing.join("/")));
        }
    }
    if !insecure_session_cookies.is_empty() {
        score -= (insecure_session_cookies.len() as i32 * 8).min(16);
        findings.push(PerimeterFinding {
            owasp_ref: "A07:2025".to_string(),
            severity: Severity::Medium,
            title: format!(
                "检测到 {} 个认证/会话 Cookie 缺少安全标志",
                insecure_session_cookies.len()
            ),
            detail: "认证或会话 Cookie 应配置 HttpOnly、Secure 与适当的 SameSite 属性（且状态变更接口需独立 CSRF 防护）。".to_string(),
            artifact: Some(insecure_session_cookies.join("；")),
        });
    }

    // 8. 供应链完整性 (SRI / Source Map, A03/A08:2025) 与错误堆栈泄露 (A09/A10:2025)
    if let Some(body) = body_text {
        let page_host = final_url.host_str().unwrap_or_default();
        let document = Html::parse_document(body);

        for el in document.select(script_src_selector()) {
            let Some(src) = el.value().attr("src") else {
                continue;
            };
            let trimmed = src.trim();
            if !(trimmed.starts_with("http://")
                || trimmed.starts_with("https://")
                || trimmed.starts_with("//"))
            {
                continue;
            }
            if let Ok(script_url) = final_url.join(trimmed) {
                let script_host = script_url.host_str().unwrap_or_default();
                let is_third_party = !page_host.is_empty()
                    && !script_host.is_empty()
                    && !is_same_trust_boundary(page_host, script_host, rules);
                let has_integrity = el
                    .value()
                    .attr("integrity")
                    .is_some_and(|v| !v.trim().is_empty());
                if is_third_party && !has_integrity && missing_sri_scripts.len() < 6 {
                    missing_sri_scripts.push(script_url.to_string());
                }
            }
        }

        if !missing_sri_scripts.is_empty() {
            score -= 6;
            findings.push(PerimeterFinding {
                owasp_ref: "A08:2025".to_string(),
                severity: Severity::Low,
                title: format!(
                    "发现 {} 个第三方外链脚本未启用子资源完整性 (SRI)",
                    missing_sri_scripts.len()
                ),
                detail: "外部第三方 CDN 脚本缺少 integrity 校验属性，若外部源被劫持可能引入供应链脚本篡改。".to_string(),
                artifact: Some(missing_sri_scripts.join(" | ")),
            });
        }

        // 检查 Source Map 暴露引用（精确截断至空白/引号/注释符/标签边界）
        sourcemap_refs = extract_sourcemap_refs(body);
        if !sourcemap_refs.is_empty() {
            score -= 4;
            findings.push(PerimeterFinding {
                owasp_ref: "A03:2025".to_string(),
                severity: Severity::Info,
                title: "页面包含生产环境 Source Map 引用线索".to_string(),
                detail: "若对应 .map 文件公网可读，可能暴露前端源码结构与接口细节。".to_string(),
                artifact: Some(sourcemap_refs.join(", ")),
            });
        }

        // 检查错误堆栈泄露指纹（排除 `<code>`/`<pre>` 文档示例块；5xx 错误页保留原始高权重）
        let is_5xx = headers.status_code.is_some_and(|c| c >= 500);
        let visible_text = if is_5xx {
            body.to_ascii_lowercase()
        } else {
            extract_visible_non_code_text(&document).to_ascii_lowercase()
        };
        for &(needle, label) in STACK_TRACE_SIGNATURES {
            if visible_text.contains(needle) {
                stack_trace_leaks.push(label.to_string());
            }
        }
        if !stack_trace_leaks.is_empty() {
            score -= if is_5xx { 16 } else { 12 };
            findings.push(PerimeterFinding {
                owasp_ref: "A10:2025".to_string(),
                severity: Severity::Medium,
                title: "响应正文疑似泄露服务端异常堆栈信息".to_string(),
                detail:
                    "生产错误页应默认 fail-closed，避免向客户端返回数据库驱动、源码路径或框架堆栈。"
                        .to_string(),
                artifact: Some(stack_trace_leaks.join("；")),
            });
        }
    }

    let posture_score = score.clamp(0, 100) as u8;
    let grade = match posture_score {
        90..=100 => PerimeterGrade::A,
        75..=89 => PerimeterGrade::B,
        55..=74 => PerimeterGrade::C,
        _ => PerimeterGrade::D,
    };

    PerimeterAudit {
        grade,
        posture_score,
        headers: header_checks,
        insecure_session_cookies,
        missing_sri_scripts,
        sourcemap_refs,
        stack_trace_leaks,
        findings,
        unverified_scope_note: UNVERIFIED_SCOPE_NOTE.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grades_well_hardened_https_site_as_a() {
        let rules = BrandRules::builtin();
        let url = Url::parse("https://secure.example.com/").unwrap();
        let headers = CapturedHeaders {
            status_code: Some(200),
            strict_transport_security: Some("Max-Age=31536000".to_string()),
            content_security_policy: Some(
                "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'"
                    .to_string(),
            ),
            x_content_type_options: Some("nosniff".to_string()),
            x_frame_options: Some("DENY".to_string()),
            referrer_policy: Some("strict-origin-when-cross-origin".to_string()),
            permissions_policy: Some("camera=(), microphone=()".to_string()),
            set_cookies: vec![
                "session_id=SUPER_SECRET_VALUE; HttpOnly; Secure; SameSite=Lax; Path=/".to_string(),
            ],
            ..CapturedHeaders::default()
        };
        let html = r#"<html><head><script src="https://cdn.other.net/app.js" integrity="sha384-abc" crossorigin="anonymous"></script></head></html>"#;

        let audit = audit_perimeter_passive(&url, &headers, Some(html), &rules);
        assert_eq!(audit.grade, PerimeterGrade::A);
        assert_eq!(audit.posture_score, 100);
        assert!(audit.findings.is_empty());
        assert!(audit.insecure_session_cookies.is_empty());
    }

    #[test]
    fn catches_multi_csp_wildcard_frame_ancestors_unsafe_referrer_and_precise_sourcemap() {
        let rules = BrandRules::builtin();
        let url = Url::parse("https://a.github.io/app").unwrap();
        let headers = CapturedHeaders {
            status_code: Some(200),
            strict_transport_security: Some("Max-Age=31536000".to_string()),
            content_security_policies: vec![
                "default-src 'self'; frame-ancestors *".to_string(),
                "script-src-elem https: 'self'".to_string(),
            ],
            x_content_type_options: Some("nosniff".to_string()),
            referrer_policy: Some("unsafe-url".to_string()),
            permissions_policy: Some("camera=*".to_string()),
            ..CapturedHeaders::default()
        };
        let html = concat!(
            r#"<html><head><script src="https://b.github.io/other.js"></script></head>"#,
            r#"<body><pre><code>Traceback (most recent call last): example in tutorial</code></pre>"#,
            r#"<script>console.log(1);//# sourceMappingURL=app.min.js.map*/console.log(2);</script></body></html>"#
        );

        let audit = audit_perimeter_passive(&url, &headers, Some(html), &rules);
        assert!(audit.findings.iter().any(|f| f.title.contains("通配源")));
        assert!(audit
            .findings
            .iter()
            .any(|f| f.title.contains("frame-ancestors")));
        assert!(audit
            .findings
            .iter()
            .any(|f| f.title.contains("Referrer-Policy")));
        assert!(audit
            .findings
            .iter()
            .any(|f| f.title.contains("Permissions-Policy")));
        // a.github.io 加载 b.github.io 脚本应识别为第三方缺少 SRI
        assert_eq!(
            audit.missing_sri_scripts,
            vec!["https://b.github.io/other.js"]
        );
        // sourcemap 必须精确截断，不包含 `console.log(2)`
        assert_eq!(audit.sourcemap_refs, vec!["app.min.js.map"]);
        // <pre><code> 中的示例 Traceback 在 200 页面不应误报
        assert!(audit.stack_trace_leaks.is_empty());
    }

    #[test]
    fn ignores_tracking_cookies_and_same_brand_cdn_scripts() {
        let rules = BrandRules::builtin();
        let url = Url::parse("https://www.baidu.com/").unwrap();
        let headers = CapturedHeaders {
            set_cookies: vec!["BIDUPSID=123456; Path=/".to_string()],
            ..CapturedHeaders::default()
        };
        let html = r#"<html><head><script src="https://pss.bdstatic.com/static/superman/app.js"></script></head></html>"#;
        let audit = audit_perimeter_passive(&url, &headers, Some(html), &rules);
        assert!(audit.insecure_session_cookies.is_empty());
        assert!(audit.missing_sri_scripts.is_empty());
    }

    #[test]
    fn flags_unsafe_eval_even_with_nonce_and_redacts_cookie_values() {
        let rules = BrandRules::builtin();
        let url = Url::parse("https://app.example.com/").unwrap();
        let headers = CapturedHeaders {
            strict_transport_security: None,
            content_security_policy: Some(
                "script-src 'nonce-abc123' 'unsafe-eval' 'unsafe-inline'".to_string(),
            ),
            set_cookies: vec!["auth_token=TOP_SECRET_TOKEN_999; Path=/".to_string()],
            ..CapturedHeaders::default()
        };
        let html = r#"<html><head><script src="https://cdn.thirdparty.io/sdk.js"></script></head><body>Traceback (most recent call last): File "/var/task/app.py"</body></html>"#;

        let audit = audit_perimeter_passive(&url, &headers, Some(html), &rules);
        assert!(matches!(audit.grade, PerimeterGrade::C | PerimeterGrade::D));
        assert!(audit
            .findings
            .iter()
            .any(|f| f.title.contains("'unsafe-eval'")));
        assert!(audit
            .findings
            .iter()
            .any(|f| f.title.contains("子资源完整性")));
        assert!(audit.findings.iter().any(|f| f.title.contains("异常堆栈")));
        let serialized = serde_json::to_string(&audit).unwrap();
        assert!(!serialized.contains("TOP_SECRET_TOKEN_999"));
        assert!(serialized.contains("auth_token"));
    }
}
