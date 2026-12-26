pub mod brand_zh;
pub mod feeds;
pub mod html_audit;
pub mod lexical;
pub mod rdap;
pub mod tls_audit;

use crate::analyzers::brand_zh::{
    analyze_brand_impersonation, extract_effective_domain, BrandRules,
};
use crate::analyzers::feeds::audit_feeds;
use crate::analyzers::html_audit::analyze_html;
use crate::analyzers::lexical::analyze_lexical;
use crate::analyzers::rdap::audit_rdap;
use crate::analyzers::tls_audit::audit_tls;
use crate::config::ScanConfig;
use crate::models::{Category, Evidence, FeedAudit, ScanReport, Severity};
use crate::net::http_client::trace_url_safely;
use crate::net::ssrf::precheck_url_ssrf;
use crate::scoring::aggregate_evidences;
use chrono::Utc;
use std::time::Instant;
use url::Url;

pub fn normalize_input_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("输入 URL 不能为空".to_string());
    }
    if trimmed.contains("://") || trimmed.starts_with("javascript:") || trimmed.starts_with("data:")
    {
        Url::parse(trimmed).map_err(|e| format!("URL 语法无效: {e}"))
    } else {
        Url::parse(&format!("https://{trimmed}")).map_err(|e| format!("URL 语法无效: {e}"))
    }
}

/// 执行单条 URL 的五维并发安全体检（支持离线零发包与在线完整取证）。
pub async fn scan_single_url(raw_url: &str, cfg: &ScanConfig, rules: &BrandRules) -> ScanReport {
    let started = Instant::now();
    let scanned_at = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let version = env!("CARGO_PKG_VERSION").to_string();

    let parsed = match normalize_input_url(raw_url) {
        Ok(u) => u,
        Err(err) => {
            let evs = vec![Evidence::new(
                Category::Ssrf,
                Severity::Critical,
                100,
                "非法 URL 输入",
                err,
                Some(raw_url.to_string()),
            )];
            let (evidences, category_scores, risk_score, verdict) = aggregate_evidences(evs, true);
            return ScanReport {
                tool_version: version,
                scanned_at,
                input_url: raw_url.to_string(),
                final_url: raw_url.to_string(),
                effective_domain: None,
                final_ip: None,
                offline_mode: cfg.offline,
                verdict,
                risk_score,
                duration_ms: started.elapsed().as_millis() as u64,
                category_scores,
                hops: Vec::new(),
                evidences,
                tls: None,
                rdap: None,
                html: None,
                feeds: FeedAudit::default(),
            };
        }
    };

    // 阶段 0：前置抗 SSRF 与协议白名单校验（离线/在线均生效）
    if let Err(ssrf_err) = precheck_url_ssrf(&parsed, cfg.allow_private) {
        let evs = vec![Evidence::new(
            Category::Ssrf,
            Severity::Critical,
            100,
            "命中抗 SSRF / 协议白名单阻断规则",
            ssrf_err.to_string(),
            Some(parsed.to_string()),
        )];
        let (evidences, category_scores, risk_score, verdict) = aggregate_evidences(evs, true);
        return ScanReport {
            tool_version: version,
            scanned_at,
            input_url: parsed.to_string(),
            final_url: parsed.to_string(),
            effective_domain: parsed.host_str().and_then(extract_effective_domain),
            final_ip: None,
            offline_mode: cfg.offline,
            verdict,
            risk_score,
            duration_ms: started.elapsed().as_millis() as u64,
            category_scores,
            hops: Vec::new(),
            evidences,
            tls: None,
            rdap: None,
            html: None,
            feeds: FeedAudit::default(),
        };
    }

    let mut all_evidences = Vec::new();

    // 离线零发包模式：仅跑品牌仿冒、词法同形字与本地离线情报
    if cfg.offline {
        let (brand_evs, is_official) = analyze_brand_impersonation(&parsed, rules);
        let lex_evs = analyze_lexical(&parsed, rules, is_official);
        let (feed_audit, feed_evs) = audit_feeds(&parsed, cfg).await;

        all_evidences.extend(brand_evs);
        all_evidences.extend(lex_evs);
        all_evidences.extend(feed_evs);

        let (evidences, category_scores, risk_score, verdict) =
            aggregate_evidences(all_evidences, false);

        return ScanReport {
            tool_version: version,
            scanned_at,
            input_url: parsed.to_string(),
            final_url: parsed.to_string(),
            effective_domain: parsed.host_str().and_then(extract_effective_domain),
            final_ip: None,
            offline_mode: true,
            verdict,
            risk_score,
            duration_ms: started.elapsed().as_millis() as u64,
            category_scores,
            hops: Vec::new(),
            evidences,
            tls: None,
            rdap: None,
            html: None,
            feeds: feed_audit,
        };
    }

    // 阶段 1：在线安全多跳追踪（每跳执行 DNS 解析 + SSRF 校验 + IP Pinning）
    let trace = trace_url_safely(&parsed, cfg).await;

    if let Some(ref ssrf_err) = trace.ssrf_blocked {
        all_evidences.push(Evidence::new(
            Category::Ssrf,
            Severity::Critical,
            100,
            "在线解析或重定向跳步命中抗 SSRF 阻断",
            ssrf_err.to_string(),
            Some(trace.final_url.to_string()),
        ));
        let (evidences, category_scores, risk_score, verdict) =
            aggregate_evidences(all_evidences, true);
        return ScanReport {
            tool_version: version,
            scanned_at,
            input_url: parsed.to_string(),
            final_url: trace.final_url.to_string(),
            effective_domain: trace
                .final_url
                .host_str()
                .and_then(extract_effective_domain),
            final_ip: trace.final_pinned.as_ref().map(|p| p.addr.ip().to_string()),
            offline_mode: false,
            verdict,
            risk_score,
            duration_ms: started.elapsed().as_millis() as u64,
            category_scores,
            hops: trace.hops,
            evidences,
            tls: None,
            rdap: None,
            html: None,
            feeds: FeedAudit::default(),
        };
    }

    let final_url = trace.final_url.clone();
    let final_host = final_url
        .host_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let effective_domain = extract_effective_domain(&final_host);

    // 分别检查起始 URL 与最终落点的词法和品牌仿冒
    let (final_brand_evs, final_is_official) = analyze_brand_impersonation(&final_url, rules);
    all_evidences.extend(final_brand_evs);
    all_evidences.extend(analyze_lexical(&final_url, rules, final_is_official));

    if final_url != parsed {
        let start_root = parsed
            .host_str()
            .and_then(extract_effective_domain)
            .unwrap_or_default();
        let end_root = effective_domain.clone().unwrap_or_default();
        if !start_root.is_empty() && !end_root.is_empty() && start_root != end_root {
            let (start_brand_evs, _) = analyze_brand_impersonation(&parsed, rules);
            all_evidences.extend(start_brand_evs);

            if !final_is_official {
                all_evidences.push(Evidence::new(
                    Category::Redirect,
                    Severity::Medium,
                    14,
                    "存在跨根域名跳转",
                    format!(
                        "链接从 `{start_root}` 历经 {} 跳重定向至不同根域名 `{end_root}`，需警惕跳板隐藏真实钓鱼地址。",
                        trace.hops.len()
                    ),
                    Some(format!("{start_root} -> {end_root}")),
                ));
            }
        }
    }

    if trace.redirect_loop_or_limit {
        all_evidences.push(Evidence::new(
            Category::Redirect,
            Severity::Medium,
            16,
            "重定向链路过长或出现跳转循环",
            format!(
                "跳转已达到上限 ({} 跳) 或检测到重复 URL 循环。",
                cfg.max_hops
            ),
            None,
        ));
    }

    if let Some(ref ferr) = trace.fetch_error {
        all_evidences.push(Evidence::new(
            Category::Redirect,
            Severity::Info,
            0,
            "目标网络不可达或连接中断",
            ferr.clone(),
            None,
        ));
    }

    // 阶段 2：tokio::join! 并发执行 TLS 审计、RDAP 域名注册年龄与开源情报比对
    let tls_fut = async {
        if final_url.scheme() == "https" {
            if let Some(ref pinned) = trace.final_pinned {
                let (audit, evs) = audit_tls(pinned, cfg.timeout, final_is_official).await;
                return (Some(audit), evs);
            }
        }
        (None, Vec::new())
    };

    let rdap_fut = async {
        if let Some(ref dom) = effective_domain {
            let (audit, evs) = audit_rdap(
                dom,
                cfg.timeout,
                cfg.proxy_url.as_deref(),
                final_is_official,
            )
            .await;
            return (Some(audit), evs);
        }
        (None, Vec::new())
    };

    let feeds_fut = audit_feeds(&final_url, cfg);

    let ((tls_audit, tls_evs), (rdap_audit, rdap_evs), (feed_audit, feed_evs)) =
        tokio::join!(tls_fut, rdap_fut, feeds_fut);

    all_evidences.extend(tls_evs);
    all_evidences.extend(rdap_evs);
    all_evidences.extend(feed_evs);

    // 阶段 3：HTML 静态凭据与伪装审计
    let html_audit = if let Some(ref body) = trace.body_text {
        let (audit, html_evs) = analyze_html(
            &final_url,
            trace.content_type.as_deref(),
            trace.content_disposition.as_deref(),
            body,
            trace.body_bytes,
            rules,
            final_is_official,
        );
        all_evidences.extend(html_evs);
        Some(audit)
    } else {
        None
    };

    let (evidences, category_scores, risk_score, verdict) =
        aggregate_evidences(all_evidences, false);

    ScanReport {
        tool_version: version,
        scanned_at,
        input_url: parsed.to_string(),
        final_url: final_url.to_string(),
        effective_domain,
        final_ip: trace.final_pinned.map(|p| p.addr.ip().to_string()),
        offline_mode: false,
        verdict,
        risk_score,
        duration_ms: started.elapsed().as_millis() as u64,
        category_scores,
        hops: trace.hops,
        evidences,
        tls: tls_audit,
        rdap: rdap_audit,
        html: html_audit,
        feeds: feed_audit,
    }
}
