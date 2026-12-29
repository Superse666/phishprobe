//! `ProbeEngine`：phishprobe 核心并发取证与审计编排引擎。
//!
//! 负责：
//! - 严格区分「输入语法无效 (`InvalidInput`)」「SSRF/协议阻断 (`Blocked`)」「目标不可达 (`Unreachable`)」「未发现风险 (`Safe`)」与风险等级；
//! - 输出真实 `ScanCoverage`（已完成/未完成维度），避免离线静态检查或断网场景产生虚假安全感；
//! - **全链路审计**：对起始 URL、所有中间跳与最终落点均执行词法/品牌/威胁情报检查（及起跳非官方非短链域 RDAP），彻底封堵 302 跳往官网洗白；
//! - **永不误跳过 TLS 与 RDAP**：TLS 证书异常导致 HTTP 请求失败时仍强制执行 `audit_tls_with_proxy`（代理模式下绝不直连）；域名合法且非托管平台时，目标不可达仍强制并发查 RDAP；
//! - 复用预编译品牌规则、`Arc<RwLock<Arc<UrlhausIndex>>>` 热重载内存情报索引与抗 SSRF 辅助连接池。

use crate::analyzers::brand_zh::{
    analyze_brand_impersonation, extract_effective_domain, BrandRules,
};
use crate::analyzers::feeds::{audit_feeds_with_index, FeedMatchKind, UrlhausIndex};
use crate::analyzers::html_audit::analyze_html;
use crate::analyzers::lexical::analyze_lexical;
use crate::analyzers::normalize_input_url;
use crate::analyzers::perimeter::audit_perimeter_passive;
use crate::analyzers::rdap::audit_rdap;
use crate::analyzers::site_type::classify_site;
use crate::analyzers::tls_audit::audit_tls_with_proxy;
use crate::config::ScanConfig;
use crate::models::{
    BatchReport, Category, Evidence, FeedAudit, ScanCoverage, ScanReport, Severity, Verdict,
};
use crate::net::http_client::{build_safe_aux_client, trace_url_safely};
use crate::net::ssrf::precheck_url_ssrf;
use crate::scoring::aggregate_evidences;
use chrono::Utc;
use futures::stream::{self, StreamExt};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use url::Url;

#[derive(Clone)]
pub struct ProbeEngine {
    cfg: Arc<ScanConfig>,
    rules: Arc<BrandRules>,
    urlhaus_index: Arc<RwLock<Arc<UrlhausIndex>>>,
    aux_client: Option<reqwest::Client>,
}

impl ProbeEngine {
    pub fn new(cfg: ScanConfig, rules: BrandRules) -> Self {
        crate::install_crypto_provider();
        let urlhaus_index = UrlhausIndex::load_from_dir(&cfg.feed_cache_dir);
        let aux_client = build_aux_client(&cfg);
        Self {
            cfg: Arc::new(cfg),
            rules: Arc::new(rules),
            urlhaus_index: Arc::new(RwLock::new(Arc::new(urlhaus_index))),
            aux_client,
        }
    }

    pub fn with_shared(cfg: ScanConfig, rules: Arc<BrandRules>) -> Self {
        crate::install_crypto_provider();
        let urlhaus_index = UrlhausIndex::load_from_dir(&cfg.feed_cache_dir);
        let aux_client = build_aux_client(&cfg);
        Self {
            cfg: Arc::new(cfg),
            rules,
            urlhaus_index: Arc::new(RwLock::new(Arc::new(urlhaus_index))),
            aux_client,
        }
    }

    /// 异步热重载本地威胁情报内存索引（使用 `tokio::fs`，不阻塞运行时，绝不每次请求同步读盘）。
    pub async fn reload_feeds(&self) {
        let new_index = UrlhausIndex::load_from_dir_async(&self.cfg.feed_cache_dir).await;
        let mut guard = self.urlhaus_index.write().await;
        *guard = Arc::new(new_index);
    }

    async fn current_feed_index(&self) -> Arc<UrlhausIndex> {
        Arc::clone(&*self.urlhaus_index.read().await)
    }

    pub fn config(&self) -> &ScanConfig {
        &self.cfg
    }

    pub fn rules(&self) -> &BrandRules {
        &self.rules
    }

    pub async fn scan_url(&self, raw_url: &str) -> ScanReport {
        self.scan_url_with_config(raw_url, &self.cfg).await
    }

    pub async fn scan_url_with_config(&self, raw_url: &str, cfg: &ScanConfig) -> ScanReport {
        let started = Instant::now();
        let scanned_at = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
        let version = env!("CARGO_PKG_VERSION").to_string();

        // 阶段 0a：输入语法校验 -> 语法错误明确返回 InvalidInput，绝不冒充 SSRF 阻断
        let parsed = match normalize_input_url(raw_url) {
            Ok(u) => u,
            Err(err) => {
                let evs = vec![Evidence::new(
                    Category::Lexical,
                    Severity::Info,
                    0,
                    "输入 URL 语法无效",
                    err.to_string(),
                    Some(raw_url.chars().take(256).collect()),
                )];
                let (evidences, category_scores, _, _) = aggregate_evidences(evs, false);
                return ScanReport {
                    tool_version: version,
                    scanned_at,
                    input_url: raw_url.chars().take(256).collect(),
                    final_url: raw_url.chars().take(256).collect(),
                    effective_domain: None,
                    final_ip: None,
                    offline_mode: cfg.offline,
                    verdict: Verdict::InvalidInput,
                    risk_score: 0,
                    duration_ms: started.elapsed().as_millis() as u64,
                    coverage: ScanCoverage {
                        completed_checks: 0,
                        total_checks: 5,
                        summary: "输入未通过 URL 解析校验，未执行安全扫描".to_string(),
                        completed_names: Vec::new(),
                        skipped_names: vec![
                            "词法与品牌规则".into(),
                            "本地威胁情报".into(),
                            "多跳网络追踪".into(),
                            "TLS 与 RDAP".into(),
                            "HTML 凭据与周边审计".into(),
                        ],
                    },
                    category_scores,
                    hops: Vec::new(),
                    evidences,
                    site_profile: None,
                    tls: None,
                    rdap: None,
                    html: None,
                    perimeter: None,
                    feeds: FeedAudit::default(),
                    warnings: Vec::new(),
                };
            }
        };

        // 阶段 0b：前置抗 SSRF 与协议白名单校验（离线/在线均强制生效）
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
                coverage: ScanCoverage {
                    completed_checks: 1,
                    total_checks: 5,
                    summary: "已在前置抗 SSRF 边界拦截，未发起外部网络请求".to_string(),
                    completed_names: vec!["抗 SSRF / 协议白名单".into()],
                    skipped_names: vec![
                        "多跳网络追踪".into(),
                        "TLS 证书审计".into(),
                        "RDAP 域龄".into(),
                        "HTML 页面审计".into(),
                    ],
                },
                category_scores,
                hops: Vec::new(),
                evidences,
                site_profile: None,
                tls: None,
                rdap: None,
                html: None,
                perimeter: None,
                feeds: FeedAudit::default(),
                warnings: Vec::new(),
            };
        }

        let mut all_evidences = Vec::new();
        let feed_index = self.current_feed_index().await;

        // 仅当调用方传入了不同于引擎默认的代理设置时，才动态构造匹配该代理的辅助客户端，否则复用引擎连接池
        let effective_aux_client = if cfg.proxy_url == self.cfg.proxy_url {
            self.aux_client.clone()
        } else {
            build_aux_client(cfg)
        };

        // 离线零发包模式：明确标注仅覆盖静态 2/5 维度
        if cfg.offline {
            let (brand_evs, is_official) = analyze_brand_impersonation(&parsed, &self.rules);
            let lex_evs = analyze_lexical(&parsed, &self.rules, is_official);
            let (feed_audit, feed_evs) = audit_feeds_with_index(
                &parsed,
                cfg,
                &feed_index,
                &self.rules,
                effective_aux_client.as_ref(),
            )
            .await;

            all_evidences.extend(brand_evs);
            all_evidences.extend(lex_evs);
            all_evidences.extend(feed_evs);

            let (evidences, category_scores, risk_score, verdict) =
                aggregate_evidences(all_evidences, false);
            let mut site_profile = classify_site(&parsed, &self.rules, None, None, None);
            annotate_risk_on_site_profile(&mut site_profile, verdict, &evidences);

            let feed_loaded = feed_index.is_loaded();
            let completed_checks = if feed_loaded { 2 } else { 1 };
            let mut completed_names = vec!["词法与品牌/托管平台规则".into()];
            let mut skipped_names = vec![
                "多跳重定向追踪".into(),
                "TLS 证书链审计".into(),
                "RDAP 域名年龄".into(),
                "HTML 凭据与周边审计".into(),
            ];
            if feed_loaded {
                completed_names.push("本地离线威胁情报".into());
            } else {
                skipped_names.insert(0, "本地离线威胁情报（未初始化）".into());
            }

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
                coverage: ScanCoverage {
                    completed_checks,
                    total_checks: 5,
                    summary: format!(
                        "离线静态检查 ({completed_checks}/5 维度，未请求目标网页内容与证书)"
                    ),
                    completed_names,
                    skipped_names,
                },
                category_scores,
                hops: Vec::new(),
                evidences,
                site_profile: Some(site_profile),
                tls: None,
                rdap: None,
                html: None,
                perimeter: None,
                feeds: feed_audit,
                warnings: Vec::new(),
            };
        }

        // 阶段 1：在线安全多跳追踪（每跳执行 DNS 解析 + SSRF 校验 + IP Pinning + 凭据剥离）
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
                final_ip: None,
                offline_mode: false,
                verdict,
                risk_score,
                duration_ms: started.elapsed().as_millis() as u64,
                coverage: ScanCoverage {
                    completed_checks: 1,
                    total_checks: 5,
                    summary: "在解析或重定向阶段触发抗 SSRF 阻断".to_string(),
                    completed_names: vec!["抗 SSRF 逐跳校验".into()],
                    skipped_names: vec![
                        "TLS 证书审计".into(),
                        "RDAP 域龄".into(),
                        "HTML 页面审计".into(),
                    ],
                },
                category_scores,
                hops: trace.hops,
                evidences,
                site_profile: None,
                tls: None,
                rdap: None,
                html: None,
                perimeter: None,
                feeds: FeedAudit::default(),
                warnings: trace.warnings,
            };
        }

        let final_url = trace.final_url.clone();
        let final_host = final_url
            .host_str()
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let effective_domain = extract_effective_domain(&final_host);
        let final_is_hosting = self.rules.is_hosting_platform(&final_host);
        let completely_unreachable = trace.fetch_error.is_some() && trace.status_code.is_none();

        let (final_brand_evs, final_is_official) =
            analyze_brand_impersonation(&final_url, &self.rules);
        all_evidences.extend(final_brand_evs);
        all_evidences.extend(analyze_lexical(&final_url, &self.rules, final_is_official));

        // P0-6 全链路审计：对起始 URL（保留原始 userinfo！）与全部中间跳均执行品牌、词法与本地威胁情报审计，
        // 彻底封堵「黑名单/钓鱼起跳 302 跳转到支付宝官网洗白 0 分 Safe」的 Cloaking 绕过！
        let mut chain_predecessors: Vec<Url> = Vec::new();
        let mut seen_chain: HashSet<String> = HashSet::new();
        seen_chain.insert(final_url.as_str().to_string());

        if seen_chain.insert(parsed.as_str().to_string()) {
            chain_predecessors.push(parsed.clone());
        }
        for hop in &trace.hops {
            if let Ok(hop_url) = Url::parse(&hop.url) {
                if seen_chain.insert(hop_url.as_str().to_string()) {
                    chain_predecessors.push(hop_url);
                }
            }
        }

        let mut chain_feed_hits = Vec::new();
        let mut chain_had_risky_signal = false;

        for pred_url in &chain_predecessors {
            let (pred_brand_evs, pred_is_official) =
                analyze_brand_impersonation(pred_url, &self.rules);
            let pred_lex_evs = analyze_lexical(pred_url, &self.rules, pred_is_official);

            if pred_brand_evs.iter().any(|e| e.score >= 20)
                || pred_lex_evs.iter().any(|e| e.score >= 20)
            {
                chain_had_risky_signal = true;
            }
            all_evidences.extend(pred_brand_evs);
            all_evidences.extend(pred_lex_evs);

            if let Some((hit, kind)) = feed_index.lookup(pred_url, &self.rules) {
                let (sev, score) = match kind {
                    FeedMatchKind::ExactUrl => (Severity::Critical, 60),
                    FeedMatchKind::ExactHost => (Severity::High, 45),
                    FeedMatchKind::SharedPlatformHost => (Severity::Info, 8),
                };
                if score >= 45 {
                    chain_had_risky_signal = true;
                }
                all_evidences.push(Evidence::new(
                    Category::ThreatFeed,
                    sev,
                    score,
                    format!("重定向前驱跳命中开源威胁情报: {}", hit.source),
                    format!("链路前驱 URL `{pred_url}`：{}", hit.threat),
                    Some(hit.indicator.clone()),
                ));
                chain_feed_hits.push(hit);
            }
        }

        let start_host = parsed
            .host_str()
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let start_root = extract_effective_domain(&start_host);
        let start_is_shortener = self.rules.is_shortener(&start_host);
        let start_is_official = self.rules.is_trusted_official(&start_host);
        let start_is_hosting = self.rules.is_hosting_platform(&start_host);

        let cross_root_redirect = final_url != parsed
            && start_root
                .as_deref()
                .zip(effective_domain.as_deref())
                .is_some_and(|(s, e)| !s.is_empty() && !e.is_empty() && s != e);

        if cross_root_redirect {
            let s_root = start_root.as_deref().unwrap_or_default();
            let e_root = effective_domain.as_deref().unwrap_or_default();
            if !final_is_official {
                all_evidences.push(Evidence::new(
                    Category::Redirect,
                    Severity::Medium,
                    14,
                    "存在跨根域名跳转",
                    format!(
                        "链接从 `{s_root}` 历经 {} 跳重定向至不同根域名 `{e_root}`，需警惕跳板隐藏真实钓鱼地址。",
                        trace.hops.len()
                    ),
                    Some(format!("{s_root} -> {e_root}")),
                ));
            } else if !start_is_official && !start_is_shortener && chain_had_risky_signal {
                all_evidences.push(Evidence::new(
                    Category::Redirect,
                    Severity::High,
                    22,
                    "疑似隐蔽重定向 (Cloaking) 跳转至官方域名",
                    format!(
                        "风险起始域 `{s_root}` 将访问重定向至官方域名 `{e_root}`，这是钓鱼站逃避安全扫描器检测的典型反爬伪装手法。"
                    ),
                    Some(format!("{s_root} -> {e_root}")),
                ));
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

        // 阶段 2：tokio::join! 并发执行原生 TLS 审计、RDAP（终点 + 必要时的起跳域）与威胁情报核验
        // P0-1 修复：
        // - 只要 final_url 为 https 且存在已 Pin IP 或启用了代理，无论 HTTP 请求是否因证书失败，一律强制执行 audit_tls_with_proxy！
        // - RDAP 查询完全不依赖目标站连通性，只要域名合法且不属于公共托管平台，即使目标不可达也强制并发执行 audit_rdap！
        let final_port = final_url.port_or_known_default().unwrap_or(443);
        let tls_fut = async {
            if final_url.scheme() == "https"
                && (trace.final_pinned.is_some() || cfg.proxy_url.is_some())
            {
                let (audit, evs, warn) = audit_tls_with_proxy(
                    &final_host,
                    final_port,
                    trace.final_pinned.as_ref(),
                    cfg.proxy_url.as_deref(),
                    cfg.timeout,
                    final_is_official,
                )
                .await;
                return (Some(audit), evs, warn);
            }
            (None, Vec::new(), None)
        };

        let rdap_fut = async {
            if !final_is_hosting {
                if let Some(ref dom) = effective_domain {
                    let (audit, evs) = audit_rdap(
                        dom,
                        cfg.timeout,
                        cfg.proxy_url.as_deref(),
                        final_is_official,
                        effective_aux_client.as_ref(),
                    )
                    .await;
                    return (Some(audit), evs);
                }
            }
            (None, Vec::new())
        };

        // P0-6：若起跳域与落点不同根域，且起跳域既非官方域、非短链也非公共托管平台，则一并检查起跳域 RDAP
        let start_rdap_fut = async {
            if cross_root_redirect && !start_is_official && !start_is_shortener && !start_is_hosting
            {
                if let Some(ref sdom) = start_root {
                    let (_audit, mut evs) = audit_rdap(
                        sdom,
                        cfg.timeout,
                        cfg.proxy_url.as_deref(),
                        false,
                        effective_aux_client.as_ref(),
                    )
                    .await;
                    for ev in &mut evs {
                        ev.title = format!("起跳域名：{}", ev.title);
                        ev.detail = format!("起始跳转根域 `{sdom}` — {}", ev.detail);
                    }
                    return evs;
                }
            }
            Vec::new()
        };

        let feeds_fut = audit_feeds_with_index(
            &final_url,
            cfg,
            &feed_index,
            &self.rules,
            effective_aux_client.as_ref(),
        );

        let (
            (tls_audit, tls_evs, tls_warn),
            (rdap_audit, rdap_evs),
            start_rdap_evs,
            (mut feed_audit, feed_evs),
        ) = tokio::join!(tls_fut, rdap_fut, start_rdap_fut, feeds_fut);

        all_evidences.extend(tls_evs);
        all_evidences.extend(rdap_evs);
        all_evidences.extend(start_rdap_evs);
        all_evidences.extend(feed_evs);
        feed_audit.hits.extend(chain_feed_hits);

        // 阶段 3：HTML 静态凭据与伪装审计（注意：不包含无头浏览器 JS 动态渲染）
        let html_audit = if let Some(ref body) = trace.body_text {
            let (audit, html_evs) = analyze_html(
                &final_url,
                trace.content_type.as_deref(),
                trace.content_disposition.as_deref(),
                body,
                trace.body_bytes,
                &self.rules,
                final_is_official,
            );
            all_evidences.extend(html_evs);
            Some(audit)
        } else {
            None
        };

        // 阶段 4：OWASP Top 10:2025 被动周边安全审计（传入 rules 排除同厂静态 CDN 误报）
        let perimeter_audit = if cfg.enable_perimeter_audit {
            trace.response_headers.as_ref().map(|hdrs| {
                audit_perimeter_passive(&final_url, hdrs, trace.body_text.as_deref(), &self.rules)
            })
        } else {
            None
        };

        let (evidences, category_scores, risk_score, mut verdict) =
            aggregate_evidences(all_evidences, false);

        // 关键修正：在线模式完全不可达且未命中明确风险时，绝不能标为“未发现风险/安全”，必须标为 Unreachable！
        if completely_unreachable && !verdict.is_risky() {
            verdict = Verdict::Unreachable;
        }

        // 构建真实检测覆盖度摘要
        let mut completed_names = vec!["词法与品牌/托管平台规则".into()];
        let mut skipped_names = Vec::new();
        if feed_index.is_loaded() || !feed_audit.checked_sources.is_empty() {
            completed_names.push("威胁情报核验".into());
        } else {
            skipped_names.push("本地威胁情报（未初始化）".into());
        }
        if trace.status_code.is_some() {
            completed_names.push("HTTP 多跳与静态 HTML 审计".into());
        } else {
            skipped_names.push("HTTP 响应与静态 HTML（未连通）".into());
        }
        if tls_audit.as_ref().is_some_and(|t| t.present) {
            completed_names.push("原生 TLS 证书链".into());
        } else if final_url.scheme() == "https" {
            skipped_names.push("原生 TLS 证书链（未完成）".into());
        } else {
            skipped_names.push("TLS 证书链（明文 HTTP）".into());
        }
        if rdap_audit
            .as_ref()
            .is_some_and(|r| r.domain_age_days.is_some())
        {
            completed_names.push("RDAP 域名注册年龄".into());
        } else if final_is_hosting {
            skipped_names.push("RDAP 域名年龄（公共托管平台已跳过）".into());
        } else {
            skipped_names.push("RDAP 域名年龄（未返回/跳过）".into());
        }
        let completed_checks = completed_names.len().min(5) as u8;
        let coverage = ScanCoverage {
            completed_checks,
            total_checks: 5,
            summary: if completely_unreachable {
                format!(
                    "目标无法完成 HTTP 响应（已完成 {completed_checks}/5 维度，无法验证完整网页内容）"
                )
            } else {
                format!("在线静态取证 ({completed_checks}/5 维度，不含动态 JS 渲染)")
            },
            completed_names,
            skipped_names,
        };

        // 阶段 5：多信号网站类型画像与轻量技术栈识别
        let mut site_profile = classify_site(
            &final_url,
            &self.rules,
            html_audit.as_ref(),
            trace.body_text.as_deref(),
            trace.response_headers.as_ref(),
        );
        annotate_risk_on_site_profile(&mut site_profile, verdict, &evidences);

        let mut warnings = trace.warnings;
        if let Some(tw) = tls_warn {
            warnings.push(tw);
        }
        if feed_audit.cache_stale {
            if let Some(h) = feed_audit.cache_age_hours {
                warnings.push(format!(
                    "本地威胁情报库已超过 {h} 小时未刷新，建议运行 update-feeds 更新最新样本。"
                ));
            }
        }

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
            coverage,
            category_scores,
            hops: trace.hops,
            evidences,
            site_profile: Some(site_profile),
            tls: tls_audit,
            rdap: rdap_audit,
            html: html_audit,
            perimeter: perimeter_audit,
            feeds: feed_audit,
            warnings,
        }
    }

    pub async fn scan_batch(&self, urls: Vec<String>, concurrency: usize) -> BatchReport {
        self.scan_batch_with_config(urls, concurrency, &self.cfg)
            .await
    }

    pub async fn scan_batch_with_config(
        &self,
        urls: Vec<String>,
        concurrency: usize,
        cfg: &ScanConfig,
    ) -> BatchReport {
        let started = Instant::now();
        let max_conc = concurrency.clamp(1, 128);
        let cfg_cloned = cfg.clone();
        let reports: Vec<ScanReport> = stream::iter(urls)
            .map(|u| {
                let c = cfg_cloned.clone();
                async move { self.scan_url_with_config(&u, &c).await }
            })
            .buffer_unordered(max_conc)
            .collect()
            .await;

        let total_ms = started.elapsed().as_millis() as u64;
        let total_secs = started.elapsed().as_secs_f64().max(1e-6);

        let mut safe_count = 0;
        let mut suspicious_count = 0;
        let mut high_count = 0;
        let mut critical_count = 0;
        let mut blocked_count = 0;
        let mut unreachable_count = 0;
        let mut invalid_count = 0;
        let mut lats: Vec<u64> = reports.iter().map(|r| r.duration_ms).collect();

        for r in &reports {
            match r.verdict {
                Verdict::Safe => safe_count += 1,
                Verdict::Suspicious => suspicious_count += 1,
                Verdict::High => high_count += 1,
                Verdict::Critical => critical_count += 1,
                Verdict::Blocked => blocked_count += 1,
                Verdict::Unreachable => unreachable_count += 1,
                Verdict::InvalidInput => invalid_count += 1,
            }
        }

        lats.sort_unstable();
        let p50_ms = lats.get(lats.len() / 2).copied().unwrap_or(0);
        let p95_idx = ((lats.len() as f64) * 0.95).ceil() as usize;
        let p95_ms = lats
            .get(p95_idx.saturating_sub(1).min(lats.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0);

        BatchReport {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            scanned_at: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            total: reports.len(),
            safe_count,
            suspicious_count,
            high_count,
            critical_count,
            blocked_count,
            unreachable_count,
            invalid_count,
            total_duration_ms: total_ms,
            p50_ms,
            p95_ms,
            throughput_urls_per_sec: reports.len() as f64 / total_secs,
            reports,
        }
    }
}

fn annotate_risk_on_site_profile(
    profile: &mut crate::models::SiteProfile,
    verdict: Verdict,
    evidences: &[Evidence],
) {
    if !matches!(verdict, Verdict::High | Verdict::Critical) {
        return;
    }
    let has_brand_impersonation = evidences
        .iter()
        .any(|e| e.category == Category::BrandImpersonation);
    let has_feed_hit = evidences.iter().any(|e| e.category == Category::ThreatFeed);

    if has_brand_impersonation {
        if !profile.primary_type.starts_with("未知") {
            profile.primary_type = format!("疑似仿冒站（伪装/托管于{}）", profile.primary_type);
        } else {
            profile.primary_type = "疑似品牌仿冒钓鱼站".to_string();
        }
        profile.sub_tags.insert(0, "高危钓鱼伪装".to_string());
    } else if has_feed_hit {
        profile.primary_type = format!("高危恶意站点（{}）", profile.primary_type);
        profile.sub_tags.insert(0, "威胁情报命中".to_string());
    }
}

fn build_aux_client(cfg: &ScanConfig) -> Option<reqwest::Client> {
    build_safe_aux_client(
        cfg.timeout.min(Duration::from_secs(4)),
        cfg.proxy_url.as_deref(),
        false,
    )
}
