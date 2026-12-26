use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Safe,
    Suspicious,
    High,
    Critical,
    Blocked,
}

impl Verdict {
    pub fn zh_label(self) -> &'static str {
        match self {
            Verdict::Safe => "安全",
            Verdict::Suspicious => "可疑",
            Verdict::High => "高危",
            Verdict::Critical => "极高危",
            Verdict::Blocked => "已阻断 (SSRF/协议拦截)",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Verdict::Safe => "SAFE",
            Verdict::Suspicious => "SUSPICIOUS",
            Verdict::High => "HIGH",
            Verdict::Critical => "CRITICAL",
            Verdict::Blocked => "BLOCKED",
        }
    }

    pub fn is_risky(self) -> bool {
        matches!(
            self,
            Verdict::Suspicious | Verdict::High | Verdict::Critical
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn zh_label(self) -> &'static str {
        match self {
            Severity::Info => "提示",
            Severity::Low => "低危",
            Severity::Medium => "中危",
            Severity::High => "高危",
            Severity::Critical => "严重",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Ssrf,
    Lexical,
    BrandImpersonation,
    Redirect,
    Tls,
    Rdap,
    HtmlContent,
    ThreatFeed,
}

impl Category {
    pub fn zh_label(self) -> &'static str {
        match self {
            Category::Ssrf => "抗 SSRF 安全",
            Category::Lexical => "词法与同形字",
            Category::BrandImpersonation => "品牌/高校仿冒",
            Category::Redirect => "重定向轨迹",
            Category::Tls => "TLS 证书审计",
            Category::Rdap => "域名注册年龄",
            Category::HtmlContent => "页面凭据嗅探",
            Category::ThreatFeed => "威胁情报库",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Category::Ssrf => "ssrf",
            Category::Lexical => "lexical",
            Category::BrandImpersonation => "brand",
            Category::Redirect => "redirect",
            Category::Tls => "tls",
            Category::Rdap => "rdap",
            Category::HtmlContent => "html",
            Category::ThreatFeed => "feeds",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub category: Category,
    pub severity: Severity,
    pub score: u8,
    pub title: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
}

impl Evidence {
    pub fn new(
        category: Category,
        severity: Severity,
        score: u8,
        title: impl Into<String>,
        detail: impl Into<String>,
        artifact: Option<String>,
    ) -> Self {
        Self {
            id: String::new(),
            category,
            severity,
            score,
            title: title.into(),
            detail: detail.into(),
            artifact,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HopRecord {
    pub hop_index: usize,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_url: Option<String>,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsAudit {
    pub present: bool,
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_cn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub san_list: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_age_days: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    pub self_signed: bool,
    pub chain_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdapAudit {
    pub queried: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registrar: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registered_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_age_days: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdap_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtmlAudit {
    pub fetched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub body_bytes: usize,
    pub has_password_input: bool,
    pub cross_domain_form_actions: Vec<String>,
    pub hidden_iframes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspicious_download: Option<String>,
    pub obfuscated_js_hits: Vec<String>,
    pub claimed_brands: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedHit {
    pub source: String,
    pub indicator: String,
    pub threat: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeedAudit {
    pub checked_sources: Vec<String>,
    pub hits: Vec<FeedHit>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool_version: String,
    pub scanned_at: String,
    pub input_url: String,
    pub final_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_ip: Option<String>,
    pub offline_mode: bool,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub duration_ms: u64,
    pub category_scores: BTreeMap<String, u8>,
    pub hops: Vec<HopRecord>,
    pub evidences: Vec<Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdap: Option<RdapAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html: Option<HtmlAudit>,
    pub feeds: FeedAudit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchReport {
    pub tool_version: String,
    pub scanned_at: String,
    pub total: usize,
    pub safe_count: usize,
    pub suspicious_count: usize,
    pub high_count: usize,
    pub critical_count: usize,
    pub blocked_count: usize,
    pub total_duration_ms: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub throughput_urls_per_sec: f64,
    pub reports: Vec<ScanReport>,
}
