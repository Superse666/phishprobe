use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    /// 未发现风险（不代表绝对安全，需结合 `coverage` 覆盖度判断）
    Safe,
    Suspicious,
    High,
    Critical,
    /// 命中抗 SSRF / 协议白名单阻断
    Blocked,
    /// 在线模式无法连通目标（DNS 失败 / 超时 / 拒连），不能误判为安全
    Unreachable,
    /// 用户输入语法无效、超长或含非法控制字符，区别于 SSRF 阻断
    InvalidInput,
}

impl Verdict {
    pub fn zh_label(self) -> &'static str {
        match self {
            Verdict::Safe => "未发现风险",
            Verdict::Suspicious => "可疑",
            Verdict::High => "高危",
            Verdict::Critical => "极高危",
            Verdict::Blocked => "已阻断 (SSRF/协议拦截)",
            Verdict::Unreachable => "无法检测 (目标不可达)",
            Verdict::InvalidInput => "输入无效",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Verdict::Safe => "NO_RISK_FOUND",
            Verdict::Suspicious => "SUSPICIOUS",
            Verdict::High => "HIGH",
            Verdict::Critical => "CRITICAL",
            Verdict::Blocked => "BLOCKED",
            Verdict::Unreachable => "UNREACHABLE",
            Verdict::InvalidInput => "INVALID_INPUT",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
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
    Perimeter,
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
            Category::Perimeter => "周边安全策略",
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
            Category::Perimeter => "perimeter",
        }
    }

    /// 各维度的单维风险分封顶值，防止同类弱信号叠加导致评分失真。
    pub fn score_cap(self) -> u8 {
        match self {
            Category::Ssrf => 100,
            Category::Lexical => 55,
            Category::BrandImpersonation => 65,
            Category::Redirect => 30,
            Category::Tls => 45,
            Category::Rdap => 30,
            Category::HtmlContent => 65,
            Category::ThreatFeed => 70,
            Category::Perimeter => 20,
        }
    }
}

/// 明确告知用户本次检测实际完成了哪些维度，杜绝离线静态检查或断网时的“虚假安全感”。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanCoverage {
    pub completed_checks: u8,
    pub total_checks: u8,
    pub summary: String,
    pub completed_names: Vec<String>,
    pub skipped_names: Vec<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_age_hours: Option<u64>,
    pub cache_stale: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PerimeterGrade {
    A,
    B,
    C,
    D,
}

impl PerimeterGrade {
    pub fn code(self) -> &'static str {
        match self {
            PerimeterGrade::A => "A",
            PerimeterGrade::B => "B",
            PerimeterGrade::C => "C",
            PerimeterGrade::D => "D",
        }
    }

    pub fn zh_label(self) -> &'static str {
        match self {
            PerimeterGrade::A => "加固良好",
            PerimeterGrade::B => "基线达标",
            PerimeterGrade::C => "存在缺失",
            PerimeterGrade::D => "防护薄弱",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderCheck {
    pub name: String,
    pub present: bool,
    pub healthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerimeterFinding {
    pub owasp_ref: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
}

/// OWASP Top 10:2025 被动 Web 周边安全审计结果（零额外侵入发包，与钓鱼威胁分清晰解耦）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerimeterAudit {
    pub grade: PerimeterGrade,
    pub posture_score: u8,
    pub headers: Vec<HeaderCheck>,
    pub insecure_session_cookies: Vec<String>,
    pub missing_sri_scripts: Vec<String>,
    pub sourcemap_refs: Vec<String>,
    pub stack_trace_leaks: Vec<String>,
    pub findings: Vec<PerimeterFinding>,
    pub unverified_scope_note: String,
}

/// 网站类型画像（基于域名/品牌/URL 语义/HTML Meta 与响应头的零外部依赖多信号分类）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteProfile {
    pub primary_type: String,
    pub sub_tags: Vec<String>,
    pub confidence: u8,
    pub signals: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tech_stack: Option<String>,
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
    pub coverage: ScanCoverage,
    pub category_scores: BTreeMap<String, u8>,
    pub hops: Vec<HopRecord>,
    pub evidences: Vec<Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_profile: Option<SiteProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdap: Option<RdapAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html: Option<HtmlAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perimeter: Option<PerimeterAudit>,
    pub feeds: FeedAudit,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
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
    pub unreachable_count: usize,
    pub invalid_count: usize,
    pub total_duration_ms: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub throughput_urls_per_sec: f64,
    pub reports: Vec<ScanReport>,
}
