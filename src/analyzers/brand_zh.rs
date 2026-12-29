use crate::error::ProbeError;
use crate::models::{Category, Evidence, Severity};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;
use strsim::levenshtein;
use url::Url;

const BUILTIN_RULES_TOML: &str = include_str!("../../rules/brands_zh.toml");

/// 可疑 CMS/被黑站挂马钓鱼路径指纹（即使托管在 .edu.cn 或官方域下也不可盲目放行）
const COMPROMISED_HOST_PATH_HINTS: &[&str] = &[
    "/wp-content/",
    "/wp-includes/",
    "/wp-admin/css/",
    "/cgi-bin/",
    "/uploads/",
    "/assets/login",
    "/images/login",
];

const COMPROMISED_LOGIN_TOKENS: &[&str] = &[
    "login", "signin", "verify", "auth", "webmail", "update", "confirm", "account", "password",
];

const HOSTING_SENSITIVE_PATH_HINTS: &[&str] = &[
    "login",
    "signin",
    "verify",
    "confirm",
    "account",
    "authserver",
    "security",
    "wallet",
    "update",
    "unlock",
    "password",
    "passwd",
    "webmail",
    "refund",
    "pay",
];

/// 用于路径品牌词提权的强登录/凭据收割路径词（排除新闻/科技博客常见词 `update`/`security`/`account`/`pay`）。
const PATH_AUTH_STRONG_HINTS: &[&str] = &[
    "login",
    "signin",
    "authserver",
    "webmail",
    "passwd",
    "password",
    "verify",
    "unlock",
    "confirm",
    "wallet",
];

/// 与强高校专属词（如 jwxt/jwgl/ehall/urp/ncepu）组合即可触发高校仿冒的常规登录词。
const CAMPUS_EXTRA_LOGIN_TOKENS: &[&str] = &["login", "signin", "auth", "portal", "webmail"];

/// 零堆分配判断 `host` 是否等于 `domain` 或为其子域名（双方均为小写、无尾点）。
#[inline]
pub fn host_matches_domain(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    host.len() > domain.len()
        && host.ends_with(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

/// 词边界关键词匹配：
/// - 英文/ASCII 字母数字边界要求前后不得紧邻 ASCII 字母数字（杜绝 `Metadata`/`Metaverse`/`Economic Outlook` 误报）；
/// - 中文/非 ASCII 关键词保留子串匹配。
pub fn contains_keyword_with_boundary(haystack_lower: &str, kw_lower: &str) -> bool {
    if kw_lower.is_empty() {
        return false;
    }
    let kw_bytes = kw_lower.as_bytes();
    let check_left = kw_bytes[0].is_ascii_alphanumeric();
    let check_right = kw_bytes[kw_bytes.len() - 1].is_ascii_alphanumeric();
    if !check_left && !check_right {
        return haystack_lower.contains(kw_lower);
    }

    let hay_bytes = haystack_lower.as_bytes();
    let mut start = 0usize;
    while let Some(pos) = haystack_lower[start..].find(kw_lower) {
        let abs = start + pos;
        let left_ok = if check_left && abs > 0 {
            !hay_bytes[abs - 1].is_ascii_alphanumeric()
        } else {
            true
        };
        let end = abs + kw_lower.len();
        let right_ok = if check_right && end < hay_bytes.len() {
            !hay_bytes[end].is_ascii_alphanumeric()
        } else {
            true
        };
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
        while start < haystack_lower.len() && !haystack_lower.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

/// 对路径执行最多两轮百分号解码，防止 `/%61lipay/login` 或双重编码 `/%2561lipay/login` 绕过品牌检测。
pub fn decode_path_percent(path: &str) -> String {
    let once = percent_decode_str(path).decode_utf8_lossy().into_owned();
    let twice = percent_decode_str(&once).decode_utf8_lossy().into_owned();
    twice.to_ascii_lowercase()
}

#[derive(Debug, Clone, Deserialize)]
pub struct CampusAuthConfig {
    pub official_suffixes: Vec<String>,
    pub strong_keywords: Vec<String>,
    pub generic_auth_keywords: Vec<String>,
    pub title_keywords: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HostingPlatformsConfig {
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SuspiciousTldsConfig {
    pub high_abuse: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ShortenersConfig {
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BrandEntry {
    pub name: String,
    pub category: String,
    pub official_domains: Vec<String>,
    #[serde(default)]
    pub asset_domains: Vec<String>,
    pub keywords: Vec<String>,
    pub title_keywords: Vec<String>,
}

#[derive(Debug, Clone)]
struct CompiledKeyword {
    lower: String,
    normalized: String,
    /// 纯数字或短关键词（<=5 字符）必须走词元边界精确匹配，杜绝 `a10086b-shop.com` 类子串误报。
    require_token_boundary: bool,
}

#[derive(Debug, Clone)]
struct CompiledOfficial {
    domain: String,
    sld_normalized: String,
}

#[derive(Debug, Clone)]
struct CompiledBrand {
    entry: BrandEntry,
    keywords: Vec<CompiledKeyword>,
    officials: Vec<CompiledOfficial>,
    asset_domains: Vec<String>,
    title_keywords_lower: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawBrandRules {
    campus_auth: CampusAuthConfig,
    hosting_platforms: HostingPlatformsConfig,
    suspicious_tlds: SuspiciousTldsConfig,
    shorteners: ShortenersConfig,
    brands: Vec<BrandEntry>,
}

#[derive(Debug, Clone)]
pub struct BrandRules {
    pub campus_auth: CampusAuthConfig,
    hosting_domains: Vec<String>,
    high_abuse_tlds: HashSet<String>,
    shortener_domains: Vec<String>,
    campus_suffixes: Vec<String>,
    compiled_brands: Vec<CompiledBrand>,
    /// 所有品牌已知精确关键词与官方主域 SLD 集合（归一化后），用于防止跨品牌 Typosquatting 误连坐（如 icloud 误命中华为 hicloud）。
    known_brand_tokens: HashSet<String>,
    pub brands: Vec<BrandEntry>,
}

impl BrandRules {
    fn from_raw(raw: RawBrandRules) -> Self {
        let hosting_domains = raw
            .hosting_platforms
            .domains
            .into_iter()
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
            .collect();

        let high_abuse_tlds = raw
            .suspicious_tlds
            .high_abuse
            .into_iter()
            .map(|t| t.to_ascii_lowercase())
            .collect();

        let shortener_domains = raw
            .shorteners
            .domains
            .into_iter()
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
            .collect();

        let campus_suffixes = raw
            .campus_auth
            .official_suffixes
            .iter()
            .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
            .collect();

        let compiled_brands: Vec<CompiledBrand> = raw
            .brands
            .iter()
            .map(|b| {
                let keywords = b
                    .keywords
                    .iter()
                    .map(|kw| {
                        let lower = kw.to_ascii_lowercase();
                        let normalized = normalize_visual_confusables(&lower);
                        let all_digits = lower.bytes().all(|c| c.is_ascii_digit());
                        let require_token_boundary = all_digits || lower.len() <= 5;
                        CompiledKeyword {
                            lower,
                            normalized,
                            require_token_boundary,
                        }
                    })
                    .collect();

                let officials = b
                    .official_domains
                    .iter()
                    .map(|d| {
                        let domain = d.trim_end_matches('.').to_ascii_lowercase();
                        let sld = domain.split('.').next().unwrap_or(&domain);
                        CompiledOfficial {
                            sld_normalized: normalize_visual_confusables(sld),
                            domain,
                        }
                    })
                    .collect();

                let asset_domains = b
                    .asset_domains
                    .iter()
                    .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
                    .collect();

                let title_keywords_lower = b
                    .title_keywords
                    .iter()
                    .map(|t| t.to_ascii_lowercase())
                    .collect();

                CompiledBrand {
                    entry: b.clone(),
                    keywords,
                    officials,
                    asset_domains,
                    title_keywords_lower,
                }
            })
            .collect();

        let mut known_brand_tokens = HashSet::new();
        for cb in &compiled_brands {
            for kw in &cb.keywords {
                known_brand_tokens.insert(kw.normalized.clone());
            }
            for off in &cb.officials {
                known_brand_tokens.insert(off.sld_normalized.clone());
            }
        }

        Self {
            campus_auth: raw.campus_auth,
            hosting_domains,
            high_abuse_tlds,
            shortener_domains,
            campus_suffixes,
            compiled_brands,
            known_brand_tokens,
            brands: raw.brands,
        }
    }

    pub fn builtin() -> Self {
        static BUILTIN: OnceLock<BrandRules> = OnceLock::new();
        BUILTIN
            .get_or_init(|| {
                let raw: RawBrandRules = toml::from_str(BUILTIN_RULES_TOML)
                    .expect("builtin rules/brands_zh.toml must be valid");
                Self::from_raw(raw)
            })
            .clone()
    }

    pub fn load(custom_path: Option<&Path>) -> Result<Self, ProbeError> {
        match custom_path {
            Some(path) => {
                let raw_text = std::fs::read_to_string(path).map_err(|e| {
                    ProbeError::RulesLoad(format!("无法读取 {}: {e}", path.display()))
                })?;
                let parsed: RawBrandRules = toml::from_str(&raw_text).map_err(|e| {
                    ProbeError::RulesLoad(format!("解析 {} 失败: {e}", path.display()))
                })?;
                Ok(Self::from_raw(parsed))
            }
            None => Ok(Self::builtin()),
        }
    }

    /// 判断目标主机是否属于公共云托管 / 对象存储 / 静态站点 / 在线表单平台（含 AWS 区域 S3 与 API Gateway 通配）。
    pub fn matched_hosting_platform(&self, host: &str) -> Option<&str> {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(found) = self
            .hosting_domains
            .iter()
            .find(|d| host_matches_domain(&lower, d))
            .map(String::as_str)
        {
            return Some(found);
        }

        // AWS 区域 S3 / 静态网站 / API Gateway 通配识别（如 `bucket.s3.us-east-1.amazonaws.com`）
        if host_matches_domain(&lower, "amazonaws.com") {
            let prefix = lower.strip_suffix(".amazonaws.com").unwrap_or_default();
            let labels: Vec<&str> = prefix.split('.').collect();
            if labels.iter().any(|&lbl| {
                lbl == "s3"
                    || lbl.starts_with("s3-")
                    || lbl.starts_with("s3-website")
                    || lbl == "execute-api"
                    || lbl == "elasticbeanstalk"
            }) {
                return Some("s3.amazonaws.com");
            }
        }

        None
    }

    pub fn is_hosting_platform(&self, host: &str) -> bool {
        self.matched_hosting_platform(host).is_some()
    }

    pub fn is_high_abuse_tld(&self, tld: &str) -> bool {
        self.high_abuse_tlds.contains(&tld.to_ascii_lowercase())
    }

    pub fn is_shortener(&self, host: &str) -> bool {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        self.shortener_domains
            .iter()
            .any(|d| host_matches_domain(&lower, d))
    }

    pub fn is_official_campus_domain(&self, host: &str) -> bool {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        self.campus_suffixes
            .iter()
            .any(|s| host_matches_domain(&lower, s))
    }

    pub fn match_official_brand(&self, host: &str) -> Option<&BrandEntry> {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        // 公共托管/表单平台（含 sites.google.com / docs.google.com / forms.gle / 区域 S3）绝不享有官方品牌免检身份
        if self.is_hosting_platform(&lower) {
            return None;
        }
        for cb in &self.compiled_brands {
            if cb
                .officials
                .iter()
                .any(|o| host_matches_domain(&lower, &o.domain))
            {
                return Some(&cb.entry);
            }
        }
        None
    }

    pub fn is_trusted_official(&self, host: &str) -> bool {
        self.match_official_brand(host).is_some() || self.is_official_campus_domain(host)
    }

    /// 判断 `script_host` 是否属于 `page_host` 同一品牌家族的官方静态资源/CDN 域（避免把 baidu.com 加载 bdstatic.com 误报为第三方外链）。
    pub fn is_same_brand_asset_domain(&self, page_host: &str, script_host: &str) -> bool {
        let p = page_host.trim_end_matches('.').to_ascii_lowercase();
        let s = script_host.trim_end_matches('.').to_ascii_lowercase();
        if self.is_hosting_platform(&p) || self.is_hosting_platform(&s) {
            return false;
        }
        for cb in &self.compiled_brands {
            let page_in_brand = cb
                .officials
                .iter()
                .any(|o| host_matches_domain(&p, &o.domain));
            if !page_in_brand {
                continue;
            }
            let script_in_brand = cb
                .officials
                .iter()
                .any(|o| host_matches_domain(&s, &o.domain))
                || cb.asset_domains.iter().any(|a| host_matches_domain(&s, a));
            if script_in_brand {
                return true;
            }
        }
        false
    }

    /// 供 HTML 标题品牌矛盾检测使用，英文品牌词强制词边界匹配（彻底杜绝 `Metadata`/`Economic Outlook` 误报）。
    pub(crate) fn match_title_brand_conflicts<'a>(
        &'a self,
        host_lower: &str,
        title_lower: &str,
    ) -> Vec<&'a BrandEntry> {
        let mut conflicts = Vec::new();
        for cb in &self.compiled_brands {
            let is_this_official = !self.is_hosting_platform(host_lower)
                && cb
                    .officials
                    .iter()
                    .any(|o| host_matches_domain(host_lower, &o.domain));
            if is_this_official {
                continue;
            }
            if cb
                .title_keywords_lower
                .iter()
                .any(|kw| contains_keyword_with_boundary(title_lower, kw.as_str()))
            {
                conflicts.push(&cb.entry);
            }
        }
        conflicts
    }
}

/// 基于 Mozilla Public Suffix List (`psl` crate) 提取有效注册域名 (eTLD+1)，
/// 完整覆盖 `.edu.cn`/`.co.kr`/`.com.my`/`.com.vn`/`.co.in`/`.bj.cn`/`.github.io` 等全部国际公共后缀。
pub fn extract_effective_domain(host: &str) -> Option<String> {
    let clean = host.trim_matches(['[', ']', '.']).to_ascii_lowercase();
    if clean.is_empty() || clean.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if let Some(dom) = psl::domain(clean.as_bytes()) {
        if let Ok(s) = std::str::from_utf8(dom.as_bytes()) {
            return Some(s.to_string());
        }
    }
    // 若输入本身即是公共后缀（如裸 `github.io`）或含点但未归属 PSL，保留原值避免丢失
    if clean.contains('.') {
        Some(clean)
    } else {
        None
    }
}

/// 提取主机的安全信任边界：
/// - 公共托管/对象存储平台（如 `a.github.io`、`bucket.s3.us-east-1.amazonaws.com`、`t1.cos.myqcloud.com`）以租户级完整主机名作为独立信任边界；
/// - 常规站点使用 PSL 有效根域 (eTLD+1)。
pub fn extract_trust_boundary(host: &str, rules: &BrandRules) -> String {
    let clean = host.trim_matches(['[', ']', '.']).to_ascii_lowercase();
    if clean.is_empty() {
        return String::new();
    }
    if rules.is_hosting_platform(&clean) {
        return clean;
    }
    extract_effective_domain(&clean).unwrap_or(clean)
}

/// 判断两个主机是否处于同一安全信任边界（用于表单跨域提交与 SRI 第三方脚本判定）。
pub fn is_same_trust_boundary(page_host: &str, target_host: &str, rules: &BrandRules) -> bool {
    let p = page_host.trim_matches(['[', ']', '.']).to_ascii_lowercase();
    let t = target_host
        .trim_matches(['[', ']', '.'])
        .to_ascii_lowercase();
    if p.is_empty() || t.is_empty() {
        return false;
    }
    if rules.is_hosting_platform(&p) || rules.is_hosting_platform(&t) {
        return p == t;
    }
    if rules.is_same_brand_asset_domain(&p, &t) {
        return true;
    }
    extract_effective_domain(&p)
        .is_some_and(|pr| extract_effective_domain(&t).as_deref() == Some(pr.as_str()))
}

/// 视觉形近字符归一化（覆盖 ASCII 替身、i/l/1 折叠与西里尔/希腊/拉丁扩展同形字符）。
pub fn normalize_visual_confusables(input: &str) -> String {
    let lower = input.to_lowercase();
    let mut out = String::with_capacity(lower.len());
    for ch in lower.chars() {
        match ch {
            '0' | '\u{043E}' | '\u{03BF}' | '\u{04E9}' => out.push('o'),
            '1' | '!' | '|' | 'i' | '\u{0131}' | '\u{0456}' | '\u{0269}' => out.push('l'),
            '3' | '\u{0435}' | '\u{0454}' => out.push('e'),
            '5' | '\u{0455}' => out.push('s'),
            '4' | '@' | '\u{0430}' | '\u{03B1}' | '\u{0251}' => out.push('a'),
            '7' | '\u{0442}' | '\u{03C4}' => out.push('t'),
            '8' | '\u{0432}' => out.push('b'),
            '\u{0440}' | '\u{03C1}' => out.push('p'),
            '\u{0441}' | '\u{03F2}' => out.push('c'),
            '\u{0445}' | '\u{03C7}' => out.push('x'),
            '\u{0443}' | '\u{03B3}' => out.push('y'),
            '\u{0458}' => out.push('j'),
            '\u{0501}' => out.push('d'),
            '\u{0261}' => out.push('g'),
            '\u{043A}' | '\u{03BA}' => out.push('k'),
            '\u{043C}' => out.push('m'),
            '\u{043D}' => out.push('h'),
            '\u{03BD}' => out.push('v'),
            _ => out.push(ch),
        }
    }
    out.replace("rn", "m").replace("vv", "w")
}

fn tokenize_host(host: &str) -> Vec<String> {
    host.split(['.', '-', '_'])
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn tokenize_path(path: &str) -> Vec<String> {
    path.split(['/', '.', '-', '_', '?', '&', '='])
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// 提取公共托管平台的租户前缀（排除平台固定后缀，支持区域 AWS S3 如 `alipay.s3.us-east-1.amazonaws.com` -> `alipay`）。
fn extract_hosting_tenant_prefix<'a>(host: &'a str, matched_plat: &str) -> &'a str {
    if matched_plat == "s3.amazonaws.com" && host.ends_with(".amazonaws.com") {
        let without_aws = host.strip_suffix(".amazonaws.com").unwrap_or(host);
        if let Some(pos) = without_aws.find(".s3") {
            return &without_aws[..pos];
        }
        if let Some(pos) = without_aws.find(".execute-api") {
            return &without_aws[..pos];
        }
        if let Some(pos) = without_aws.find(".elasticbeanstalk") {
            return &without_aws[..pos];
        }
        return "";
    }
    host.strip_suffix(matched_plat)
        .unwrap_or(host)
        .trim_end_matches('.')
}

pub fn analyze_brand_impersonation(url: &Url, rules: &BrandRules) -> (Vec<Evidence>, bool) {
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if host.is_empty() {
        return (Vec::new(), false);
    }

    // 解码路径中的 percent-encoding（覆盖 `/%61lipay/login` 与双重编码）
    let path_lower = decode_path_percent(url.path());
    let query_lower = url.query().map(decode_path_percent).unwrap_or_default();
    let path_tokens = tokenize_path(&path_lower);
    let mut evs = Vec::new();

    // 0. 即使是官方域或 .edu.cn，也必须检查被黑挂马常见目录（覆盖脚本后缀与目录式路径如 `/wp-content/x/login/`），
    //    且一旦命中挂马特征必须返回 `is_official = false`，绝不再豁免后续隐藏 iframe/词法/TLS 审计！
    if rules.is_trusted_official(&host) {
        if let Some(&dir) = COMPROMISED_HOST_PATH_HINTS
            .iter()
            .find(|&&dir| path_lower.contains(dir))
        {
            let after_dir = path_lower
                .split_once(dir)
                .map(|(_, rest)| rest)
                .unwrap_or_default();
            let after_tokens = tokenize_path(after_dir);
            let has_login_hint = after_tokens.iter().any(|t| {
                COMPROMISED_LOGIN_TOKENS
                    .iter()
                    .any(|&kw| t == kw || t.starts_with(kw))
            }) || dir.ends_with("/login");

            if has_login_hint {
                evs.push(Evidence::new(
                    Category::BrandImpersonation,
                    Severity::High,
                    32,
                    "官方/教育域名下出现疑似被入侵挂载的登录页面路径",
                    format!(
                        "虽然根域名 `{host}` 属于官方/教育后缀，但路径包含异常 CMS/上传目录 `{dir}` 且承载登录/认证入口，高度疑似站点被黑客入侵挂载钓鱼页。"
                    ),
                    Some(url.path().to_string()),
                ));
                return (evs, false);
            }
        }
        return (evs, true);
    }

    let hosting_platform = rules.matched_hosting_platform(&host);
    let effective = extract_effective_domain(&host).unwrap_or_else(|| host.clone());
    let (host_unicode, _) = idna::domain_to_unicode(&host);
    let host_unicode_lower = host_unicode.to_lowercase();

    let sld = effective.split('.').next().unwrap_or(&effective);
    let (sld_unicode, _) = idna::domain_to_unicode(sld);
    let sld_norm = normalize_visual_confusables(&sld_unicode);
    let host_tokens = tokenize_host(&host_unicode_lower);
    let host_tokens_norm: Vec<String> = host_tokens
        .iter()
        .map(|t| normalize_visual_confusables(t))
        .collect();

    let has_high_abuse_tld = host
        .rsplit('.')
        .next()
        .is_some_and(|tld| rules.is_high_abuse_tld(tld));
    let has_sensitive_login_path = HOSTING_SENSITIVE_PATH_HINTS
        .iter()
        .any(|tok| path_tokens.iter().any(|t| t == tok) || query_lower.contains(tok));
    let has_strong_auth_path = PATH_AUTH_STRONG_HINTS
        .iter()
        .any(|tok| path_tokens.iter().any(|t| t == tok));

    // 1. 检测高校统一身份认证 / 校园门户仿冒
    //    严格区分「高校强专属词」与「企业通用认证词(sso/cas/oa)」，杜绝误伤 `campus.company.com/sso`，
    //    同时修复 `jwxt.evil.top/login` 漏检。
    if !rules.is_official_campus_domain(&host) {
        let mut matched_strong: Vec<&str> = Vec::new();
        for kw in &rules.campus_auth.strong_keywords {
            let kw_l = kw.to_ascii_lowercase();
            if host_tokens.iter().any(|t| t == &kw_l)
                || (kw_l.len() >= 5 && path_tokens.iter().any(|t| t == &kw_l))
            {
                matched_strong.push(kw.as_str());
            }
        }

        let mut matched_generic: Vec<&str> = Vec::new();
        for kw in &rules.campus_auth.generic_auth_keywords {
            let kw_l = kw.to_ascii_lowercase();
            if host_tokens.iter().any(|t| t == &kw_l)
                || (kw_l.len() >= 6 && path_tokens.iter().any(|t| t == &kw_l))
            {
                matched_generic.push(kw.as_str());
            }
        }

        let has_extra_login = CAMPUS_EXTRA_LOGIN_TOKENS.iter().any(|tok| {
            host_tokens.iter().any(|t| t == tok) || path_tokens.iter().any(|t| t == tok)
        });

        let has_edu_hint = host_tokens.iter().any(|t| t == "edu" || t == "edu-cn")
            || host.contains("edu-cn")
            || host.contains("edu.cn.");

        // 触发条件：
        // - 命中高校强专属词 + (认证词 / 常规 login-signin 路径 / edu 暗示 / 两个以上强词)
        // - 或 `edu` 暗示 + 认证词
        let campus_triggered = (!matched_strong.is_empty()
            && (!matched_generic.is_empty()
                || has_extra_login
                || has_edu_hint
                || matched_strong.len() >= 2))
            || (has_edu_hint && !matched_generic.is_empty());

        if campus_triggered {
            let mut all_hits: Vec<&str> =
                matched_strong.into_iter().chain(matched_generic).collect();
            all_hits.sort_unstable();
            all_hits.dedup();
            evs.push(Evidence::new(
                Category::BrandImpersonation,
                Severity::High,
                36,
                "疑似仿冒国内高校统一身份认证 / 校园门户",
                format!(
                    "域名或路径包含国内高校及认证特征词 ({})，但根域名 `{effective}` 不属于 `.edu.cn` 或 `.ac.cn` 官方教育后缀。",
                    all_hits.join(", ")
                ),
                Some(format!("host={host}, root={effective}")),
            ));
        }
    }

    // 2. 遍历预编译品牌规则库：词元边界精确匹配 + 视觉形近归一化 + 编辑距离 Typosquatting（含托管平台租户）
    let mut flagged_brands: HashSet<&str> = HashSet::new();

    // 当处于托管平台时，仅检测租户前缀避免把平台根域 `github.io` 自己当成仿冒 GitHub
    let tenant_host_prefix = match hosting_platform {
        Some(plat) => extract_hosting_tenant_prefix(&host_unicode_lower, plat),
        None => host_unicode_lower.as_str(),
    };
    let tenant_tokens = tokenize_host(tenant_host_prefix);
    let tenant_tokens_norm: Vec<String> = tenant_tokens
        .iter()
        .map(|t| normalize_visual_confusables(t))
        .collect();
    let tenant_norm = normalize_visual_confusables(tenant_host_prefix);

    for cb in &rules.compiled_brands {
        let brand = &cb.entry;
        let mut matched_reason: Option<(Severity, u8, String, String)> = None;

        // 2a. 主机/租户前缀命中品牌关键词
        for kw in &cb.keywords {
            let direct_exact = if kw.require_token_boundary {
                tenant_tokens.iter().any(|t| t == &kw.lower)
            } else {
                tenant_tokens.iter().any(|t| t == &kw.lower)
                    || tenant_host_prefix.contains(kw.lower.as_str())
            };

            let confusable_hit = if !direct_exact {
                if kw.require_token_boundary {
                    !kw.lower.bytes().all(|b| b.is_ascii_digit())
                        && tenant_tokens_norm.iter().any(|t| t == &kw.normalized)
                } else {
                    tenant_tokens_norm.iter().any(|t| t == &kw.normalized)
                        || tenant_norm.contains(kw.normalized.as_str())
                }
            } else {
                false
            };

            if direct_exact || confusable_hit {
                let detail = if let Some(plat) = hosting_platform {
                    format!(
                        "目标托管在公共平台 `{plat}` 上，但其租户子域嵌入了「{}」关键词 `{}`，常见于滥用云托管/对象存储绕过域名检测的钓鱼页。",
                        brand.name, kw.lower
                    )
                } else if direct_exact {
                    format!(
                        "主机名嵌入了「{}」品牌关键词 `{}`，但实际根域名 `{effective}` 不在官方白名单中。",
                        brand.name, kw.lower
                    )
                } else {
                    format!(
                        "主机名使用形近字符替换伪装「{}」关键词 `{}`（视觉归一化命中），根域名 `{effective}` 非官方域名。",
                        brand.name, kw.lower
                    )
                };
                matched_reason = Some((
                    Severity::High,
                    38,
                    format!(
                        "品牌仿冒风险：疑似冒充「{}」({})",
                        brand.name, brand.category
                    ),
                    detail,
                ));
                break;
            }

            // 2b. 仅路径中出现强品牌词（已做 percent-decode）：
            //     默认降级为弱辅助信号 (+6)，杜绝 stackoverflow.com/.../github、techcrunch/.../google-cloud-update 误报；
            //     仅在叠加公共托管平台、高滥用 TLD 或强认证路径词 (login/signin/verify 等) 时提升至 +22！
            if kw.lower.len() >= 5 && path_tokens.iter().any(|t| t == &kw.lower) {
                let elevated =
                    hosting_platform.is_some() || has_high_abuse_tld || has_strong_auth_path;
                let (sev, score) = if elevated {
                    (Severity::Medium, 22)
                } else {
                    (Severity::Info, 6)
                };
                matched_reason = Some((
                    sev,
                    score,
                    format!("路径嵌入品牌词：疑似借用「{}」名义", brand.name),
                    format!(
                        "URL 路径中包含「{}」关键词 `{}`，而主机 `{host}` 非该品牌官方域。",
                        brand.name, kw.lower
                    ),
                ));
            }
        }

        // 2c. 编辑距离 Typosquatting 检测（同时覆盖独立域 SLD 与公共托管平台租户子域，如 `alipqy.pages.dev`）
        if matched_reason.is_none() {
            let candidate_words: Vec<&str> = if hosting_platform.is_some() {
                tenant_tokens_norm
                    .iter()
                    .filter(|t| t.len() >= 5)
                    .map(String::as_str)
                    .collect()
            } else if sld.len() >= 5 {
                std::iter::once(sld_norm.as_str())
                    .chain(
                        host_tokens_norm
                            .iter()
                            .filter(|t| t.len() >= 5)
                            .map(String::as_str),
                    )
                    .collect()
            } else {
                host_tokens_norm
                    .iter()
                    .filter(|t| t.len() >= 5)
                    .map(String::as_str)
                    .collect()
            };

            for official in &cb.officials {
                if official.sld_normalized.len() < 5 {
                    continue;
                }
                let off_norm = official.sld_normalized.as_str();

                for &cand_norm in &candidate_words {
                    if cand_norm == off_norm {
                        matched_reason = Some((
                            Severity::High,
                            38,
                            format!("视觉形近域名仿冒：疑似冒充「{}」", brand.name),
                            format!(
                                "域名片段经视觉形近字归一化后与官方域 `{}` 完全一致，属于高危仿冒。",
                                official.domain
                            ),
                        ));
                        break;
                    }
                    if rules.known_brand_tokens.contains(cand_norm) {
                        continue;
                    }
                    let dist = levenshtein(cand_norm, off_norm);
                    let max_dist = if off_norm.len() >= 8 { 2 } else { 1 };
                    if dist > 0 && dist <= max_dist && cand_norm.len().abs_diff(off_norm.len()) <= 1
                    {
                        matched_reason = Some((
                            Severity::High,
                            34,
                            format!(
                                "近似拼写域名仿冒 (Typosquatting)：疑似冒充「{}」",
                                brand.name
                            ),
                            format!(
                                "域名片段 `{cand_norm}` 与官方域 `{}` 仅相差 {dist} 个字符，存在高度钓鱼仿冒风险。",
                                official.domain
                            ),
                        ));
                        break;
                    }
                }
                if matched_reason.is_some() {
                    break;
                }
            }
        }

        if let Some((sev, score, title, detail)) = matched_reason {
            if flagged_brands.insert(brand.name.as_str()) {
                evs.push(Evidence::new(
                    Category::BrandImpersonation,
                    sev,
                    score,
                    title,
                    detail,
                    Some(format!("target_root={effective}")),
                ));
            }
        }
    }

    // 3. 公共云托管 / 对象存储 / 表单平台叠加登录/仿冒信号专项加权
    if let Some(plat) = hosting_platform {
        let has_sensitive_path = has_sensitive_login_path
            || HOSTING_SENSITIVE_PATH_HINTS
                .iter()
                .any(|tok| tenant_host_prefix.contains(tok));
        if !evs.is_empty() || has_sensitive_path {
            let (sev, score, title) = if !evs.is_empty() {
                (
                    Severity::High,
                    22,
                    format!("公共托管平台 `{plat}` 承载疑似仿冒钓鱼页"),
                )
            } else {
                (
                    Severity::Medium,
                    18,
                    format!("公共托管平台 `{plat}` 承载敏感登录/校验路径"),
                )
            };
            evs.push(Evidence::new(
                Category::BrandImpersonation,
                sev,
                score,
                title,
                format!(
                    "`{plat}` 允许任意个人免费创建子域、静态页或表单，正规金融/政务/企业核心登录通常不托管在此类公共空间。"
                ),
                Some(format!("platform={plat}, host={host}")),
            ));
        }
    }

    (evs, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_matches_domain_respects_label_boundaries() {
        assert!(host_matches_domain("alipay.com", "alipay.com"));
        assert!(host_matches_domain("auth.alipay.com", "alipay.com"));
        assert!(!host_matches_domain("evilalipay.com", "alipay.com"));
        assert!(!host_matches_domain("alipay.com.evil.top", "alipay.com"));
    }

    #[test]
    fn psl_extracts_international_suffixes_and_isolates_hosting_tenants() {
        let rules = BrandRules::builtin();
        assert_eq!(
            extract_effective_domain("login.evil.co.kr").as_deref(),
            Some("evil.co.kr")
        );
        assert_eq!(
            extract_effective_domain("www.bank.com.my").as_deref(),
            Some("bank.com.my")
        );
        assert_eq!(
            extract_effective_domain("a.github.io").as_deref(),
            Some("a.github.io")
        );
        assert!(!is_same_trust_boundary(
            "a.github.io",
            "b.github.io",
            &rules
        ));
        assert!(is_same_trust_boundary("a.github.io", "a.github.io", &rules));
        assert!(!is_same_trust_boundary(
            "t1.cos.myqcloud.com",
            "t2.cos.myqcloud.com",
            &rules
        ));
    }

    #[test]
    fn official_domains_are_not_flagged_for_normal_paths() {
        let rules = BrandRules::builtin();
        for safe in [
            "https://www.ncepu.edu.cn/",
            "https://ids.uestc.edu.cn/authserver/login",
            "https://www.alipay.com/",
            "https://github.com/rust-lang/rust",
        ] {
            let u = Url::parse(safe).unwrap();
            let (evs, trusted) = analyze_brand_impersonation(&u, &rules);
            assert!(trusted, "should trust {safe}");
            assert!(evs.is_empty(), "should have zero brand warnings for {safe}");
        }
    }

    #[test]
    fn catches_regional_s3_docs_google_hosting_typo_percent_decode_and_compromised_dir() {
        let rules = BrandRules::builtin();

        // 区域 AWS S3
        let u_s3 = Url::parse("https://alipay-verify.s3.us-east-1.amazonaws.com/login").unwrap();
        let (evs_s3, trusted_s3) = analyze_brand_impersonation(&u_s3, &rules);
        assert!(!trusted_s3);
        assert!(rules.is_hosting_platform("alipay-verify.s3.us-east-1.amazonaws.com"));
        assert!(evs_s3.iter().any(|e| e.title.contains("支付宝")));

        // docs.google.com 与 forms.gle 不再享有 Google 官方免检特权
        let u_docs =
            Url::parse("https://docs.google.com/forms/d/e/alipay-verify/viewform").unwrap();
        assert!(!rules.is_trusted_official("docs.google.com"));
        assert!(!rules.is_trusted_official("forms.gle"));
        let (evs_docs, trusted_docs) = analyze_brand_impersonation(&u_docs, &rules);
        assert!(!trusted_docs);
        assert!(evs_docs.iter().any(|e| e.title.contains("支付宝")));

        // 托管平台租户 Typosquatting
        let u_typo = Url::parse("https://alipqy.pages.dev/").unwrap();
        let (evs_typo, _) = analyze_brand_impersonation(&u_typo, &rules);
        assert!(
            evs_typo.iter().any(|e| e.title.contains("支付宝")),
            "hosting tenant typo alipqy.pages.dev should be caught: {evs_typo:?}"
        );

        // 路径百分号编码绕过
        let u_pct = Url::parse("https://evil-site.xyz/%61lipay/login").unwrap();
        let (evs_pct, _) = analyze_brand_impersonation(&u_pct, &rules);
        assert!(evs_pct
            .iter()
            .any(|e| e.title.contains("支付宝") && e.score >= 20));

        // 被黑官方域目录式登录路径必须返回 is_official = false
        let u_hack = Url::parse("https://xyz.ncepu.edu.cn/wp-content/themes/x/login/").unwrap();
        let (evs_hack, is_off) = analyze_brand_impersonation(&u_hack, &rules);
        assert!(
            !is_off,
            "compromised official site must return is_official=false"
        );
        assert!(evs_hack.iter().any(|e| e.title.contains("被入侵挂载")));

        // jwxt.evil.top/login 不再漏检
        let u_jwxt = Url::parse("https://jwxt.evil.top/login").unwrap();
        let (evs_jwxt, _) = analyze_brand_impersonation(&u_jwxt, &rules);
        assert!(evs_jwxt.iter().any(|e| e.title.contains("高校")));
    }

    #[test]
    fn avoids_false_positives_on_non_whitelisted_benign_pages_and_title_boundaries() {
        let rules = BrandRules::builtin();

        // stackoverflow 路径含 github-actions 不应高分误报
        let u_so = Url::parse("https://stackoverflow.com/questions/12345/github-actions").unwrap();
        let (evs_so, _) = analyze_brand_impersonation(&u_so, &rules);
        let total_so: u8 = evs_so.iter().map(|e| e.score).sum();
        assert!(
            total_so < 20,
            "stackoverflow github path must stay Safe: {evs_so:?}"
        );

        // campus.company.com/sso 不再误报高校钓鱼
        let u_corp = Url::parse("https://campus.company.com/sso").unwrap();
        let (evs_corp, _) = analyze_brand_impersonation(&u_corp, &rules);
        assert!(
            evs_corp.is_empty(),
            "campus.company.com/sso must not FP: {evs_corp:?}"
        );

        // 标题边界匹配：Metadata / Economic Outlook 不应误报 Meta / Microsoft
        assert!(rules
            .match_title_brand_conflicts("docs.example.com", "metadata specification")
            .is_empty());
        assert!(rules
            .match_title_brand_conflicts("news.example.com", "global economic outlook 2026")
            .is_empty());
        assert!(!rules
            .match_title_brand_conflicts("evil.xyz", "sign in to microsoft account")
            .is_empty());
    }
}
