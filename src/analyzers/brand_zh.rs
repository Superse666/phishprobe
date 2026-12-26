use crate::models::{Category, Evidence, Severity};
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;
use strsim::levenshtein;
use url::Url;

const BUILTIN_RULES_TOML: &str = include_str!("../../rules/brands_zh.toml");

const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "com.cn", "edu.cn", "gov.cn", "org.cn", "net.cn", "ac.cn", "mil.cn", "co.uk", "org.uk",
    "ac.uk", "co.jp", "ne.jp", "or.jp", "com.hk", "edu.hk", "gov.hk", "com.tw", "edu.tw", "com.sg",
    "com.au", "com.br",
];

#[derive(Debug, Clone, Deserialize)]
pub struct CampusAuthConfig {
    pub official_suffixes: Vec<String>,
    pub auth_keywords: Vec<String>,
    pub title_keywords: Vec<String>,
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
    pub keywords: Vec<String>,
    pub title_keywords: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BrandRules {
    pub campus_auth: CampusAuthConfig,
    pub suspicious_tlds: SuspiciousTldsConfig,
    pub shorteners: ShortenersConfig,
    pub brands: Vec<BrandEntry>,
}

impl BrandRules {
    pub fn builtin() -> Self {
        toml::from_str(BUILTIN_RULES_TOML).expect("builtin rules/brands_zh.toml must be valid")
    }

    pub fn load(custom_path: Option<&Path>) -> anyhow::Result<Self> {
        match custom_path {
            Some(path) => {
                let raw = std::fs::read_to_string(path)?;
                let parsed: Self = toml::from_str(&raw)?;
                Ok(parsed)
            }
            None => Ok(Self::builtin()),
        }
    }

    pub fn is_high_abuse_tld(&self, tld: &str) -> bool {
        let lower = tld.to_ascii_lowercase();
        self.suspicious_tlds
            .high_abuse
            .iter()
            .any(|t| t.eq_ignore_ascii_case(&lower))
    }

    pub fn is_shortener(&self, host: &str) -> bool {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        self.shorteners
            .domains
            .iter()
            .any(|d| lower == *d || lower.ends_with(&format!(".{d}")))
    }

    pub fn is_official_campus_domain(&self, host: &str) -> bool {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        self.campus_auth
            .official_suffixes
            .iter()
            .any(|s| lower == *s || lower.ends_with(&format!(".{s}")))
    }

    pub fn match_official_brand(&self, host: &str) -> Option<&BrandEntry> {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        for brand in &self.brands {
            for official in &brand.official_domains {
                if lower == *official || lower.ends_with(&format!(".{official}")) {
                    return Some(brand);
                }
            }
        }
        None
    }

    pub fn is_trusted_official(&self, host: &str) -> bool {
        self.match_official_brand(host).is_some() || self.is_official_campus_domain(host)
    }
}

/// 提取有效注册域名 (eTLD+1)，正确处理 .edu.cn / .com.cn / .gov.cn 等双级公共后缀。
pub fn extract_effective_domain(host: &str) -> Option<String> {
    let clean = host.trim_matches(['[', ']', '.']).to_ascii_lowercase();
    if clean.is_empty() || clean.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return Some(clean);
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if MULTI_PART_PUBLIC_SUFFIXES.contains(&last_two.as_str()) {
        if labels.len() >= 3 {
            return Some(format!("{}.{last_two}", labels[labels.len() - 3]));
        }
        return Some(clean);
    }
    Some(last_two)
}

/// 视觉形近字符归一化（针对 0/o, 1/l/i, 3/e, 5/s, rn/m, vv/w 等 Typosquatting 手法）。
pub fn normalize_visual_confusables(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(lower.len());
    for ch in lower.chars() {
        match ch {
            '0' => out.push('o'),
            '1' | '!' | '|' => out.push('l'),
            '3' => out.push('e'),
            '5' => out.push('s'),
            '4' | '@' => out.push('a'),
            '7' => out.push('t'),
            '8' => out.push('b'),
            _ => out.push(ch),
        }
    }
    out.replace("rn", "m").replace("vv", "w")
}

/// 将主机名与路径拆分为词元用于精确品牌词与形近匹配。
fn tokenize_host_and_path(host: &str, path: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for part in host.split(['.', '-', '_']) {
        if !part.is_empty() {
            tokens.push(part.to_ascii_lowercase());
        }
    }
    for part in path.split(['/', '.', '-', '_', '?', '&', '=']) {
        if part.len() >= 3 {
            tokens.push(part.to_ascii_lowercase());
        }
    }
    tokens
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

    if rules.is_trusted_official(&host) {
        return (Vec::new(), true);
    }

    let mut evs = Vec::new();
    let effective = extract_effective_domain(&host).unwrap_or_else(|| host.clone());
    let sld = effective.split('.').next().unwrap_or(&effective);
    let sld_norm = normalize_visual_confusables(sld);
    let host_norm = normalize_visual_confusables(&host);
    let host_tokens: Vec<String> = host
        .split(['.', '-', '_'])
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let all_tokens = tokenize_host_and_path(&host, url.path());

    // 1. 检测高校统一身份认证 / 校园门户仿冒
    if !rules.is_official_campus_domain(&host) {
        let mut matched_campus: Vec<String> = Vec::new();
        for kw in &rules.campus_auth.auth_keywords {
            if host_tokens.iter().any(|t| t == kw)
                || (kw.len() >= 4 && host.contains(kw.as_str()))
                || (kw.len() >= 6 && all_tokens.iter().any(|t| t == kw))
            {
                matched_campus.push(kw.clone());
            }
        }
        let has_edu_hint = host_tokens.iter().any(|t| t == "edu" || t == "campus")
            || url.path().to_ascii_lowercase().contains("authserver")
            || url.path().to_ascii_lowercase().contains("/cas/");

        if (!matched_campus.is_empty() && has_edu_hint) || matched_campus.len() >= 2 {
            matched_campus.sort();
            matched_campus.dedup();
            evs.push(Evidence::new(
                Category::BrandImpersonation,
                Severity::High,
                36,
                "疑似仿冒国内高校统一身份认证 / 校园门户",
                format!(
                    "域名或路径包含高校认证高敏词 ({})，但根域名 `{effective}` 不属于 `.edu.cn` 或 `.ac.cn` 官方教育后缀。",
                    matched_campus.join(", ")
                ),
                Some(format!("host={host}, root={effective}")),
            ));
        }
    }

    // 2. 遍历品牌规则库：关键词嵌入 + 视觉形近归一化 + 编辑距离 Typosquatting
    let mut flagged_brands: HashSet<String> = HashSet::new();

    for brand in &rules.brands {
        let mut matched_reason: Option<(Severity, u8, String, String)> = None;

        // 2a. 子域名或主机名直接嵌入官方品牌关键词（含形近归一化）
        for kw in &brand.keywords {
            let kw_lower = kw.to_ascii_lowercase();
            let kw_norm = normalize_visual_confusables(&kw_lower);

            let direct_host_hit = if kw_lower.len() >= 4 {
                host.contains(&kw_lower) || host_norm.contains(&kw_norm)
            } else {
                host_tokens.iter().any(|t| t == &kw_lower)
            };

            if direct_host_hit {
                let detail = if host.contains(&kw_lower) {
                    format!(
                        "主机名嵌入了「{}」品牌关键词 `{kw_lower}`，但实际根域名 `{effective}` 不在官方白名单中。",
                        brand.name
                    )
                } else {
                    format!(
                        "主机名使用形近字符替换伪装「{}」关键词 `{kw_lower}`（视觉归一化命中），根域名 `{effective}` 非官方域名。",
                        brand.name
                    )
                };
                matched_reason = Some((
                    Severity::High,
                    36,
                    format!(
                        "品牌仿冒风险：疑似冒充「{}」({})",
                        brand.name, brand.category
                    ),
                    detail,
                ));
                break;
            }

            // 2b. 仅路径中出现强品牌词（例如 IP/无关域名下的 /alipay/update.apk）
            if kw_lower.len() >= 5 && url.path().to_ascii_lowercase().contains(&kw_lower) {
                matched_reason = Some((
                    Severity::Medium,
                    22,
                    format!("路径嵌入品牌词：疑似借用「{}」名义", brand.name),
                    format!(
                        "URL 路径中包含「{}」关键词 `{kw_lower}`，而主机 `{host}` 非该品牌官方域。",
                        brand.name
                    ),
                ));
            }
        }

        // 2c. 根域 SLD 与官方主域 SLD 的编辑距离检测（抓 githuh.com / micosoft 等 Typosquatting）
        if matched_reason.is_none() && sld.len() >= 5 {
            for official in &brand.official_domains {
                let off_sld = official.split('.').next().unwrap_or(official);
                if off_sld.len() < 5 {
                    continue;
                }
                let off_norm = normalize_visual_confusables(off_sld);

                // 检查根域 SLD 及主机首段词元
                let candidate_words = std::iter::once(sld_norm.as_str()).chain(
                    host_tokens
                        .iter()
                        .filter(|t| t.len() >= 5)
                        .map(String::as_str),
                );
                for cand in candidate_words {
                    let cand_norm = normalize_visual_confusables(cand);
                    if cand_norm == off_norm {
                        matched_reason = Some((
                            Severity::High,
                            38,
                            format!("视觉形近域名仿冒：疑似冒充「{}」", brand.name),
                            format!(
                                "域名片段 `{cand}` 经视觉形近字归一化后与官方域 `{official}` 完全一致，属于高危仿冒。"
                            ),
                        ));
                        break;
                    }
                    let dist = levenshtein(&cand_norm, &off_norm);
                    let max_dist = if off_norm.len() >= 8 { 2 } else { 1 };
                    if dist > 0 && dist <= max_dist && cand_norm.len().abs_diff(off_norm.len()) <= 1
                    {
                        matched_reason = Some((
                            Severity::High,
                            34,
                            format!("近似拼写域名仿冒 (Typosquatting)：疑似冒充「{}」", brand.name),
                            format!(
                                "域名片段 `{cand}` 与官方域 `{official}` 仅相差 {dist} 个字符，存在高度钓鱼仿冒风险。"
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
            if flagged_brands.insert(brand.name.clone()) {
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

    (evs, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_domains_are_not_flagged() {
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
    fn catches_campus_and_typosquatting() {
        let rules = BrandRules::builtin();
        let u1 = Url::parse("https://login-ncepu-edu.verify-cn.top/authserver/login").unwrap();
        let (evs1, trusted1) = analyze_brand_impersonation(&u1, &rules);
        assert!(!trusted1);
        assert!(!evs1.is_empty());

        let u2 = Url::parse("https://githuh.com/login").unwrap();
        let (evs2, _) = analyze_brand_impersonation(&u2, &rules);
        assert!(evs2.iter().any(|e| e.title.contains("GitHub")));

        let u3 = Url::parse("https://steamc0mmunity.com/trade").unwrap();
        let (evs3, _) = analyze_brand_impersonation(&u3, &rules);
        assert!(evs3.iter().any(|e| e.title.contains("Steam")));
    }
}
