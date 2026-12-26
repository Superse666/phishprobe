use crate::analyzers::brand_zh::BrandRules;
use crate::models::{Category, Evidence, Severity};
use std::collections::HashMap;
use url::Url;

const DANGEROUS_DOWNLOAD_EXTS: &[&str] = &[
    ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".apk", ".dmg", ".hta", ".vbs", ".jar", ".iso",
];

const PHISH_PATH_TOKENS: &[&str] = &[
    "login",
    "signin",
    "verify",
    "confirm",
    "authserver",
    "account",
    "security",
    "update",
    "unlock",
    "refund",
    "passwd",
    "password",
    "webmail",
    "billing",
    "wallet",
    "renew",
    "claim",
];

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq: HashMap<char, usize> = HashMap::new();
    let mut len = 0usize;
    for ch in s.chars() {
        *freq.entry(ch).or_insert(0) += 1;
        len += 1;
    }
    let total = len as f64;
    freq.values()
        .map(|&count| {
            let p = count as f64 / total;
            -p * p.log2()
        })
        .sum()
}

/// 检测域名 Unicode 解码后是否存在混排文字脚本（如西里尔/希腊字母伪装拉丁字母）。
fn detect_mixed_script_homograph(host_ascii: &str) -> Option<(String, &'static str)> {
    let (decoded, _res) = idna::domain_to_unicode(host_ascii);
    let has_punycode = host_ascii
        .split('.')
        .any(|lbl| lbl.to_ascii_lowercase().starts_with("xn--"));

    let mut has_latin = false;
    let mut has_cyrillic = false;
    let mut has_greek = false;
    let mut has_han = false;

    for ch in decoded.chars() {
        if !ch.is_alphabetic() {
            continue;
        }
        let code = ch as u32;
        if ch.is_ascii_alphabetic() || (0x00C0..=0x024F).contains(&code) {
            has_latin = true;
        } else if (0x0400..=0x052F).contains(&code) {
            has_cyrillic = true;
        } else if (0x0370..=0x03FF).contains(&code) {
            has_greek = true;
        } else if (0x4E00..=0x9FFF).contains(&code) {
            has_han = true;
        }
    }

    if has_latin && (has_cyrillic || has_greek) {
        return Some((
            decoded,
            "拉丁字母与西里尔/希腊字母混排（经典 IDN 同形异义字仿冒）",
        ));
    }
    if has_punycode && (has_cyrillic || has_greek) {
        return Some((decoded, "Punycode 编码包含西里尔/希腊高仿同形字符"));
    }
    if has_punycode && !has_han {
        return Some((
            decoded,
            "域名包含非中文 Punycode (xn--) 编码，需警惕视觉同形字欺骗",
        ));
    }
    None
}

pub fn analyze_lexical(url: &Url, rules: &BrandRules, is_official_brand: bool) -> Vec<Evidence> {
    let mut evs = Vec::new();
    let full = url.as_str();
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let path_and_query = format!(
        "{}{}",
        url.path().to_ascii_lowercase(),
        url.query()
            .map(|q| format!("?{}", q.to_ascii_lowercase()))
            .unwrap_or_default()
    );

    // 1. URL @ userinfo 欺骗（经典伪装：https://www.alipay.com@evil.xyz/login）
    if !url.username().is_empty() || url.password().is_some() {
        evs.push(Evidence::new(
            Category::Lexical,
            Severity::High,
            35,
            "URL 含 @ 凭据段欺骗 (Userinfo Trick)",
            "URL 在主机名前嵌入了 userinfo 段，浏览器将忽略 @ 之前的伪装域名并实际访问其后主机。",
            Some(format!("userinfo={}@ -> host={host}", url.username())),
        ));
    }

    // 2. 公网 IP 直连主机（常规正规网站极少使用裸 IP 承载登录或下载）
    if matches!(url.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))) {
        evs.push(Evidence::new(
            Category::Lexical,
            Severity::High,
            28,
            "使用裸 IP 地址替代域名",
            "目标未绑定正规域名而直接通过 IP 提供服务，常见于临时搭建的恶意下载站或一次性钓鱼页。",
            Some(host.clone()),
        ));
    }

    // 3. IDN / Punycode 同形异义字检测
    if let Some((decoded, reason)) = detect_mixed_script_homograph(&host) {
        let is_mixed = reason.contains("混排") || reason.contains("西里尔");
        evs.push(Evidence::new(
            Category::Lexical,
            if is_mixed {
                Severity::High
            } else {
                Severity::Medium
            },
            if is_mixed { 34 } else { 22 },
            "检测到 IDN / Punycode 同形异义字风险",
            reason,
            Some(format!("{host} -> {decoded}")),
        ));
    }

    // 4. 高危附件直链下载检测
    let path_lower = url.path().to_ascii_lowercase();
    if let Some(ext) = DANGEROUS_DOWNLOAD_EXTS
        .iter()
        .find(|&&e| path_lower.ends_with(e))
    {
        evs.push(Evidence::new(
            Category::Lexical,
            Severity::High,
            26,
            "URL 直接指向可执行/高危安装包",
            format!("路径以高危可执行后缀 `{ext}` 结尾，请务必核实发布来源，警惕木马或仿冒 App。"),
            Some(url.path().to_string()),
        ));
    }

    // 5. 短链接服务识别
    if rules.is_shortener(&host) {
        evs.push(Evidence::new(
            Category::Redirect,
            Severity::Low,
            10,
            "命中短链接服务域名",
            "目标为短链接跳转入口，隐藏了真实落点域名；在线模式将自动剥离还原最终目标。",
            Some(host.clone()),
        ));
    }

    // 6. 非官方域名的高危滥用后缀检测
    if !is_official_brand {
        if let Some(tld) = host.rsplit('.').next() {
            if rules.is_high_abuse_tld(tld) {
                let has_sensitive_path = PHISH_PATH_TOKENS
                    .iter()
                    .any(|tok| path_and_query.contains(tok) || host.contains(tok));
                let score = if has_sensitive_path { 16 } else { 10 };
                evs.push(Evidence::new(
                    Category::Lexical,
                    if has_sensitive_path {
                        Severity::Medium
                    } else {
                        Severity::Low
                    },
                    score,
                    format!("使用高滥用率低成本顶级域 `.{tld}`"),
                    "该顶级域因注册成本极低常被批量钓鱼活动滥用，需结合品牌与证书信息综合判断。",
                    Some(format!(".{tld}")),
                ));
            }
        }
    }

    // 7. 异常长 URL、深层子域与高熵混淆路径
    if !is_official_brand {
        let dot_count = host.matches('.').count();
        if dot_count >= 4 {
            evs.push(Evidence::new(
                Category::Lexical,
                Severity::Medium,
                14,
                "异常多层子域名嵌套",
                format!(
                    "主机名包含 {dot_count} 级点分隔，常用于把伪造品牌塞进前缀以迷惑肉眼查看。"
                ),
                Some(host.clone()),
            ));
        }

        let hyphen_count = host.matches('-').count();
        if hyphen_count >= 3 {
            evs.push(Evidence::new(
                Category::Lexical,
                Severity::Low,
                10,
                "主机名包含过多连字符",
                format!("主机名含有 {hyphen_count} 个 `-`，常见于关键词拼接型钓鱼域名。"),
                Some(host.clone()),
            ));
        }

        if full.len() > 140 {
            evs.push(Evidence::new(
                Category::Lexical,
                Severity::Low,
                8,
                "URL 长度异常偏长",
                format!(
                    "URL 总长 {} 字符，可能用于隐藏真实域名或携带混淆载荷。",
                    full.len()
                ),
                None,
            ));
        }

        if path_lower.len() > 36 {
            let ent = shannon_entropy(&path_lower);
            if ent > 4.6 {
                evs.push(Evidence::new(
                    Category::Lexical,
                    Severity::Low,
                    8,
                    "路径字符熵值偏高",
                    format!("路径 Shannon 熵达到 {ent:.2}，存在随机混淆或加密追踪参数特征。"),
                    None,
                ));
            }
        }
    }

    // 8. 非标准端口提示
    if let Some(port) = url.port() {
        if !matches!(port, 80 | 443 | 8080 | 8443) {
            evs.push(Evidence::new(
                Category::Lexical,
                Severity::Low,
                8,
                format!("使用非常规服务端口 :{port}"),
                "常规公共 Web 服务多运行在 80/443，非常规高端口常见于临时自建测试或恶意服务。",
                Some(port.to_string()),
            ));
        }
    }

    // 9. 明文 HTTP 且包含认证敏感词
    if url.scheme() == "http" && !is_official_brand {
        let has_login = PHISH_PATH_TOKENS
            .iter()
            .any(|tok| path_and_query.contains(tok));
        if has_login {
            evs.push(Evidence::new(
                Category::Tls,
                Severity::Medium,
                14,
                "认证/敏感页面未启用 HTTPS 加密",
                "链接包含登录或校验语义，却使用明文 HTTP 传输，极易泄露凭据或属于简陋钓鱼页。",
                Some("http://".to_string()),
            ));
        }
    }

    evs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_userinfo_and_punycode() {
        let rules = BrandRules::builtin();
        let u1 = Url::parse("https://www.alipay.com@evil-phish.xyz/login").unwrap();
        let e1 = analyze_lexical(&u1, &rules, false);
        assert!(e1.iter().any(|e| e.title.contains("Userinfo")));

        let u2 = Url::parse("https://xn--pypal-4ve.com/login").unwrap();
        let e2 = analyze_lexical(&u2, &rules, false);
        assert!(e2.iter().any(|e| e.title.contains("Punycode")));
    }
}
