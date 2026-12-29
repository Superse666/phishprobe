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

/// 识别高频用于冒充 ASCII 拉丁字母的非 ASCII 同形混淆符（如土耳其无点 `ı`、IPA `ɑ`/`ɡ`、小型大写字母等），
/// 同时不误伤德/法/西/北欧等常规带变音符号字母（如 `ä ö ü é ç ñ å ø`）。
fn is_high_risk_latin_confusable(ch: char) -> bool {
    matches!(
        ch,
        '\u{0131}' // ı (dotless i, e.g. paypaı)
            | '\u{0237}' // ȷ (dotless j)
            | '\u{0251}' // ɑ (IPA alpha)
            | '\u{0261}' // ɡ (IPA script g)
            | '\u{0269}' // ɩ
            | '\u{026A}' // ɪ
            | '\u{0280}' // ʀ
            | '\u{028B}' // ʋ
            | '\u{029F}' // ʟ
            | '\u{0501}' // ԁ (Cyrillic Komi de)
            | '\u{1D00}'..='\u{1D2B}' // Phonetic Extensions small caps (ᴀ..ᴫ)
            | '\u{FF21}'..='\u{FF3A}' // Fullwidth A-Z
            | '\u{FF41}'..='\u{FF5A}' // Fullwidth a-z
    )
}

/// 按 DNS Label 逐级检测 Unicode 脚本混排与视觉同形字：
/// - 封堵“中文子域 + 拉丁/非拉丁混淆主域”绕过（例如 `登录.paypaı.com`）；
/// - 避免误伤正常欧洲（如 `münchen.de`、`café.fr`）与中日韩（`日本語.jp`、`한국.kr`、`中文.cn`）IDN 域名。
fn detect_mixed_script_homograph(host_ascii: &str) -> Option<(String, &'static str, bool)> {
    let (full_decoded, _) = idna::domain_to_unicode(host_ascii);

    for raw_label in host_ascii.split('.') {
        if raw_label.is_empty() {
            continue;
        }
        let is_puny = raw_label.to_ascii_lowercase().starts_with("xn--");
        let (label_dec, _) = idna::domain_to_unicode(raw_label);

        let mut has_ascii_latin = false;
        let mut has_latin_confusable = false;
        let mut has_cyrillic = false;
        let mut has_greek = false;
        let mut has_cjk = false;
        let mut has_other_script = false;

        for ch in label_dec.chars() {
            if !ch.is_alphabetic() {
                continue;
            }
            let code = ch as u32;
            if ch.is_ascii_alphabetic() {
                has_ascii_latin = true;
            } else if is_high_risk_latin_confusable(ch) {
                has_latin_confusable = true;
            } else if (0x00C0..=0x024F).contains(&code) {
                // 常规欧洲拉丁扩展变音字母（ä, ö, ü, é, ç, ñ 等）
            } else if (0x0400..=0x052F).contains(&code) {
                has_cyrillic = true;
            } else if (0x0370..=0x03FF).contains(&code) {
                has_greek = true;
            } else if (0x4E00..=0x9FFF).contains(&code)
                || (0x3400..=0x4DBF).contains(&code)
                || (0x3040..=0x30FF).contains(&code)
                || (0xAC00..=0xD7AF).contains(&code)
                || (0x1100..=0x11FF).contains(&code)
            {
                has_cjk = true;
            } else {
                has_other_script = true;
            }
        }

        // 1. 同一 Label 内 ASCII 拉丁字母与西里尔/希腊/高危拉丁同形字混排（经典 IDN 同形仿冒）
        if has_ascii_latin && (has_cyrillic || has_greek || has_latin_confusable) {
            return Some((
                full_decoded,
                "单个域名标签内出现拉丁字母与西里尔/希腊或高危形近 Unicode 混排（经典 IDN 同形异义字仿冒）",
                true,
            ));
        }

        // 2. Punycode 标签含西里尔/希腊或高危形近字符（覆盖全西里尔伪装如 `аррӏе.com`）
        if is_puny && (has_cyrillic || has_greek || has_latin_confusable) {
            return Some((
                full_decoded,
                "Punycode 标签包含西里尔/希腊或高危视觉同形字符",
                true,
            ));
        }

        // 3. 同一标签内混排非 CJK 的其他异构脚本（如拉丁 + 阿拉伯/希伯来/亚美尼亚）
        if has_ascii_latin && has_other_script && !has_cjk {
            return Some((
                full_decoded,
                "单个域名标签内存在跨文字脚本混排，需警惕视觉同形字欺骗",
                false,
            ));
        }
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

    // 3. 逐 Label IDN / Punycode 同形异义字检测
    if let Some((decoded, reason, high_risk)) = detect_mixed_script_homograph(&host) {
        evs.push(Evidence::new(
            Category::Lexical,
            if high_risk {
                Severity::High
            } else {
                Severity::Medium
            },
            if high_risk { 34 } else { 22 },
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

    // 9. 明文 HTTP 且包含认证敏感词（官方域明文登录降级亦给出低分提示而非静默跳过）
    if url.scheme() == "http" {
        let has_login = PHISH_PATH_TOKENS
            .iter()
            .any(|tok| path_and_query.contains(tok));
        if has_login {
            let (sev, score, detail) = if is_official_brand {
                (
                    Severity::Low,
                    8,
                    "链接使用明文 HTTP 指向官方登录路径，存在中间人降级劫持风险，建议强制改用 HTTPS。",
                )
            } else {
                (
                    Severity::Medium,
                    14,
                    "链接包含登录或校验语义，却使用明文 HTTP 传输，极易泄露凭据或属于简陋钓鱼页。",
                )
            };
            evs.push(Evidence::new(
                Category::Tls,
                sev,
                score,
                "认证/敏感页面未启用 HTTPS 加密",
                detail,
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
    fn catches_userinfo_punycode_and_han_subdomain_homograph_bypass() {
        let rules = BrandRules::builtin();
        let u1 = Url::parse("https://www.alipay.com@evil-phish.xyz/login").unwrap();
        let e1 = analyze_lexical(&u1, &rules, false);
        assert!(e1.iter().any(|e| e.title.contains("Userinfo")));

        let u2 = Url::parse("https://xn--pypal-4ve.com/login").unwrap();
        let e2 = analyze_lexical(&u2, &rules, false);
        assert!(e2.iter().any(|e| e.title.contains("Punycode")));

        // 中文子域 + 土耳其无点 ı 混排主域（`登录.paypaı.com`）绝不能被汉字豁免绕过！
        let u3 = Url::parse("https://登录.paypa\u{0131}.com/login").unwrap();
        let e3 = analyze_lexical(&u3, &rules, false);
        assert!(
            e3.iter()
                .any(|e| e.title.contains("同形异义字") && e.score >= 30),
            "han subdomain + dotless-i must be caught: {e3:?}"
        );
    }

    #[test]
    fn avoids_false_positives_on_legitimate_european_and_cjk_idn() {
        let rules = BrandRules::builtin();
        for legit in [
            "https://münchen.de/",
            "https://café.fr/menu",
            "https://日本語.jp/",
            "https://한국.kr/",
        ] {
            let u = Url::parse(legit).unwrap();
            let evs = analyze_lexical(&u, &rules, false);
            assert!(
                !evs.iter().any(|e| e.title.contains("同形异义字")),
                "legitimate IDN {legit} must not trigger homograph FP: {evs:?}"
            );
        }
    }
}
