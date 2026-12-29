//! 零外部依赖多信号网站类型画像分类器（离线/在线双模生效）。
//!
//! 通过综合 4 层信号判断目标网站类型：
//! 1. 公共托管平台识别、官方品牌规则库与公共后缀先验（`.edu.cn` / `.gov.cn` / 短链 / 安装包直链）；
//! 2. 高确定性首段子域功能前缀（`pan.` / `mail.` / `docs.` / `pay.` 等优先细化大厂子业务）；
//! 3. 在线静态 HTML `<title>`、`<meta name="description/keywords/generator">`、`og:type` 与表单结构；
//! 4. 被动响应头与 HTML 静态技术栈指纹（零额外发包）。

use crate::analyzers::brand_zh::BrandRules;
use crate::models::{HtmlAudit, SiteProfile};
use crate::net::http_client::CapturedHeaders;
use scraper::{Html, Selector};
use std::collections::HashMap;
use std::sync::OnceLock;
use url::Url;

const DOWNLOAD_EXTS: &[&str] = &[
    ".exe", ".msi", ".apk", ".dmg", ".zip", ".rar", ".7z", ".tar.gz", ".iso", ".deb", ".rpm",
];

/// 首段子域高确定性业务前缀映射（权重 58 > 综合互联网平台 42，保证 pan.baidu.com 细分为云服务与网盘存储）
const PRIMARY_SUBDOMAIN_RULES: &[(&str, &str)] = &[
    ("pan", "云服务与网盘存储"),
    ("drive", "云服务与网盘存储"),
    ("yun", "云服务与网盘存储"),
    ("cloud", "云服务与网盘存储"),
    ("oss", "云服务与网盘存储"),
    ("cos", "云服务与网盘存储"),
    ("mail", "邮箱与办公协作"),
    ("webmail", "邮箱与办公协作"),
    ("oa", "邮箱与办公协作"),
    ("docs", "开发者与技术文档"),
    ("doc", "开发者与技术文档"),
    ("wiki", "开发者与技术文档"),
    ("dev", "开发者与技术文档"),
    ("api", "开发者与技术文档"),
    ("pay", "银行与金融支付"),
    ("wallet", "银行与金融支付"),
    ("bank", "银行与金融支付"),
    ("shop", "电商与快递物流"),
    ("mall", "电商与快递物流"),
    ("store", "电商与快递物流"),
    ("news", "新闻资讯与百科博客"),
    ("blog", "新闻资讯与百科博客"),
    ("baike", "新闻资讯与百科博客"),
    ("bbs", "社交、社区与娱乐"),
    ("forum", "社交、社区与娱乐"),
    ("video", "社交、社区与娱乐"),
    ("live", "社交、社区与娱乐"),
    ("music", "社交、社区与娱乐"),
    ("ai", "AI 工具与在线应用"),
    ("chat", "AI 工具与在线应用"),
    ("download", "软件下载与分发站"),
    ("mirrors", "软件下载与分发站"),
];

fn meta_desc_selector() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| {
        Selector::parse(
            "meta[name='description'], meta[name='Description'], meta[property='og:description']",
        )
        .expect("valid meta description selector")
    })
}

fn meta_keywords_selector() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| {
        Selector::parse("meta[name='keywords'], meta[name='Keywords']")
            .expect("valid meta keywords selector")
    })
}

fn meta_generator_selector() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| {
        Selector::parse("meta[name='generator'], meta[name='Generator']")
            .expect("valid meta generator selector")
    })
}

fn meta_og_type_selector() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("meta[property='og:type']").expect("valid og:type selector"))
}

fn map_brand_category_to_site_type(cat: &str) -> &'static str {
    match cat {
        "国内高校" => "高校与教育科研",
        "银行金融" | "支付金融" | "国际支付" => "银行与金融支付",
        "政务出行" | "政务金融" => "政务与公共服务",
        "电商物流" | "快递物流" => "电商与快递物流",
        "电商云服务" | "科技云服务" => "云服务与科技平台",
        "开发者平台" => "开发者与技术文档",
        "社交通讯" | "游戏平台" => "社交、社区与娱乐",
        "邮件服务" => "邮箱与办公协作",
        "运营商" => "通信运营商服务",
        "互联网平台" | "国际科技" => "综合互联网平台",
        _ => "综合互联网平台",
    }
}

struct CategoryRule {
    name: &'static str,
    host_hints: &'static [&'static str],
    text_keywords: &'static [&'static str],
}

const CATEGORY_RULES: &[CategoryRule] = &[
    CategoryRule {
        name: "高校与教育科研",
        host_hints: &[
            "edu", "campus", "jwxt", "jwgl", "lib", "xuegong", "mooc", "academy",
        ],
        text_keywords: &[
            "大学",
            "学院",
            "教务",
            "研究生",
            "本科生",
            "校园网",
            "统一身份认证",
            "招生",
            "学术",
            "课程",
            "university",
            "college",
            "academic",
            "campus",
            "education",
        ],
    },
    CategoryRule {
        name: "政务与公共服务",
        host_hints: &["gov", "tax", "12306", "zwfw", "court", "police"],
        text_keywords: &[
            "人民政府",
            "政务服务",
            "税务",
            "社保",
            "医保",
            "公积金",
            "铁路12306",
            "办事大厅",
            "政府网",
            "行政许可",
            "government",
            "ministry",
        ],
    },
    CategoryRule {
        name: "银行与金融支付",
        host_hints: &[
            "bank", "pay", "wallet", "finance", "fund", "stock", "trade", "alipay", "paypal",
        ],
        text_keywords: &[
            "银行",
            "网银",
            "支付",
            "理财",
            "基金",
            "证券",
            "金融",
            "信用卡",
            "转账",
            "收银台",
            "banking",
            "payment",
            "checkout",
            "wallet",
            "finance",
            "crypto",
            "exchange",
        ],
    },
    CategoryRule {
        name: "开发者与技术文档",
        host_hints: &[
            "docs", "doc", "dev", "api", "git", "github", "gitlab", "crates", "npm", "pypi", "wiki",
        ],
        text_keywords: &[
            "文档",
            "开发者",
            "开源",
            "代码仓库",
            "接口文档",
            "编程",
            "sdk",
            "api reference",
            "documentation",
            "repository",
            "open source",
            "developer",
            "rust",
            "github",
            "changelog",
        ],
    },
    CategoryRule {
        name: "AI 工具与在线应用",
        host_hints: &[
            "ai", "chat", "gpt", "llm", "copilot", "studio", "app", "tool",
        ],
        text_keywords: &[
            "大模型",
            "人工智能",
            "智能助手",
            "工作台",
            "在线工具",
            "生成式",
            "ai 助手",
            "artificial intelligence",
            "copilot",
            "workspace",
            "dashboard",
            "saas",
        ],
    },
    CategoryRule {
        name: "电商与快递物流",
        host_hints: &[
            "shop",
            "store",
            "mall",
            "buy",
            "cart",
            "express",
            "parcel",
            "ems",
            "sf-express",
        ],
        text_keywords: &[
            "商城",
            "购物",
            "购物车",
            "下单",
            "商品",
            "旗舰店",
            "快递",
            "物流查询",
            "运单",
            "ecommerce",
            "shopping",
            "checkout",
            "store",
            "delivery",
            "shipping",
        ],
    },
    CategoryRule {
        name: "云服务与网盘存储",
        host_hints: &[
            "cloud", "pan", "drive", "oss", "cos", "s3", "cdn", "console", "vps",
        ],
        text_keywords: &[
            "云服务器",
            "云计算",
            "对象存储",
            "控制台",
            "网盘",
            "云盘",
            "云存储",
            "域名解析",
            "cloud computing",
            "cloud storage",
            "object storage",
            "hosting",
            "serverless",
        ],
    },
    CategoryRule {
        name: "邮箱与办公协作",
        host_hints: &[
            "mail", "webmail", "oa", "feishu", "dingtalk", "meeting", "work",
        ],
        text_keywords: &[
            "邮箱",
            "邮件",
            "收件箱",
            "办公协作",
            "企业微信",
            "飞书",
            "钉钉",
            "审批系统",
            "webmail",
            "inbox",
            "email",
            "collaboration",
            "office",
        ],
    },
    CategoryRule {
        name: "社交、社区与娱乐",
        host_hints: &[
            "bbs",
            "forum",
            "community",
            "video",
            "tv",
            "live",
            "music",
            "game",
            "steam",
        ],
        text_keywords: &[
            "社区",
            "论坛",
            "贴吧",
            "微博",
            "短视频",
            "直播",
            "影视",
            "番剧",
            "音乐",
            "游戏",
            "community",
            "forum",
            "discussion",
            "social",
            "streaming",
            "video",
            "gaming",
        ],
    },
    CategoryRule {
        name: "新闻资讯与百科博客",
        host_hints: &["news", "blog", "baike", "zhihu", "media", "press", "post"],
        text_keywords: &[
            "新闻",
            "资讯",
            "日报",
            "快讯",
            "头条",
            "博客",
            "专栏",
            "百科",
            "文章",
            "news",
            "breaking",
            "blog",
            "journal",
            "magazine",
            "encyclopedia",
            "article",
        ],
    },
    CategoryRule {
        name: "搜索引擎与导航门户",
        host_hints: &[
            "search",
            "so",
            "hao123",
            "baidu",
            "bing",
            "google",
            "duckduckgo",
        ],
        text_keywords: &[
            "搜索",
            "百度一下",
            "网址导航",
            "全网搜索",
            "search engine",
            "web search",
        ],
    },
    CategoryRule {
        name: "软件下载与分发站",
        host_hints: &[
            "download", "dl", "mirror", "mirrors", "release", "cdn-dl", "soft",
        ],
        text_keywords: &[
            "软件下载",
            "安装包",
            "客户端下载",
            "官方下载",
            "镜像站",
            "版本发布",
            "download",
            "installer",
            "mirror",
            "releases",
        ],
    },
];

fn extract_meta_content(doc: &Html, selector: &Selector) -> Option<String> {
    doc.select(selector)
        .next()
        .and_then(|el| el.value().attr("content"))
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
}

fn detect_tech_stack(
    headers: Option<&CapturedHeaders>,
    body: Option<&str>,
    generator: Option<&str>,
) -> Option<String> {
    let mut stack: Vec<String> = Vec::new();

    if let Some(g) = generator {
        let short: String = g.chars().take(48).collect();
        stack.push(short);
    }

    if let Some(body_str) = body {
        let lower = body_str.to_ascii_lowercase();
        for (needle, label) in [
            ("/_next/static", "Next.js"),
            ("__nuxt", "Nuxt / Vue"),
            ("wp-content/", "WordPress"),
            ("cdn.shopify.com", "Shopify"),
            ("gitbook", "GitBook"),
            ("docusaurus", "Docusaurus"),
            ("vitepress", "VitePress"),
            ("vue.runtime", "Vue"),
            ("react-root", "React"),
            ("authserver/login", "高校统一身份认证 (CAS)"),
        ] {
            if lower.contains(needle) && !stack.iter().any(|s| s.eq_ignore_ascii_case(label)) {
                stack.push(label.to_string());
                if stack.len() >= 3 {
                    break;
                }
            }
        }
    }

    if let Some(hdrs) = headers {
        if let Some(ref srv) = hdrs.server {
            let short = srv.split_whitespace().next().unwrap_or(srv);
            if !short.is_empty() && !stack.iter().any(|s| s.eq_ignore_ascii_case(short)) {
                stack.push(short.chars().take(32).collect());
            }
        }
        if let Some(ref powered) = hdrs.x_powered_by {
            if !stack.iter().any(|s| s.eq_ignore_ascii_case(powered)) {
                stack.push(powered.chars().take(32).collect());
            }
        }
    }

    if stack.is_empty() {
        None
    } else {
        stack.truncate(3);
        Some(stack.join(" · "))
    }
}

/// 综合 URL、品牌规则、HTML 与响应头对目标站点进行多信号类型画像分类。
pub fn classify_site(
    final_url: &Url,
    rules: &BrandRules,
    html_audit: Option<&HtmlAudit>,
    body_text: Option<&str>,
    headers: Option<&CapturedHeaders>,
) -> SiteProfile {
    let host = final_url
        .host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let path_lower = final_url.path().to_ascii_lowercase();

    let mut scores: HashMap<&'static str, u16> = HashMap::new();
    let mut signals: Vec<String> = Vec::new();
    let mut sub_tags: Vec<String> = Vec::new();

    // 1. 强先验：公共托管平台 / 短链接 / 可执行下载直链 / 官方后缀 / 官方品牌库
    let hosting_plat = rules.matched_hosting_platform(&host);
    if let Some(plat) = hosting_plat {
        *scores.entry("公共云托管 / 静态页面").or_insert(0) += 65;
        signals.push(format!(
            "托管于公共云/静态平台 `{plat}`（非品牌排他官网，内容由租户控制）"
        ));
        sub_tags.push(format!("托管平台: {plat}"));
    }

    if rules.is_shortener(&host) {
        *scores.entry("短链接跳转服务").or_insert(0) += 90;
        signals.push(format!("域名 `{host}` 属于已知短链接服务"));
    }

    if DOWNLOAD_EXTS.iter().any(|ext| path_lower.ends_with(ext)) {
        *scores.entry("软件下载与分发站").or_insert(0) += 85;
        signals.push("URL 路径直接指向下载文件/安装包".to_string());
    }

    if rules.is_official_campus_domain(&host) || host.ends_with(".edu") {
        *scores.entry("高校与教育科研").or_insert(0) += 85;
        signals.push("域名属于官方教育科研后缀 (.edu.cn / .ac.cn / .edu)".to_string());
    } else if host.ends_with(".gov.cn") || host.ends_with(".gov") {
        *scores.entry("政务与公共服务").or_insert(0) += 85;
        signals.push("域名属于官方政务后缀 (.gov.cn / .gov)".to_string());
    } else if host.ends_with(".org") || host.ends_with(".org.cn") {
        sub_tags.push("非营利/开源组织域".to_string());
    }

    if let Some(brand) = rules.match_official_brand(&host) {
        let mapped = map_brand_category_to_site_type(&brand.category);
        let weight = if mapped == "综合互联网平台" {
            42
        } else {
            80
        };
        *scores.entry(mapped).or_insert(0) += weight;
        signals.push(format!(
            "匹配官方品牌库：{} ({})",
            brand.name, brand.category
        ));
        sub_tags.push(format!("官方品牌: {}", brand.name));
    }

    // 2. 高确定性首段子域业务细分（非托管平台时用于细分 pan.baidu.com / mail.qq.com 等）
    let first_label = host.split('.').next().unwrap_or_default();
    if hosting_plat.is_none() {
        if let Some(&(_, cat_name)) = PRIMARY_SUBDOMAIN_RULES
            .iter()
            .find(|&&(prefix, _)| prefix == first_label)
        {
            *scores.entry(cat_name).or_insert(0) += 58;
            signals.push(format!("首段业务子域 `{first_label}.*` -> {cat_name}"));
        }
    }

    // 2b. 其余主机段词元先验（托管平台时仅看租户前缀，不把 github.io 本身算作 GitHub 开发文档）
    let scan_host = match hosting_plat {
        Some(plat) => host
            .strip_suffix(plat)
            .unwrap_or(&host)
            .trim_end_matches('.'),
        None => host.as_str(),
    };
    let host_tokens: Vec<&str> = scan_host
        .split(['.', '-', '_'])
        .filter(|s| !s.is_empty())
        .collect();
    for rule in CATEGORY_RULES {
        for &hint in rule.host_hints {
            if host_tokens.contains(&hint) {
                *scores.entry(rule.name).or_insert(0) += 24;
                if signals.len() < 5 {
                    signals.push(format!("主机名特征命中 `{hint}` -> {}", rule.name));
                }
                break;
            }
        }
    }

    // 3. 在线 HTML 语义（title / meta description / keywords / og:type / generator）
    let mut description = None;
    let mut generator = None;
    let mut has_cjk = false;

    if let Some(body) = body_text {
        let doc = Html::parse_document(body);
        description = extract_meta_content(&doc, meta_desc_selector()).map(|d| {
            let trimmed: String = d.chars().take(120).collect();
            if d.chars().count() > 120 {
                format!("{trimmed}...")
            } else {
                trimmed
            }
        });
        let keywords = extract_meta_content(&doc, meta_keywords_selector()).unwrap_or_default();
        generator = extract_meta_content(&doc, meta_generator_selector());
        let og_type = extract_meta_content(&doc, meta_og_type_selector()).unwrap_or_default();

        if !og_type.is_empty() {
            let og_l = og_type.to_ascii_lowercase();
            if og_l.contains("article") {
                *scores.entry("新闻资讯与百科博客").or_insert(0) += 20;
            } else if og_l.contains("product") {
                *scores.entry("电商与快递物流").or_insert(0) += 25;
            } else if og_l.contains("video") {
                *scores.entry("社交、社区与娱乐").or_insert(0) += 25;
            }
        }

        let title = html_audit
            .and_then(|h| h.title.as_deref())
            .unwrap_or_default();

        let semantic_blob = format!(
            "{} {} {} {}",
            title,
            description.as_deref().unwrap_or_default(),
            keywords,
            path_lower
        );
        has_cjk = semantic_blob
            .chars()
            .any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c));

        let blob_lower = semantic_blob.to_ascii_lowercase();
        let title_lower = title.to_ascii_lowercase();

        for rule in CATEGORY_RULES {
            let mut matched_kw: Vec<&str> = Vec::new();
            for &kw in rule.text_keywords {
                let kw_l = kw.to_ascii_lowercase();
                if title_lower.contains(&kw_l) {
                    *scores.entry(rule.name).or_insert(0) += 22;
                    matched_kw.push(kw);
                } else if blob_lower.contains(&kw_l) {
                    *scores.entry(rule.name).or_insert(0) += 12;
                    matched_kw.push(kw);
                }
            }
            if !matched_kw.is_empty() && signals.len() < 6 {
                matched_kw.truncate(3);
                signals.push(format!(
                    "页面语义命中「{}」-> {}",
                    matched_kw.join("、"),
                    rule.name
                ));
            }
        }
    }

    // 4. 登录页 / 凭据表单功能标签识别
    let has_pwd = html_audit.is_some_and(|h| h.has_password_input);
    let login_url_hint = path_lower.contains("login")
        || path_lower.contains("signin")
        || path_lower.contains("authserver")
        || path_lower.contains("/cas/")
        || path_lower.contains("sso");

    if has_pwd {
        sub_tags.push("含账号密码登录表单".to_string());
    } else if login_url_hint {
        sub_tags.push("登录/认证入口路径".to_string());
    }
    if has_cjk {
        sub_tags.push("中文站点".to_string());
    }
    if final_url.scheme() == "https" {
        sub_tags.push("HTTPS".to_string());
    }

    let tech_stack = detect_tech_stack(headers, body_text, generator.as_deref());

    // 5. 选出主类型与可解释置信度
    let best = scores
        .into_iter()
        .max_by(|(name_a, score_a), (name_b, score_b)| {
            score_a.cmp(score_b).then_with(|| name_b.cmp(name_a))
        });

    let (primary_type, confidence) = match best {
        Some((name, sc)) if sc >= 20 => {
            let conf = (45 + (sc.min(100) / 2)).min(96) as u8;
            (name.to_string(), conf)
        }
        _ => {
            if has_pwd || login_url_hint {
                signals.push("页面或路径呈现明显登录认证特征".to_string());
                ("登录认证入口".to_string(), 68)
            } else if body_text.is_some() {
                signals.push(
                    "已完成静态页面解析，未命中垂直行业强关键词，归类为常规信息/企业站点"
                        .to_string(),
                );
                ("综合信息 / 企业官网".to_string(), 55)
            } else {
                signals.push(
                    "离线零发包模式下仅凭域名特征，建议开启在线模式读取页面元信息提升精度"
                        .to_string(),
                );
                ("未知类型（待在线识别）".to_string(), 30)
            }
        }
    };

    SiteProfile {
        primary_type,
        sub_tags,
        confidence,
        signals,
        description,
        tech_stack,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_university_portal_docs_and_subdomains_accurately() {
        let rules = BrandRules::builtin();

        let u1 = Url::parse("https://ids.ncepu.edu.cn/authserver/login").unwrap();
        let p1 = classify_site(&u1, &rules, None, None, None);
        assert_eq!(p1.primary_type, "高校与教育科研");
        assert!(p1.confidence >= 80);

        // 大厂子业务精准细分：pan.baidu.com 必须识别为云服务与网盘存储，而非泛化综合互联网平台
        let u_pan = Url::parse("https://pan.baidu.com/s/12345").unwrap();
        let p_pan = classify_site(&u_pan, &rules, None, None, None);
        assert_eq!(p_pan.primary_type, "云服务与网盘存储");

        // 公共托管平台不能被识别为 GitHub 官方开发者平台
        let u_ghio = Url::parse("https://alipay-login-verify.github.io/login").unwrap();
        let p_ghio = classify_site(&u_ghio, &rules, None, None, None);
        assert_eq!(p_ghio.primary_type, "公共云托管 / 静态页面");
        assert!(!p_ghio.sub_tags.iter().any(|t| t.contains("官方品牌")));

        let u2 = Url::parse("https://docs.rs/tokio/latest/tokio/").unwrap();
        let html2 = r#"<html><head><title>tokio - Rust Documentation</title><meta name="description" content="An event-driven async runtime API reference"><meta name="generator" content="rustdoc"></head><body></body></html>"#;
        let h2 = HtmlAudit {
            fetched: true,
            content_type: Some("text/html".into()),
            title: Some("tokio - Rust Documentation".into()),
            body_bytes: html2.len(),
            has_password_input: false,
            cross_domain_form_actions: vec![],
            hidden_iframes: 0,
            suspicious_download: None,
            obfuscated_js_hits: vec![],
            claimed_brands: vec![],
        };
        let p2 = classify_site(&u2, &rules, Some(&h2), Some(html2), None);
        assert_eq!(p2.primary_type, "开发者与技术文档");
        assert!(p2
            .tech_stack
            .as_deref()
            .is_some_and(|s| s.contains("rustdoc")));
        assert!(p2.description.is_some());
    }

    #[test]
    fn classifies_ecommerce_and_download_links() {
        let rules = BrandRules::builtin();

        let u1 = Url::parse("https://example-mall.com/item/123").unwrap();
        let html1 = r#"<html><head><title>官方旗舰店 - 在线购物商城</title><meta property="og:type" content="product"></head></html>"#;
        let h1 = HtmlAudit {
            fetched: true,
            content_type: Some("text/html".into()),
            title: Some("官方旗舰店 - 在线购物商城".into()),
            body_bytes: html1.len(),
            has_password_input: false,
            cross_domain_form_actions: vec![],
            hidden_iframes: 0,
            suspicious_download: None,
            obfuscated_js_hits: vec![],
            claimed_brands: vec![],
        };
        let p1 = classify_site(&u1, &rules, Some(&h1), Some(html1), None);
        assert_eq!(p1.primary_type, "电商与快递物流");

        let u2 = Url::parse("https://cdn.example.net/releases/app-setup.exe").unwrap();
        let p2 = classify_site(&u2, &rules, None, None, None);
        assert_eq!(p2.primary_type, "软件下载与分发站");
    }
}
