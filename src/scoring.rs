use crate::models::{Category, Evidence, Verdict};
use std::collections::BTreeMap;

/// 对所有证据按风险权重降序排序、分配连续编号 EV-01..EV-N，并计算分类得分与最终定级。
pub fn aggregate_evidences(
    mut evidences: Vec<Evidence>,
    ssrf_blocked: bool,
) -> (Vec<Evidence>, BTreeMap<String, u8>, u8, Verdict) {
    // 按严重度与分数降序排列，重要证据排最前
    evidences.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.title.cmp(&b.title))
    });

    let mut cat_scores: BTreeMap<String, u8> = BTreeMap::new();
    for key in [
        Category::Ssrf.key(),
        Category::Lexical.key(),
        Category::BrandImpersonation.key(),
        Category::Redirect.key(),
        Category::Tls.key(),
        Category::Rdap.key(),
        Category::HtmlContent.key(),
        Category::ThreatFeed.key(),
    ] {
        cat_scores.insert(key.to_string(), 0);
    }

    let mut total: u16 = 0;
    for (idx, ev) in evidences.iter_mut().enumerate() {
        ev.id = format!("EV-{:02}", idx + 1);
        total = total.saturating_add(u16::from(ev.score));
        let entry = cat_scores.entry(ev.category.key().to_string()).or_insert(0);
        *entry = entry.saturating_add(ev.score).min(100);
    }

    if ssrf_blocked {
        return (evidences, cat_scores, 100, Verdict::Blocked);
    }

    let risk_score = total.min(100) as u8;
    let verdict = match risk_score {
        0..=19 => Verdict::Safe,
        20..=44 => Verdict::Suspicious,
        45..=74 => Verdict::High,
        _ => Verdict::Critical,
    };

    (evidences, cat_scores, risk_score, verdict)
}
