use crate::models::{Category, Evidence, Verdict};
use std::collections::{BTreeMap, HashMap};

/// 对所有证据执行按 `(category, title)` 去重合并、按风险权重降序排序、分配连续编号 EV-01..EV-N，
/// 并应用单维封顶模型计算分类得分与最终定级。
pub fn aggregate_evidences(
    evidences: Vec<Evidence>,
    ssrf_blocked: bool,
) -> (Vec<Evidence>, BTreeMap<String, u8>, u8, Verdict) {
    // 1. 去重：若同一维度出现同标题证据（例如起终点重复命中同一品牌），保留更高分值并同步 detail 与合并 artifact
    let mut deduped: HashMap<(Category, String), Evidence> =
        HashMap::with_capacity(evidences.len());
    for ev in evidences {
        let key = (ev.category, ev.title.clone());
        match deduped.get_mut(&key) {
            Some(existing) => {
                if ev.score > existing.score
                    || (ev.score == existing.score && ev.severity > existing.severity)
                {
                    existing.score = ev.score;
                    existing.severity = ev.severity;
                    existing.detail = ev.detail;
                }
                if let Some(new_art) = ev.artifact {
                    match &mut existing.artifact {
                        Some(old_art) if !old_art.contains(&new_art) => {
                            old_art.push_str(" | ");
                            old_art.push_str(&new_art);
                        }
                        None => existing.artifact = Some(new_art),
                        _ => {}
                    }
                }
            }
            None => {
                deduped.insert(key, ev);
            }
        }
    }

    let mut merged: Vec<Evidence> = deduped.into_values().collect();

    // 2. 按分数、严重度降序，同分按维度与标题稳定排序
    merged.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.title.cmp(&b.title))
    });

    // 3. 初始化分类分值表，并按单维封顶累加
    let mut cat_scores: BTreeMap<String, u8> = BTreeMap::new();
    for cat in [
        Category::Ssrf,
        Category::Lexical,
        Category::BrandImpersonation,
        Category::Redirect,
        Category::Tls,
        Category::Rdap,
        Category::HtmlContent,
        Category::ThreatFeed,
        Category::Perimeter,
    ] {
        cat_scores.insert(cat.key().to_string(), 0);
    }

    for (idx, ev) in merged.iter_mut().enumerate() {
        ev.id = format!("EV-{:02}", idx + 1);
        let entry = cat_scores.entry(ev.category.key().to_string()).or_insert(0);
        *entry = entry.saturating_add(ev.score).min(ev.category.score_cap());
    }

    if ssrf_blocked {
        return (merged, cat_scores, 100, Verdict::Blocked);
    }

    // 总分为各维度封顶分之和再封顶 100
    let total: u16 = cat_scores.values().map(|&v| u16::from(v)).sum();
    let risk_score = total.min(100) as u8;
    let verdict = match risk_score {
        0..=19 => Verdict::Safe,
        20..=44 => Verdict::Suspicious,
        45..=74 => Verdict::High,
        _ => Verdict::Critical,
    };

    (merged, cat_scores, risk_score, verdict)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Severity;

    #[test]
    fn deduplicates_same_category_and_title_and_syncs_higher_score_detail() {
        let evs = vec![
            Evidence::new(
                Category::BrandImpersonation,
                Severity::Medium,
                22,
                "疑似冒充支付宝",
                "低分弱信号详情",
                Some("start.top".into()),
            ),
            Evidence::new(
                Category::BrandImpersonation,
                Severity::High,
                38,
                "疑似冒充支付宝",
                "高分主信号详情",
                Some("end.top".into()),
            ),
        ];
        let (merged, cats, score, verdict) = aggregate_evidences(evs, false);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].id, "EV-01");
        assert_eq!(merged[0].detail, "高分主信号详情");
        assert_eq!(score, 38);
        assert_eq!(cats[Category::BrandImpersonation.key()], 38);
        assert_eq!(verdict, Verdict::Suspicious);
        assert!(merged[0]
            .artifact
            .as_deref()
            .is_some_and(|a| a.contains("start.top") && a.contains("end.top")));
    }

    #[test]
    fn enforces_per_category_score_cap() {
        let evs = vec![
            Evidence::new(Category::Redirect, Severity::Medium, 20, "跳转1", "d", None),
            Evidence::new(Category::Redirect, Severity::Medium, 25, "跳转2", "d", None),
        ];
        let (_, cats, score, _) = aggregate_evidences(evs, false);
        assert_eq!(
            cats[Category::Redirect.key()],
            Category::Redirect.score_cap()
        );
        assert_eq!(score, Category::Redirect.score_cap());
    }
}
