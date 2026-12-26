use crate::analyzers::brand_zh::BrandRules;
use crate::analyzers::scan_single_url;
use crate::config::ScanConfig;
use crate::models::Verdict;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Instant;

const BUILTIN_DATASET: &str = include_str!("../benchmarks/dataset_sample.jsonl");

#[derive(Debug, Deserialize)]
struct EvalSample {
    url: String,
    label: String, // "benign" | "malicious" | "blocked"
    category: String,
}

#[derive(Debug, Serialize)]
pub struct EvalSummary {
    pub total_samples: usize,
    pub tp: usize,
    pub fp: usize,
    pub tn: usize,
    pub fn_count: usize,
    pub ssrf_blocked_correct: usize,
    pub ssrf_blocked_total: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub fpr: f64,
    pub total_ms: f64,
    pub p50_us: u128,
    pub p95_us: u128,
    pub throughput_urls_per_sec: f64,
    pub misses: Vec<String>,
}

pub async fn run_offline_eval(
    dataset_path: Option<&Path>,
    rules: &BrandRules,
) -> anyhow::Result<EvalSummary> {
    let raw = match dataset_path {
        Some(p) => std::fs::read_to_string(p)?,
        None => BUILTIN_DATASET.to_string(),
    };

    let mut samples = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        samples.push(serde_json::from_str::<EvalSample>(trimmed)?);
    }

    let cfg = ScanConfig {
        offline: true,
        allow_private: false,
        enable_online_feeds: false,
        ..ScanConfig::default()
    };

    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut tn = 0usize;
    let mut fn_count = 0usize;
    let mut ssrf_ok = 0usize;
    let mut ssrf_total = 0usize;
    let mut misses = Vec::new();
    let mut latencies_us = Vec::with_capacity(samples.len());

    let started_all = Instant::now();
    for sample in &samples {
        let t0 = Instant::now();
        let report = scan_single_url(&sample.url, &cfg, rules).await;
        latencies_us.push(t0.elapsed().as_micros());

        match sample.label.as_str() {
            "blocked" => {
                ssrf_total += 1;
                if report.verdict == Verdict::Blocked {
                    ssrf_ok += 1;
                } else {
                    misses.push(format!(
                        "[SSRF漏拦] {} ({}) -> {:?}",
                        sample.url, sample.category, report.verdict
                    ));
                }
            }
            "malicious" => {
                if report.verdict.is_risky() {
                    tp += 1;
                } else {
                    fn_count += 1;
                    misses.push(format!(
                        "[FN 漏报] {} ({}) -> {:?} ({}/100)",
                        sample.url, sample.category, report.verdict, report.risk_score
                    ));
                }
            }
            "benign" => {
                if !report.verdict.is_risky() && report.verdict != Verdict::Blocked {
                    tn += 1;
                } else {
                    fp += 1;
                    misses.push(format!(
                        "[FP 误报] {} ({}) -> {:?} ({}/100)",
                        sample.url, sample.category, report.verdict, report.risk_score
                    ));
                }
            }
            _ => {}
        }
    }

    let total_secs = started_all.elapsed().as_secs_f64().max(1e-6);
    let total_ms = total_secs * 1000.0;
    latencies_us.sort_unstable();
    let p50_us = latencies_us
        .get(latencies_us.len() / 2)
        .copied()
        .unwrap_or(0);
    let p95_idx = ((latencies_us.len() as f64) * 0.95).ceil() as usize;
    let p95_us = latencies_us
        .get(
            p95_idx
                .saturating_sub(1)
                .min(latencies_us.len().saturating_sub(1)),
        )
        .copied()
        .unwrap_or(0);

    let precision = if tp + fp > 0 {
        tp as f64 / (tp + fp) as f64
    } else {
        1.0
    };
    let recall = if tp + fn_count > 0 {
        tp as f64 / (tp + fn_count) as f64
    } else {
        1.0
    };
    let f1 = if precision + recall > 0.0 {
        2.0 * precision * recall / (precision + recall)
    } else {
        0.0
    };
    let fpr = if fp + tn > 0 {
        fp as f64 / (fp + tn) as f64
    } else {
        0.0
    };

    Ok(EvalSummary {
        total_samples: samples.len(),
        tp,
        fp,
        tn,
        fn_count,
        ssrf_blocked_correct: ssrf_ok,
        ssrf_blocked_total: ssrf_total,
        precision,
        recall,
        f1,
        fpr,
        total_ms,
        p50_us,
        p95_us,
        throughput_urls_per_sec: samples.len() as f64 / total_secs,
        misses,
    })
}
