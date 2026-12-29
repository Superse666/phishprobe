pub mod brand_zh;
pub mod feeds;
pub mod html_audit;
pub mod lexical;
pub mod perimeter;
pub mod rdap;
pub mod site_type;
pub mod tls_audit;

use crate::analyzers::brand_zh::BrandRules;
use crate::config::{ScanConfig, MAX_URL_LENGTH};
use crate::engine::ProbeEngine;
use crate::error::ProbeError;
use crate::models::ScanReport;
use url::Url;

/// 严格校验并标准化输入 URL（剥离 Windows UTF-8 BOM，检查长度上限、控制字符与合法语法）。
pub fn normalize_input_url(raw: &str) -> Result<Url, ProbeError> {
    let trimmed = raw.trim_start_matches('\u{FEFF}').trim();
    if trimmed.is_empty() {
        return Err(ProbeError::EmptyUrl);
    }
    if trimmed.len() > MAX_URL_LENGTH {
        return Err(ProbeError::UrlTooLong {
            actual: trimmed.len(),
            max: MAX_URL_LENGTH,
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ProbeError::ControlCharacters);
    }
    if trimmed.contains("://") || trimmed.starts_with("javascript:") || trimmed.starts_with("data:")
    {
        Ok(Url::parse(trimmed)?)
    } else {
        Ok(Url::parse(&format!("https://{trimmed}"))?)
    }
}

/// 便捷单次扫描入口；批量与常驻服务（如 Batch / Eval / MCP）请优先复用 `ProbeEngine`。
pub async fn scan_single_url(raw_url: &str, cfg: &ScanConfig, rules: &BrandRules) -> ScanReport {
    let engine = ProbeEngine::new(cfg.clone(), rules.clone());
    engine.scan_url(raw_url).await
}
