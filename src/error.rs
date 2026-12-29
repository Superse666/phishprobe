use crate::net::ssrf::SsrfError;
use thiserror::Error;

/// phishprobe 统一库级强类型错误，避免在库边界传递裸 String。
#[derive(Debug, Error)]
pub enum ProbeError {
    #[error("输入 URL 不能为空")]
    EmptyUrl,
    #[error("输入 URL 超过最大允许长度 ({max} 字节，实际 {actual} 字节)")]
    UrlTooLong { actual: usize, max: usize },
    #[error("输入 URL 包含非法控制字符")]
    ControlCharacters,
    #[error("URL 语法无效: {0}")]
    InvalidUrl(#[from] url::ParseError),
    #[error("命中抗 SSRF / 协议安全策略: {0}")]
    Ssrf(#[from] SsrfError),
    #[error("规则库读取或解析失败: {0}")]
    RulesLoad(String),
    #[error("情报库更新失败: {0}")]
    FeedUpdate(String),
    #[error("文件系统操作失败: {0}")]
    Io(#[from] std::io::Error),
}
