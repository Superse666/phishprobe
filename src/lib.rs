pub mod analyzers;
pub mod config;
pub mod engine;
pub mod error;
pub mod eval;
pub mod mcp;
pub mod models;
pub mod net;
pub mod report;
pub mod scoring;
pub mod web;

pub use config::{default_cache_dir, default_report_dir, detect_system_proxy, ScanConfig};
pub use engine::ProbeEngine;
pub use error::ProbeError;

/// 幂等安装进程级 `rustls` `ring` CryptoProvider。
/// 防止下游 Workspace（如 Android JNI / 桌面端）引入多 TLS 后端特性时在运行期 panic。
pub fn install_crypto_provider() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}
