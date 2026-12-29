//! phishprobe Android JNI 原生桥接库。
//!
//! 在 Android 进程内直接启动 phishprobe 的本地回环 HTTP 工作台（`127.0.0.1:0`），
//! 避免子进程执行二进制触发 Android 10+ W^X / SELinux `execute_no_trans` 限制，
//! 且全程基于纯 Rust `rustls` + `webpki-roots`，零 OpenSSL 依赖。

pub mod jni_bridge;
pub mod server;

pub use server::{
    current_base_url, engine_version, is_server_running, reissue_bootstrap_url,
    set_pending_shared_url, shutdown_server, start_or_reuse_server, take_pending_shared_url,
    ServerLaunchInfo,
};
