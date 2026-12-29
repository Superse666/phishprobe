//! Android JNI 导出边界层。
//!
//! 严格遵循 FFI 安全约束：
//! - 所有 `extern "system"` 入口外层均使用 `std::panic::catch_unwind` 兜底，严禁 Rust panic 跨 FFI 边界触发 UB；
//! - 任何错误通过 `JNIEnv::throw_new("java/lang/RuntimeException", ...)` 抛回 JVM 侧清晰处理；
//! - 所有字符串提取与空指针校验显式处理，不依赖隐式 unwrap。

use crate::server::{
    current_base_url, engine_version, is_server_running, reissue_bootstrap_url,
    set_pending_shared_url, shutdown_server, start_or_reuse_server, take_pending_shared_url,
};
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};

fn read_required_string(env: &mut JNIEnv, input: &JString, name: &str) -> Result<String, String> {
    if input.is_null() {
        return Err(format!("JNI 参数 {name} 不能为 null"));
    }
    env.get_string(input)
        .map(Into::into)
        .map_err(|e| format!("读取 JNI 字符串 {name} 失败: {e}"))
}

fn read_optional_string(env: &mut JNIEnv, input: &JString) -> Result<Option<String>, String> {
    if input.is_null() {
        return Ok(None);
    }
    let s: String = env
        .get_string(input)
        .map(Into::into)
        .map_err(|e| format!("读取可选 JNI 字符串失败: {e}"))?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

fn to_jstring(env: &mut JNIEnv, value: &str) -> jstring {
    match env.new_string(value) {
        Ok(s) => s.into_raw(),
        Err(e) => {
            log::error!("Failed to allocate Java string: {e}");
            let _ = env.throw_new(
                "java/lang/RuntimeException",
                format!("分配 Java 字符串失败: {e}"),
            );
            std::ptr::null_mut()
        }
    }
}

fn throw_runtime_error(env: &mut JNIEnv, msg: &str) {
    log::error!("JNI error: {msg}");
    if !env.exception_check().unwrap_or(false) {
        let _ = env.throw_new("java/lang/RuntimeException", msg);
    }
}

fn extract_panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        format!("Native panic: {s}")
    } else if let Some(s) = payload.downcast_ref::<String>() {
        format!("Native panic: {s}")
    } else {
        "Native panic: unknown payload".to_string()
    }
}

/// 启动（或复用）phishprobe 本地服务，直接返回可用 URL（首次为 `http://127.0.0.1:<port>/?auth=<code>`）。
///
/// Kotlin 签名：`external fun nativeStartServer(cacheDir: String, reportDir: String): String`
#[no_mangle]
pub extern "system" fn Java_com_phishprobe_android_NativeBridge_nativeStartServer(
    mut env: JNIEnv,
    _class: JClass,
    cache_dir: JString,
    report_dir: JString,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let cache = read_required_string(&mut env, &cache_dir, "cacheDir")?;
        let reports = read_required_string(&mut env, &report_dir, "reportDir")?;
        start_or_reuse_server(&cache, &reports, None, None, false).map(|info| info.url)
    }));

    match result {
        Ok(Ok(url)) => to_jstring(&mut env, &url),
        Ok(Err(msg)) => {
            throw_runtime_error(&mut env, &msg);
            std::ptr::null_mut()
        }
        Err(panic_payload) => {
            let msg = extract_panic_message(panic_payload);
            throw_runtime_error(&mut env, &msg);
            std::ptr::null_mut()
        }
    }
}

/// 启动（或按需强制重启）phishprobe 本地服务，支持传入系统代理与初始分享 URL，返回 JSON 快照：
/// `{"url":"...","base_url":"http://127.0.0.1:<port>","port":12345,"reused":false}`。
///
/// Kotlin 签名：
/// `external fun nativeStartServerEx(cacheDir: String, reportDir: String, proxyUrl: String?, initialUrl: String?, forceRestart: Boolean): String`
#[no_mangle]
pub extern "system" fn Java_com_phishprobe_android_NativeBridge_nativeStartServerEx(
    mut env: JNIEnv,
    _class: JClass,
    cache_dir: JString,
    report_dir: JString,
    proxy_url: JString,
    initial_url: JString,
    force_restart: jboolean,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let cache = read_required_string(&mut env, &cache_dir, "cacheDir")?;
        let reports = read_required_string(&mut env, &report_dir, "reportDir")?;
        let proxy = read_optional_string(&mut env, &proxy_url)?;
        let init_url = read_optional_string(&mut env, &initial_url)?;
        let restart = force_restart == JNI_TRUE;

        let info = start_or_reuse_server(
            &cache,
            &reports,
            proxy.as_deref(),
            init_url.as_deref(),
            restart,
        )?;
        serde_json::to_string(&info).map_err(|e| format!("序列化服务启动信息失败: {e}"))
    }));

    match result {
        Ok(Ok(json)) => to_jstring(&mut env, &json),
        Ok(Err(msg)) => {
            throw_runtime_error(&mut env, &msg);
            std::ptr::null_mut()
        }
        Err(panic_payload) => {
            let msg = extract_panic_message(panic_payload);
            throw_runtime_error(&mut env, &msg);
            std::ptr::null_mut()
        }
    }
}

/// 在不重启本地端口的前提下重签新的一次性引导 URL（无存活服务时返回空字符串）。
///
/// Kotlin 签名：`external fun nativeReissueBootstrapUrl(): String`
#[no_mangle]
pub extern "system" fn Java_com_phishprobe_android_NativeBridge_nativeReissueBootstrapUrl(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(reissue_bootstrap_url));
    match result {
        Ok(Ok(Some(url))) => to_jstring(&mut env, &url),
        Ok(Ok(None)) => to_jstring(&mut env, ""),
        Ok(Err(msg)) => {
            throw_runtime_error(&mut env, &msg);
            std::ptr::null_mut()
        }
        Err(panic_payload) => {
            let msg = extract_panic_message(panic_payload);
            throw_runtime_error(&mut env, &msg);
            std::ptr::null_mut()
        }
    }
}

/// 优雅关闭本地回环服务并释放监听端口。
///
/// Kotlin 签名：`external fun nativeShutdownServer()`
#[no_mangle]
pub extern "system" fn Java_com_phishprobe_android_NativeBridge_nativeShutdownServer(
    _env: JNIEnv,
    _class: JClass,
) {
    let _ = catch_unwind(AssertUnwindSafe(shutdown_server));
}

/// 查询当前本地回环服务是否处于运行状态。
///
/// Kotlin 签名：`external fun nativeIsServerRunning(): Boolean`
#[no_mangle]
pub extern "system" fn Java_com_phishprobe_android_NativeBridge_nativeIsServerRunning(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    match catch_unwind(AssertUnwindSafe(is_server_running)) {
        Ok(true) => JNI_TRUE,
        _ => JNI_FALSE,
    }
}

/// 获取当前运行中的本机回环根地址（如 `http://127.0.0.1:42135`），未运行时返回空字符串。
///
/// Kotlin 签名：`external fun nativeGetBaseUrl(): String`
#[no_mangle]
pub extern "system" fn Java_com_phishprobe_android_NativeBridge_nativeGetBaseUrl(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let val = catch_unwind(AssertUnwindSafe(current_base_url))
        .ok()
        .flatten()
        .unwrap_or_default();
    to_jstring(&mut env, &val)
}

/// 暂存来自 Android 分享意图的待检测 URL。
///
/// Kotlin 签名：`external fun nativeSetPendingUrl(url: String?)`
#[no_mangle]
pub extern "system" fn Java_com_phishprobe_android_NativeBridge_nativeSetPendingUrl(
    mut env: JNIEnv,
    _class: JClass,
    url: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(opt) = read_optional_string(&mut env, &url) {
            set_pending_shared_url(opt.as_deref());
        }
    }));
}

/// 取出并清空暂存的待检测 URL（无待检链接时返回空字符串）。
///
/// Kotlin 签名：`external fun nativeTakePendingUrl(): String`
#[no_mangle]
pub extern "system" fn Java_com_phishprobe_android_NativeBridge_nativeTakePendingUrl(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let val = catch_unwind(AssertUnwindSafe(take_pending_shared_url))
        .ok()
        .flatten()
        .unwrap_or_default();
    to_jstring(&mut env, &val)
}

/// 获取内嵌 Rust 核心引擎版本号。
///
/// Kotlin 签名：`external fun nativeGetVersion(): String`
#[no_mangle]
pub extern "system" fn Java_com_phishprobe_android_NativeBridge_nativeGetVersion(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    to_jstring(&mut env, engine_version())
}
