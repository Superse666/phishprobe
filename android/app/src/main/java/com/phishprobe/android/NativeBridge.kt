package com.phishprobe.android

import androidx.annotation.Keep
import org.json.JSONObject

/**
 * 本地 Rust 核心服务启动快照。
 */
data class ServerLaunchInfo(
    val url: String,
    val baseUrl: String,
    val port: Int,
    val reused: Boolean,
)

/**
 * phishprobe Rust JNI 原生桥接层（加载 `libphishprobe_android.so`）。
 *
 * 所有 `@JvmStatic external fun` 方法名与参数签名必须与
 * `crates/phishprobe-android/src/jni_bridge.rs` 严格一一对应，并受 `@Keep` 与 ProGuard 规则保护。
 */
@Keep
object NativeBridge {

    private const val LIB_NAME = "phishprobe_android"

    @Volatile
    private var loaded: Boolean = false

    /**
     * 线程安全加载原生 `.so` 库。
     */
    @Synchronized
    fun ensureLoaded() {
        if (loaded) return
        try {
            System.loadLibrary(LIB_NAME)
            loaded = true
        } catch (e: UnsatisfiedLinkError) {
            throw IllegalStateException(
                "无法加载原生检测内核 lib$LIB_NAME.so，请确认 APK 包含当前设备 CPU 架构的原生库 (${android.os.Build.SUPPORTED_ABIS.joinToString()})。",
                e
            )
        }
    }

    /**
     * 启动或复用本地回环服务，返回带一次性引导码或根路径的 URL。
     */
    @JvmStatic
    external fun nativeStartServer(cacheDir: String, reportDir: String): String

    /**
     * 扩展启动入口：支持透传系统代理、初始分享 URL 与强制重启换新一次性引导码，返回 JSON 快照。
     */
    @JvmStatic
    external fun nativeStartServerEx(
        cacheDir: String,
        reportDir: String,
        proxyUrl: String?,
        initialUrl: String?,
        forceRestart: Boolean,
    ): String

    /**
     * 在不重启本地端口的前提下重签新的一次性引导 URL（无存活服务时返回空字符串）。
     */
    @JvmStatic
    external fun nativeReissueBootstrapUrl(): String

    /**
     * 优雅停止进程内 Tokio 本地回环服务。
     */
    @JvmStatic
    external fun nativeShutdownServer()

    /**
     * 检查进程内本地服务是否仍在运行。
     */
    @JvmStatic
    external fun nativeIsServerRunning(): Boolean

    /**
     * 获取当前本机回环根地址（如 `http://127.0.0.1:42135`），未运行时返回空字符串。
     */
    @JvmStatic
    external fun nativeGetBaseUrl(): String

    /**
     * 暂存待检测的分享 URL。
     */
    @JvmStatic
    external fun nativeSetPendingUrl(url: String?)

    /**
     * 取出并清空暂存的待检测 URL。
     */
    @JvmStatic
    external fun nativeTakePendingUrl(): String

    /**
     * 获取内嵌 Rust 核心引擎版本号。
     */
    @JvmStatic
    external fun nativeGetVersion(): String

    /**
     * Kotlin 强类型启动封装。
     */
    fun startServer(
        cacheDir: String,
        reportDir: String,
        proxyUrl: String? = null,
        initialUrl: String? = null,
        forceRestart: Boolean = false,
    ): ServerLaunchInfo {
        ensureLoaded()
        val rawJson = nativeStartServerEx(cacheDir, reportDir, proxyUrl, initialUrl, forceRestart)
        val obj = JSONObject(rawJson)
        val url = obj.getString("url")
        val baseUrl = obj.getString("base_url")
        val port = obj.getInt("port")
        val reused = obj.optBoolean("reused", false)
        require(port in 1..65535) { "本地服务返回无效端口号: $port" }
        return ServerLaunchInfo(
            url = url,
            baseUrl = baseUrl,
            port = port,
            reused = reused,
        )
    }

    fun safeReissueBootstrapUrl(): String? {
        if (!loaded) return null
        return runCatching { nativeReissueBootstrapUrl().takeIf { it.isNotBlank() } }.getOrNull()
    }

    fun safeShutdown() {
        if (!loaded) return
        runCatching { nativeShutdownServer() }
    }

    fun safeSetPendingUrl(url: String?) {
        if (!loaded) return
        runCatching { nativeSetPendingUrl(url) }
    }

    fun safeTakePendingUrl(): String? {
        if (!loaded) return null
        return runCatching { nativeTakePendingUrl().takeIf { it.isNotBlank() } }.getOrNull()
    }
}
