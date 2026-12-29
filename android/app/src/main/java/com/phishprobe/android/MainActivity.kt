package com.phishprobe.android

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.print.PrintAttributes
import android.print.PrintManager
import android.view.View
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.net.URLDecoder
import kotlin.concurrent.thread

/**
 * phishprobe Android 原生主界面：
 * - 在进程内后台 Tokio 运行时启动本地回环服务（`127.0.0.1:<random_port>`），零 W^X / SELinux 违规；
 * - WebView 严格沙箱化，仅允许加载当前本机回环端口，任何外部链接均弹窗拦截防止误点钓鱼站；
 * - 支持系统 `ACTION_SEND` / `ACTION_VIEW` 分享链接自动填入并检测；
 * - 支持历史 HTML 报告预览与原生系统 PDF 导出、批量 `.txt` 文件选择导入及全屏自适应深浅色状态栏。
 */
class MainActivity : AppCompatActivity() {

    private lateinit var rootContainer: LinearLayout
    private lateinit var reportTopBar: LinearLayout
    private lateinit var reportTopDivider: View
    private lateinit var txtReportTitle: TextView
    private lateinit var btnBackWorkbench: Button
    private lateinit var btnExportPdf: Button
    private lateinit var webView: WebView
    private lateinit var topProgressBar: ProgressBar
    private lateinit var bootOverlay: LinearLayout
    private lateinit var errorOverlay: LinearLayout
    private lateinit var txtErrorDetail: TextView
    private lateinit var btnRetryBoot: Button

    @Volatile
    private var activePort: Int = -1

    @Volatile
    private var activeBaseUrl: String = ""

    private var workbenchLoaded: Boolean = false
    private var hasRetriedBootstrap: Boolean = false
    private var pendingSharedUrl: String? = null
    private var lastBackPressedMs: Long = 0L
    private var currentThemeIsDark: Boolean = true

    private var fileChooserCallback: ValueCallback<Array<Uri>>? = null

    private val filePickerLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val callback = fileChooserCallback
            fileChooserCallback = null
            if (callback == null) return@registerForActivityResult

            val uris: Array<Uri>? = if (result.resultCode == RESULT_OK) {
                val data = result.data
                val single = data?.data
                val clip = data?.clipData
                when {
                    single != null -> arrayOf(single)
                    clip != null && clip.itemCount > 0 -> {
                        Array(clip.itemCount) { i -> clip.getItemAt(i).uri }
                    }
                    else -> null
                }
            } else {
                null
            }
            callback.onReceiveValue(uris)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        bindViews()
        setupEdgeToEdgeInsets()
        setupBackNavigation()
        configureWebView()

        currentThemeIsDark = isSystemNightMode(resources.configuration)
        applyNativeChromeTheme(currentThemeIsDark)

        // 解析冷启动携带的分享链接 / 打开方式链接
        ingestIntent(intent, notifyIfInvalid = false)

        // 异步启动进程内 Rust 本地回环服务
        bootLocalServer(forceRestart = false)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)

        val extracted = ingestIntent(intent, notifyIfInvalid = true) ?: return
        if (workbenchLoaded && activeBaseUrl.isNotEmpty()) {
            val currentPath = runCatching { Uri.parse(webView.url).path.orEmpty() }.getOrDefault("")
            if (currentPath.startsWith("/reports/")) {
                // 正在看历史报告时收到新分享链接：切回主工作台后再自动填入检测
                webView.loadUrl("$activeBaseUrl/")
            } else {
                dispatchPendingSharedUrlIfReady()
            }
        } else {
            pendingSharedUrl = extracted
        }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        val systemDark = isSystemNightMode(newConfig)
        if (!workbenchLoaded) {
            applyNativeChromeTheme(systemDark)
        }
    }

    override fun onDestroy() {
        fileChooserCallback?.onReceiveValue(null)
        fileChooserCallback = null

        runCatching {
            webView.removeJavascriptInterface(JS_BRIDGE_NAME)
            webView.stopLoading()
            (webView.parent as? android.view.ViewGroup)?.removeView(webView)
            webView.destroy()
        }

        // 仅在真正退出应用时优雅关闭本地服务，配置变更重建时不中断内核
        if (isFinishing && !isChangingConfigurations) {
            thread(name = "phishprobe-shutdown", isDaemon = false) {
                NativeBridge.safeShutdown()
            }
        }
        super.onDestroy()
    }

    private fun bindViews() {
        rootContainer = findViewById(R.id.rootContainer)
        reportTopBar = findViewById(R.id.reportTopBar)
        reportTopDivider = findViewById(R.id.reportTopDivider)
        txtReportTitle = findViewById(R.id.txtReportTitle)
        btnBackWorkbench = findViewById(R.id.btnBackWorkbench)
        btnExportPdf = findViewById(R.id.btnExportPdf)
        webView = findViewById(R.id.webView)
        topProgressBar = findViewById(R.id.topProgressBar)
        bootOverlay = findViewById(R.id.bootOverlay)
        errorOverlay = findViewById(R.id.errorOverlay)
        txtErrorDetail = findViewById(R.id.txtErrorDetail)
        btnRetryBoot = findViewById(R.id.btnRetryBoot)

        btnRetryBoot.setOnClickListener {
            hasRetriedBootstrap = false
            bootLocalServer(forceRestart = true)
        }

        btnBackWorkbench.setOnClickListener {
            if (webView.canGoBack()) {
                webView.goBack()
            } else if (activeBaseUrl.isNotEmpty()) {
                webView.loadUrl("$activeBaseUrl/")
            }
        }

        btnExportPdf.setOnClickListener {
            exportCurrentPageToPdf()
        }
    }

    private fun setupEdgeToEdgeInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(rootContainer) { view, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime()
            )
            view.setPadding(insets.left, insets.top, insets.right, insets.bottom)
            windowInsets
        }
    }

    private fun setupBackNavigation() {
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (webView.canGoBack()) {
                    webView.goBack()
                    return
                }
                val now = System.currentTimeMillis()
                if (now - lastBackPressedMs < BACK_EXIT_WINDOW_MS) {
                    finish()
                } else {
                    lastBackPressedMs = now
                    Toast.makeText(
                        this@MainActivity,
                        getString(R.string.toast_back_to_exit),
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        })
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun configureWebView() {
        val cookieManager = CookieManager.getInstance()
        cookieManager.setAcceptCookie(true)
        cookieManager.setAcceptThirdPartyCookies(webView, false)

        with(webView.settings) {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = false
            allowFileAccess = false
            allowContentAccess = false
            javaScriptCanOpenWindowsAutomatically = false
            setSupportMultipleWindows(false)
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            safeBrowsingEnabled = true
            useWideViewPort = false
            loadWithOverviewMode = false
            setSupportZoom(true)
            builtInZoomControls = true
            displayZoomControls = false
            textZoom = 100
            cacheMode = WebSettings.LOAD_NO_CACHE
            // 追加客户端标识，便于 ui.html 识别 Android WebView 环境（如隐藏桌面端退出按钮）
            userAgentString = "$userAgentString PhishProbeAndroid/${BuildConfig.VERSION_NAME}"
        }

        webView.addJavascriptInterface(AndroidUiBridge(), JS_BRIDGE_NAME)

        webView.webChromeClient = object : WebChromeClient() {
            override fun onProgressChanged(view: WebView?, newProgress: Int) {
                if (newProgress in 1..99) {
                    topProgressBar.visibility = View.VISIBLE
                    topProgressBar.progress = newProgress
                } else {
                    topProgressBar.visibility = View.GONE
                }
            }

            override fun onShowFileChooser(
                webView: WebView?,
                filePathCallback: ValueCallback<Array<Uri>>?,
                fileChooserParams: FileChooserParams?,
            ): Boolean {
                fileChooserCallback?.onReceiveValue(null)
                fileChooserCallback = filePathCallback

                val pickerIntent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                    putExtra(
                        Intent.EXTRA_MIME_TYPES,
                        arrayOf("text/plain", "text/csv", "application/octet-stream")
                    )
                }
                return try {
                    filePickerLauncher.launch(pickerIntent)
                    true
                } catch (_: Exception) {
                    fileChooserCallback = null
                    false
                }
            }
        }

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(
                view: WebView?,
                request: WebResourceRequest?,
            ): Boolean {
                val targetUri = request?.url ?: return true
                if (isAllowedLocalUri(targetUri)) {
                    return false
                }
                // 严格拦截一切非本机回环的外部跳转，防止误触钓鱼站
                runOnUiThread { showBlockedNavigationDialog(targetUri.toString()) }
                return true
            }

            override fun shouldInterceptRequest(
                view: WebView?,
                request: WebResourceRequest?,
            ): WebResourceResponse? {
                val uri = request?.url ?: return blockedResourceResponse()
                if (isAllowedLocalUri(uri) || uri.scheme.equals("data", ignoreCase = true)) {
                    return null
                }
                // 阻止任何外部子资源加载，杜绝通过外链图片/脚本向钓鱼站泄露设备 IP
                return blockedResourceResponse()
            }

            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                super.onPageStarted(view, url, favicon)
                updateReportTopBar(url)
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                super.onPageFinished(view, url)
                updateReportTopBar(url)
                if (isFinishing || isDestroyed) return

                val parsed = url?.let { runCatching { Uri.parse(it) }.getOrNull() }
                if (!isAllowedLocalUri(parsed)) return

                // 首屏加载完成后淡出过渡遮罩
                if (bootOverlay.visibility == View.VISIBLE) {
                    webView.visibility = View.VISIBLE
                    bootOverlay.visibility = View.GONE
                    errorOverlay.visibility = View.GONE
                }

                val path = parsed?.path.orEmpty()
                if (path.isEmpty() || path == "/" || path == "/index.html") {
                    CookieManager.getInstance().flush()
                    workbenchLoaded = true
                    hasRetriedBootstrap = false
                    installThemeSyncObserver()
                    dispatchPendingSharedUrlIfReady()
                }
            }

            override fun onReceivedHttpError(
                view: WebView?,
                request: WebResourceRequest?,
                errorResponse: WebResourceResponse?,
            ) {
                super.onReceivedHttpError(view, request, errorResponse)
                if (request?.isForMainFrame != true) return
                val status = errorResponse?.statusCode ?: return
                if (status == 403 && !hasRetriedBootstrap && isAllowedLocalUri(request.url)) {
                    // 优先在原端口无停服重签一次性引导码，仅当服务已退出时才重启
                    hasRetriedBootstrap = true
                    runOnUiThread {
                        Toast.makeText(
                            this@MainActivity,
                            getString(R.string.toast_restarting_session),
                            Toast.LENGTH_SHORT
                        ).show()
                        recoverSessionAfter403()
                    }
                }
            }

            override fun onReceivedError(
                view: WebView?,
                request: WebResourceRequest?,
                error: WebResourceError?,
            ) {
                super.onReceivedError(view, request, error)
                if (request?.isForMainFrame != true) return
                if (!workbenchLoaded) {
                    val desc = error?.description?.toString().orEmpty()
                    showBootError("无法连接到本地工作台服务：$desc")
                }
            }
        }
    }

    private fun bootLocalServer(forceRestart: Boolean) {
        workbenchLoaded = false
        bootOverlay.visibility = View.VISIBLE
        errorOverlay.visibility = View.GONE

        // 使用持久化 filesDir 存放威胁情报缓存与历史报告，避免被系统自动清理，且无需存储权限
        val cacheDir = File(filesDir, "phishprobe_cache").apply { mkdirs() }
        val reportDir = File(filesDir, "reports").apply { mkdirs() }
        val proxyUrl = detectSystemHttpProxy()
        val initialShared = pendingSharedUrl

        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    NativeBridge.startServer(
                        cacheDir = cacheDir.absolutePath,
                        reportDir = reportDir.absolutePath,
                        proxyUrl = proxyUrl,
                        initialUrl = initialShared,
                        forceRestart = forceRestart,
                    )
                }
            }

            if (isFinishing || isDestroyed) return@launch

            result.onSuccess { info ->
                activePort = info.port
                activeBaseUrl = info.baseUrl
                // 复用场景下 Rust 侧已通过 reissue_bootstrap_url() 在原端口签发新一次性引导码，
                // 且服务端实现 Cookie 优先策略，直接加载即可无缝恢复或建立会话。
                webView.loadUrl(info.url)
            }.onFailure { err ->
                showBootError(err.message ?: err.javaClass.simpleName)
            }
        }
    }

    private fun recoverSessionAfter403() {
        lifecycleScope.launch {
            val freshUrl = withContext(Dispatchers.IO) {
                NativeBridge.safeReissueBootstrapUrl()
            }
            if (isFinishing || isDestroyed) return@launch
            if (freshUrl != null) {
                webView.loadUrl(freshUrl)
            } else {
                bootLocalServer(forceRestart = true)
            }
        }
    }

    private fun showBootError(detail: String) {
        bootOverlay.visibility = View.GONE
        webView.visibility = View.INVISIBLE
        errorOverlay.visibility = View.VISIBLE
        txtErrorDetail.text = detail
    }

    private fun ingestIntent(intent: Intent?, notifyIfInvalid: Boolean): String? {
        if (intent == null) return null
        val rawCandidate: String? = when (intent.action) {
            Intent.ACTION_SEND -> {
                intent.getStringExtra(Intent.EXTRA_TEXT)
                    ?: intent.getStringExtra(Intent.EXTRA_SUBJECT)
            }
            Intent.ACTION_VIEW -> intent.dataString
            else -> null
        }

        if (rawCandidate == null) return null

        val extracted = UrlExtractor.extractFromText(rawCandidate)
        if (extracted != null) {
            pendingSharedUrl = extracted
            NativeBridge.safeSetPendingUrl(extracted)
            return extracted
        }

        if (notifyIfInvalid) {
            Toast.makeText(
                this,
                getString(R.string.toast_shared_invalid),
                Toast.LENGTH_SHORT
            ).show()
        }
        return null
    }

    /**
     * 将来自微信/QQ/浏览器分享的链接安全填入工作台并自动发起体检。
     * 优先调用标准钩子 `window.__phishprobeOpenSharedUrl(url, true)`；
     * 在当前版本 `ui.html` 下平滑回退至已知 DOM 控件，实现零改动开箱即用。
     */
    private fun dispatchPendingSharedUrlIfReady() {
        val url = pendingSharedUrl ?: NativeBridge.safeTakePendingUrl() ?: return
        pendingSharedUrl = null
        NativeBridge.safeSetPendingUrl(null)

        val quotedUrl = JSONObject.quote(url)
        val js = """
            (function(targetUrl) {
              if (typeof window.phishprobeOpenUrl === "function") {
                window.phishprobeOpenUrl(targetUrl, true);
                return "hook_standard";
              }
              if (typeof window.__phishprobeOpenSharedUrl === "function") {
                window.__phishprobeOpenSharedUrl(targetUrl, true);
                return "hook_legacy";
              }
              var scanNav = document.querySelector('.nav-item[data-view="scan"]');
              if (scanNav) { scanNav.click(); }
              var input = document.getElementById("scan-url-input");
              var btn = document.getElementById("scan-submit-btn");
              if (input) {
                input.value = targetUrl;
                input.dispatchEvent(new Event("input", { bubbles: true }));
                if (btn && !btn.disabled) {
                  btn.click();
                }
                return "fallback";
              }
              return "missing";
            })($quotedUrl);
        """.trimIndent()

        webView.evaluateJavascript(js, null)
        Toast.makeText(this, getString(R.string.toast_shared_scanning), Toast.LENGTH_SHORT).show()
    }

    /**
     * 将 `ui.html` 主题状态与系统状态栏/导航栏颜色双向同步。
     */
    private fun installThemeSyncObserver() {
        val systemTheme = if (isSystemNightMode(resources.configuration)) "dark" else "light"
        val js = """
            (function(sysTheme) {
              try {
                var root = document.documentElement;
                if (!localStorage.getItem("phishprobe-desktop-theme") && sysTheme === "light") {
                  var toggle = document.getElementById("theme-toggle");
                  if (toggle && root.getAttribute("data-theme") !== "light") {
                    toggle.click();
                    try { localStorage.removeItem("phishprobe-desktop-theme"); } catch (e) {}
                  }
                }
                var notify = function() {
                  var t = root.getAttribute("data-theme") || "dark";
                  if (window.$JS_BRIDGE_NAME && typeof window.$JS_BRIDGE_NAME.onThemeChanged === "function") {
                    window.$JS_BRIDGE_NAME.onThemeChanged(t);
                  }
                };
                notify();
                if (!window.__ppThemeObserverInstalled) {
                  window.__ppThemeObserverInstalled = true;
                  var obs = new MutationObserver(notify);
                  obs.observe(root, { attributes: true, attributeFilter: ["data-theme"] });
                  var shutdownBtn = document.getElementById("shutdown-btn");
                  if (shutdownBtn) {
                    shutdownBtn.addEventListener("click", function() {
                      setTimeout(function() {
                        if (window.$JS_BRIDGE_NAME && typeof window.$JS_BRIDGE_NAME.onServerShutdown === "function") {
                          window.$JS_BRIDGE_NAME.onServerShutdown();
                        }
                      }, 450);
                    });
                  }
                }
              } catch (e) {}
            })("$systemTheme");
        """.trimIndent()
        webView.evaluateJavascript(js, null)
    }

    private fun isAllowedLocalUri(uri: Uri?): Boolean {
        if (uri == null || activePort <= 0) return false
        val scheme = uri.scheme?.lowercase() ?: return false
        val host = uri.host?.lowercase() ?: return false
        val port = uri.port
        return scheme == "http" && host == "127.0.0.1" && port == activePort
    }

    private fun blockedResourceResponse(): WebResourceResponse {
        return WebResourceResponse(
            "text/plain",
            "utf-8",
            403,
            "Blocked by phishprobe WebView sandbox",
            emptyMap(),
            ByteArrayInputStream(ByteArray(0))
        )
    }

    private fun showBlockedNavigationDialog(blockedUrl: String) {
        if (isFinishing || isDestroyed) return
        val canScan = UrlExtractor.extractFromText(blockedUrl) != null

        val builder = AlertDialog.Builder(this)
            .setTitle(R.string.blocked_nav_title)
            .setMessage(getString(R.string.blocked_nav_message, blockedUrl))
            .setNegativeButton(R.string.blocked_nav_close, null)
            .setNeutralButton(R.string.blocked_nav_copy) { _, _ ->
                copyToClipboard(blockedUrl)
            }

        if (canScan) {
            builder.setPositiveButton(R.string.blocked_nav_scan_instead) { _, _ ->
                pendingSharedUrl = blockedUrl
                if (activeBaseUrl.isNotEmpty()) {
                    val path = runCatching { Uri.parse(webView.url).path.orEmpty() }.getOrDefault("")
                    if (path.startsWith("/reports/")) {
                        webView.loadUrl("$activeBaseUrl/")
                    } else {
                        dispatchPendingSharedUrlIfReady()
                    }
                }
            }
        }
        builder.show()
    }

    private fun updateReportTopBar(url: String?) {
        val parsed = url?.let { runCatching { Uri.parse(it) }.getOrNull() }
        val path = parsed?.path.orEmpty()
        val isReportPage = isAllowedLocalUri(parsed) && path.startsWith("/reports/")
        reportTopBar.visibility = if (isReportPage) View.VISIBLE else View.GONE
        reportTopDivider.visibility = if (isReportPage) View.VISIBLE else View.GONE

        if (isReportPage) {
            val rawName = path.removePrefix("/reports/")
            val decoded = runCatching { URLDecoder.decode(rawName, "UTF-8") }.getOrDefault(rawName)
            txtReportTitle.text = decoded.ifBlank { getString(R.string.report_preview_title) }
        }
    }

    private fun exportCurrentPageToPdf() {
        val printManager = getSystemService(Context.PRINT_SERVICE) as? PrintManager
        if (printManager == null) {
            Toast.makeText(this, getString(R.string.toast_pdf_unavailable), Toast.LENGTH_SHORT)
                .show()
            return
        }
        val docTitle = txtReportTitle.text?.toString()
            ?.removeSuffix(".html")
            ?.ifBlank { "phishprobe_report" }
            ?: "phishprobe_report"
        val adapter = webView.createPrintDocumentAdapter(docTitle)
        printManager.print(docTitle, adapter, PrintAttributes.Builder().build())
    }

    private fun copyToClipboard(text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText("phishprobe_url", text))
        Toast.makeText(this, getString(R.string.toast_link_copied), Toast.LENGTH_SHORT).show()
    }

    private fun applyNativeChromeTheme(isDark: Boolean) {
        currentThemeIsDark = isDark
        val barBg = if (isDark) Color.parseColor("#0F0F10") else Color.parseColor("#F2F2EE")
        val primaryText = if (isDark) Color.parseColor("#EDEDED") else Color.parseColor("#171717")
        val accentColor = if (isDark) Color.parseColor("#2DD4BF") else Color.parseColor("#0F766E")
        val borderColor = if (isDark) Color.parseColor("#14EDEDED") else Color.parseColor("#14171717")

        rootContainer.setBackgroundColor(barBg)
        reportTopBar.setBackgroundColor(barBg)
        reportTopDivider.setBackgroundColor(borderColor)
        txtReportTitle.setTextColor(primaryText)
        btnExportPdf.setTextColor(primaryText)
        btnBackWorkbench.setTextColor(accentColor)

        val insetsController = WindowCompat.getInsetsController(window, window.decorView)
        insetsController.isAppearanceLightStatusBars = !isDark
        insetsController.isAppearanceLightNavigationBars = !isDark
    }

    private fun isSystemNightMode(config: Configuration): Boolean {
        return (config.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
    }

    /**
     * 读取 Android Wi-Fi 配置的系统 HTTP 代理（只读无权限要求），透传给 Rust 检测引擎。
     */
    private fun detectSystemHttpProxy(): String? {
        val host = System.getProperty("http.proxyHost")?.trim().orEmpty()
        val port = System.getProperty("http.proxyPort")?.trim()?.toIntOrNull() ?: return null
        if (host.isEmpty() || port !in 1..65535) return null
        val formattedHost = if (host.contains(":") && !host.startsWith("[")) "[$host]" else host
        return "http://$formattedHost:$port"
    }

    /**
     * 严格最小权限的本机 WebView 回调桥接，仅响应深浅色切换与退出信号，绝不暴露文件/系统执行能力。
     */
    private inner class AndroidUiBridge {

        @JavascriptInterface
        fun onThemeChanged(theme: String?) {
            val isDark = theme != "light"
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    applyNativeChromeTheme(isDark)
                }
            }
        }

        @JavascriptInterface
        fun onServerShutdown() {
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    Toast.makeText(
                        this@MainActivity,
                        getString(R.string.toast_server_stopped),
                        Toast.LENGTH_SHORT
                    ).show()
                    finish()
                }
            }
        }

        @JavascriptInterface
        fun copyText(text: String?) {
            val safe = text?.take(8192)?.takeIf { it.isNotBlank() } ?: return
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    copyToClipboard(safe)
                }
            }
        }
    }

    companion object {
        private const val JS_BRIDGE_NAME = "PhishProbeAndroid"
        private const val BACK_EXIT_WINDOW_MS = 2000L
    }
}
