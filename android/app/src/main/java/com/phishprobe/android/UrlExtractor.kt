package com.phishprobe.android

/**
 * 从 Android 分享文本（微信、QQ、短信、浏览器）或外部打开意图中安全提取首个待检 URL。
 *
 * 安全原则：
 * - 仅允许 `http://` 与 `https://` 协议；显式拒绝 `javascript:`、`file:`、`content:`、`data:`、`intent:` 等高危协议；
 * - 支持微信/短信等「无空格中文正文 + 网址」混合文本提取，智能剥离尾部标点与未配对括号；
 * - 容忍真实钓鱼链接中的非标准查询参数字符（如 `a[0]=1`），交由 Rust 核心引擎执行权威解析；
 * - 单条 URL 严格限制在 8192 字符以内，与 Rust 引擎 `MAX_URL_LENGTH` 对齐。
 */
object UrlExtractor {

    private const val MAX_URL_LENGTH = 8192

    // 混合文案中提取 http/https 链接：遇到空白、常见包裹符或 CJK 汉字/全角标点即截止
    private val MIXED_HTTP_URL_REGEX = Regex(
        pattern = """(?i)https?://[^\s<>"'`\u3000-\u303F\u3400-\u4DBF\u4E00-\u9FFF\uFF00-\uFFEF]+""",
    )

    private val BARE_DOMAIN_REGEX = Regex(
        pattern = """(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?(?:/[^\s<>"'`\u3000-\u303F\u3400-\u4DBF\u4E00-\u9FFF\uFF00-\uFFEF]*)?$""",
    )

    private val FORBIDDEN_SCHEME_REGEX = Regex(
        pattern = """(?i)^\s*(?:javascript|vbscript|data|file|content|intent|blob|about|tel|mailto):""",
    )

    private val TRAILING_PUNCTUATION = setOf(
        '.', ',', ';', ':', '!', '?', '\'', '"', '`', '>', ']', '}',
        '。', '，', '；', '：', '！', '？', '、', '）', '】', '》', '」', '』', '”', '’',
    )

    /**
     * 从任意文本或链接字符串中提取第一条合法 `http`/`https` 网址。
     */
    fun extractFromText(raw: String?): String? {
        val text = raw?.trim().orEmpty()
        if (text.isEmpty()) return null

        // 1. 若整段文本本身是单一无空白的 http/https 独立链接（含国际化中文域名/路径），直接清洗返回
        if (!text.any(Char::isWhitespace) &&
            (text.startsWith("http://", ignoreCase = true) ||
                text.startsWith("https://", ignoreCase = true))
        ) {
            val cleaned = cleanTrailingArtifacts(text)
            return validateHttpUrl(cleaned)
        }

        // 2. 从微信/QQ/短信等混合文本中精准提取首条 http/https 网址
        val match = MIXED_HTTP_URL_REGEX.find(text)
        if (match != null) {
            val cleaned = cleanTrailingArtifacts(match.value)
            return validateHttpUrl(cleaned)
        }

        // 3. 若整段文本本身带非 http 危险协议头，直接拒绝
        if (FORBIDDEN_SCHEME_REGEX.containsMatchIn(text)) {
            return null
        }

        // 4. 兼容用户仅分享纯裸域名/路径（如 "www.ncepu.edu.cn" 或 "githuh.com/login"）
        val singleToken = text.split(Regex("""\s+""")).firstOrNull()?.let(::cleanTrailingArtifacts)
        if (!singleToken.isNullOrEmpty() && BARE_DOMAIN_REGEX.matches(singleToken)) {
            return validateHttpUrl("https://$singleToken")
        }

        return null
    }

    private fun cleanTrailingArtifacts(candidate: String): String {
        var result = candidate
        while (result.isNotEmpty()) {
            val last = result.last()
            if (last in TRAILING_PUNCTUATION) {
                result = result.dropLast(1)
                continue
            }
            if (last == ')' && countChar(result, ')') > countChar(result, '(')) {
                result = result.dropLast(1)
                continue
            }
            break
        }
        return result
    }

    private fun countChar(s: String, target: Char): Int {
        var n = 0
        for (c in s) {
            if (c == target) n++
        }
        return n
    }

    private fun validateHttpUrl(candidate: String): String? {
        if (candidate.isEmpty() || candidate.length > MAX_URL_LENGTH) return null
        if (candidate.any { it.isISOControl() || it.isWhitespace() }) return null

        val schemeEnd = candidate.indexOf("://")
        if (schemeEnd <= 0) return null
        val scheme = candidate.substring(0, schemeEnd).lowercase()
        if (scheme != "http" && scheme != "https") return null

        val rest = candidate.substring(schemeEnd + 3)
        if (rest.isEmpty()) return null

        // 提取权威主机段（截止于 /, ?, #）并确保非空，同时容忍 IPv6 字面量、IDN 与特殊 query
        val authorityEnd = rest.indexOfAny(charArrayOf('/', '?', '#')).let { idx ->
            if (idx == -1) rest.length else idx
        }
        val authority = rest.substring(0, authorityEnd).trim()
        if (authority.isEmpty() || authority == "." || authority == "..") return null

        return candidate
    }
}
