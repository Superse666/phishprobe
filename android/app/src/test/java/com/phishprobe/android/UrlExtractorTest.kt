package com.phishprobe.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class UrlExtractorTest {

    @Test
    fun extractsUrlFromWeChatStyleMixedChineseText() {
        val spaced = "【紧急通知】您的校园卡需要认证，请打开 https://auth-ncepu.evil.top/login?id=42 完成处理！"
        assertEquals(
            "https://auth-ncepu.evil.top/login?id=42",
            UrlExtractor.extractFromText(spaced)
        )

        // 无空格紧密贴合中文正文的真实短信/微信转发场景
        val glued = "请立即打开https://fake-bank.top/verify?uid=99完成解冻"
        assertEquals(
            "https://fake-bank.top/verify?uid=99",
            UrlExtractor.extractFromText(glued)
        )
    }

    @Test
    fun stripsTrailingChineseAndUnbalancedPunctuation() {
        val wrapped = "快看这个链接（https://example.com/path?a=1&b=2）。"
        assertEquals(
            "https://example.com/path?a=1&b=2",
            UrlExtractor.extractFromText(wrapped)
        )

        val parensBalanced = "参考 https://en.wikipedia.org/wiki/Phishing_(security) 说明"
        assertEquals(
            "https://en.wikipedia.org/wiki/Phishing_(security)",
            UrlExtractor.extractFromText(parensBalanced)
        )

        val parensOuter = "(https://example.org/verify)"
        assertEquals(
            "https://example.org/verify",
            UrlExtractor.extractFromText(parensOuter)
        )
    }

    @Test
    fun preservesIpv6IdnAndNonStandardQueryForRustEngine() {
        assertEquals(
            "http://[64:ff9b::127.0.0.1]/admin",
            UrlExtractor.extractFromText("http://[64:ff9b::127.0.0.1]/admin")
        )
        assertEquals(
            "https://中国.cn/登录",
            UrlExtractor.extractFromText("https://中国.cn/登录")
        )
        assertEquals(
            "https://phish.example/login?arr[0]=1",
            UrlExtractor.extractFromText("点击 https://phish.example/login?arr[0]=1 查看")
        )
    }

    @Test
    fun rejectsDangerousSchemes() {
        assertNull(UrlExtractor.extractFromText("javascript:alert(1)"))
        assertNull(UrlExtractor.extractFromText("file:///etc/passwd"))
        assertNull(UrlExtractor.extractFromText("content://com.android.contacts/data/1"))
        assertNull(UrlExtractor.extractFromText("intent://scan/#Intent;scheme=zxing;end"))
        assertNull(UrlExtractor.extractFromText("data:text/html,<script>alert(1)</script>"))
        assertNull(UrlExtractor.extractFromText("https://"))
    }

    @Test
    fun normalizesBareDomainShare() {
        assertEquals(
            "https://www.ncepu.edu.cn/index.htm",
            UrlExtractor.extractFromText("www.ncepu.edu.cn/index.htm")
        )
        assertNull(UrlExtractor.extractFromText("这是一段不含网址的普通聊天文字"))
        assertNull(UrlExtractor.extractFromText("   "))
        assertNull(UrlExtractor.extractFromText(null))
    }
}
