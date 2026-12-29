# 严格保留 JNI 原生桥接类与所有 native 导出方法签名，防止 R8 混淆/裁剪引发 UnsatisfiedLinkError
-keep class com.phishprobe.android.NativeBridge {
    native <methods>;
    public *;
}

# 保留供本地回环 WebView 调用的受限 JavascriptInterface 方法
-keepattributes JavascriptInterface, *Annotation*
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
