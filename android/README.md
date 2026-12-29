# phishprobe Android 原生客户端

基于 **Rust JNI (`cdylib`) + Android 原生 WebView 沙箱** 架构构建的安卓客户端（支持 **Android 8.0 – 15 / API 26–35**，无需 root，完全规避 Android 10+ W^X / SELinux `execute_no_trans` 限制，纯 `rustls` + `webpki-roots` 零 OpenSSL 依赖）。

## 架构概览

1. **进程内 Rust 核心库（`crates/phishprobe-android/`）**：
   - 通过 `cargo-ndk` 编译为 `libphishprobe_android.so`（`arm64-v8a`、`armeabi-v7a`、`x86_64`）；
   - 由 `System.loadLibrary("phishprobe_android")` 直接以页对齐方式从 APK `mmap` 加载（`useLegacyPackaging = false` + `extractNativeLibs = false`）；
   - 进程内后台 2 线程 Tokio 运行时启动 `phishprobe` 本地回环服务（`127.0.0.1:0`）并签发一次性引导码 `/?auth=<code>` + `HttpOnly; SameSite=Strict` Cookie。
2. **Android 原生外壳（`android/`）**：
   - 严格网络安全配置（`network_security_config.xml`）：全局禁用明文 HTTP，仅放行 `127.0.0.1` / `localhost` 回环；
   - WebView 强沙箱：主导航与所有子资源请求严格限定于当前随机端口 `http://127.0.0.1:<port>`，任何外部链接均弹窗拦截防止误触钓鱼站（并可一键转为检测目标）；
   - 支持系统「分享」(`ACTION_SEND`) 与「打开方式」(`ACTION_VIEW`)，可将微信/QQ/浏览器/短信中的可疑链接直接传入并自动检测；
   - 支持 Edge-to-Edge 全屏自适应深浅色状态栏、批量 `.txt` 文件导入及历史报告原生导出 PDF。

## 推荐构建工具链版本

- **JDK**: 17 (Temurin 17)
- **Gradle**: 8.9（与 `gradle/wrapper/gradle-wrapper.properties` 一致）
- **Android Gradle Plugin**: 8.7.2 / **Kotlin**: 2.0.21
- **Android SDK**: `compileSdk = 35`, `build-tools;35.0.0`
- **Android NDK**: `27.2.12479018` (r27c LTS)
- **Rust targets**: `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`
- **cargo-ndk**: `>= 3.5`

## 命令行一键构建（适用于 Linux / GitHub Actions `ubuntu-latest`）

在仓库根目录执行：

```bash
# 1. 安装 Rust Android 目标与 cargo-ndk
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk --locked

# 2. 编译多架构 libphishprobe_android.so 到 android/app/src/main/jniLibs/
export ANDROID_NDK_HOME="${ANDROID_SDK_ROOT}/ndk/27.2.12479018"
cargo ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -P 26 \
  -o android/app/src/main/jniLibs \
  build --manifest-path crates/phishprobe-android/Cargo.toml --release

# 3. 运行 Kotlin 单元测试并构建可安装 Release APK（自动完成 v1+v2+v3 签名）
cd android
gradle testReleaseUnitTest assembleRelease
```

产物路径：`android/app/build/outputs/apk/release/app-release.apk`

## 发布签名说明

- **正式稳定签名与发版门禁（强烈推荐）**：
  - 在环境变量或 GitHub Secrets 中配置以下全部 4 项：
    - `PHISHPROBE_KEYSTORE_PATH`（`.jks` / `.keystore` 文件绝对路径）
    - `PHISHPROBE_KEYSTORE_PASSWORD`
    - `PHISHPROBE_KEY_ALIAS`
    - `PHISHPROBE_KEY_PASSWORD`
  - 正式发版构建请开启强制门禁 `-PrequireStableSigning=true`（或环境变量 `PHISHPROBE_REQUIRE_STABLE_SIGNING=true`）：
    ```bash
    gradle -PrequireStableSigning=true testReleaseUnitTest assembleRelease
    ```
    启用门禁后，若上述 4 项缺失或任意残缺，构建将立即 fail-fast 报错，严禁静默回退到随机临时证书（防止不同版本间无法覆盖升级）。
- **本地调试 / 临时预览构建**：未启用稳定签名门禁且未配置任何签名环境变量时，`app/build.gradle.kts` 会打印醒目警告并自动在 `android/.gradle/phishprobe-auto-release.keystore` 生成临时自签名证书执行 v1/v2/v3 签名；若检测到残缺配置（仅配了部分变量），无论是否开启门禁均会 fail-fast 报错。
- **版本号覆盖**：可通过环境变量 `PHISHPROBE_VERSION`（如 `0.4.0` 或 `v0.4.0`）同步覆盖 `versionName` 并自动推导递增的 `versionCode`。
