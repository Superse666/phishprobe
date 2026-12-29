import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

fun isTruthyFlag(raw: String?): Boolean {
    return when (raw?.trim()?.lowercase()) {
        "1", "true", "yes", "on" -> true
        else -> false
    }
}

fun resolveVersionName(): String {
    val raw = System.getenv("PHISHPROBE_VERSION")?.trim()
        ?: (project.findProperty("phishprobeVersion") as String?)?.trim()
        ?: "0.3.0"
    return raw.removePrefix("v").ifBlank { "0.3.0" }
}

fun computeVersionCode(versionName: String): Int {
    System.getenv("PHISHPROBE_VERSION_CODE")?.trim()?.toIntOrNull()?.let { return it }
    val core = versionName.substringBefore("-")
    val parts = core.split(".").mapNotNull { it.toIntOrNull() }
    val major = parts.getOrElse(0) { 0 }
    val minor = parts.getOrElse(1) { 3 }
    val patch = parts.getOrElse(2) { 0 }
    return (major * 10_000 + minor * 100 + patch).coerceAtLeast(1)
}

fun ensureAutoReleaseKeystore(target: File, password: String, alias: String): File {
    if (target.isFile && target.length() > 0L) {
        return target
    }
    target.parentFile?.mkdirs()

    val isWindows = System.getProperty("os.name").lowercase().contains("win")
    val exeName = if (isWindows) "keytool.exe" else "keytool"
    val javaHomeKeytool = File(System.getProperty("java.home"), "bin/$exeName")
    val keytoolCmd = if (javaHomeKeytool.isFile) javaHomeKeytool.absolutePath else exeName

    val process = ProcessBuilder(
        keytoolCmd,
        "-genkeypair",
        "-v",
        "-storetype", "PKCS12",
        "-keystore", target.absolutePath,
        "-alias", alias,
        "-keyalg", "RSA",
        "-keysize", "2048",
        "-validity", "10000",
        "-storepass", password,
        "-keypass", password,
        "-dname", "CN=phishprobe Dev Preview, OU=Security, O=phishprobe, L=Beijing, C=CN"
    )
        .redirectErrorStream(true)
        .start()

    val output = process.inputStream.bufferedReader().use { it.readText() }
    val exitCode = process.waitFor()
    if (exitCode != 0 || !target.isFile) {
        throw GradleException(
            "自动生成临时预览签名密钥失败 (exit=$exitCode)。请确保 JDK keytool 可用或通过 PHISHPROBE_KEYSTORE_PATH 提供正式签名文件。\n$output"
        )
    }
    return target
}

val appVersionName = resolveVersionName()
val appVersionCode = computeVersionCode(appVersionName)
val abiFilterList = (project.findProperty("phishprobeAbis") as String?)
    ?.split(",")
    ?.map { it.trim() }
    ?.filter { it.isNotEmpty() }
    ?.takeIf { it.isNotEmpty() }
    ?: listOf("arm64-v8a", "armeabi-v7a", "x86_64")

// 正式发版强制稳定签名门禁：
// 启用 -PrequireStableSigning=true 或 PHISHPROBE_REQUIRE_STABLE_SIGNING=true 时，
// 缺失或残缺正式签名配置将立即 fail-fast 报错，严禁静默降级为随机临时证书。
val requireStableSigning =
    isTruthyFlag(project.findProperty("requireStableSigning")?.toString()) ||
        isTruthyFlag(System.getenv("PHISHPROBE_REQUIRE_STABLE_SIGNING"))

android {
    namespace = "com.phishprobe.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.phishprobe.android"
        minSdk = 26
        targetSdk = 35
        versionCode = appVersionCode
        versionName = appVersionName

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            abiFilters += abiFilterList
        }
    }

    signingConfigs {
        create("release") {
            val envPath = System.getenv("PHISHPROBE_KEYSTORE_PATH")?.trim().orEmpty()
            val envStorePass = System.getenv("PHISHPROBE_KEYSTORE_PASSWORD").orEmpty()
            val envKeyAlias = System.getenv("PHISHPROBE_KEY_ALIAS")?.trim().orEmpty()
            val envKeyPass = System.getenv("PHISHPROBE_KEY_PASSWORD").orEmpty()

            val providedMap = linkedMapOf(
                "PHISHPROBE_KEYSTORE_PATH" to envPath,
                "PHISHPROBE_KEYSTORE_PASSWORD" to envStorePass,
                "PHISHPROBE_KEY_ALIAS" to envKeyAlias,
                "PHISHPROBE_KEY_PASSWORD" to envKeyPass,
            )
            val missingKeys = providedMap.filterValues { it.isEmpty() }.keys
            val hasAnyEnv = missingKeys.size < providedMap.size

            if (missingKeys.isEmpty()) {
                val ksFile = File(envPath)
                if (!ksFile.isFile) {
                    throw GradleException(
                        "PHISHPROBE_KEYSTORE_PATH 指向的签名密钥文件不存在: ${ksFile.absolutePath}"
                    )
                }
                storeFile = ksFile
                storePassword = envStorePass
                keyAlias = envKeyAlias
                keyPassword = envKeyPass
            } else if (hasAnyEnv) {
                // 任何情况下检测到残缺签名配置，均立即 fail-fast，防止配置失误导致静默换签
                throw GradleException(
                    "检测到不完整的 Android 签名环境变量配置，缺少: ${missingKeys.joinToString(", ")}。" +
                        "请补齐全部 4 项 PHISHPROBE_KEYSTORE_* 环境变量后再重新构建。"
                )
            } else if (requireStableSigning) {
                throw GradleException(
                    "已启用强制稳定签名门禁 (-PrequireStableSigning=true / PHISHPROBE_REQUIRE_STABLE_SIGNING=true)，" +
                        "但未提供正式签名密钥配置（缺少: ${missingKeys.joinToString(", ")}）。" +
                        "正式 Release 严禁回退到临时随机证书（否则不同版本间无法覆盖升级）；" +
                        "请在仓库 Secrets/环境中配置固定 Keystore，或仅在非正式预览构建中关闭该门禁。"
                )
            } else {
                // 仅限本地开发调试或显式临时预览构建：在 .gradle/ 下自动生成临时签名并打印醒目警告
                logger.warn(
                    "\n========================================================================\n" +
                        "[phishprobe-android] 警告：未配置正式签名密钥，正在使用本地自动生成的临时自签名证书！\n" +
                        "  - 产物仅适用于本地调试或临时预览安装，严禁用于正式 Release 发版；\n" +
                        "  - 不同构建机生成的临时证书不一致，后续版本将无法覆盖升级（需卸载重装）；\n" +
                        "  - 正式发版请配置 PHISHPROBE_KEYSTORE_* 并开启 -PrequireStableSigning=true。\n" +
                        "========================================================================"
                )
                val autoPass = "phishprobe-release-auto"
                val autoAlias = "phishprobe"
                val autoKeystore = rootProject.file(".gradle/phishprobe-auto-release.keystore")
                storeFile = ensureAutoReleaseKeystore(autoKeystore, autoPass, autoAlias)
                storePassword = autoPass
                keyAlias = autoAlias
                keyPassword = autoPass
            }

            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = true
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
    }

    packaging {
        jniLibs {
            // 保持 .so 页面对齐且未压缩，直接从 APK mmap 加载：
            // 100% 避开 Android 10+ W^X SELinux 限制，并兼容 Android 15 16KB 页大小。
            useLegacyPackaging = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        buildConfig = true
    }

    lint {
        abortOnError = false
    }
}

dependencies {
    implementation("androidx.annotation:annotation:1.8.2")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.6")
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    testImplementation("junit:junit:4.13.2")
}
