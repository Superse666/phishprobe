//! 跨平台浏览器探测、安全拉起、临时 Profile 治理与原生错误弹窗（供 `phishprobe-desktop` 与 `phishprobe ui` 共用）。

use anyhow::{anyhow, Result};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

#[cfg(target_os = "windows")]
mod win32 {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    pub fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut core::ffi::c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }

    pub fn shell_execute_open(url: &str) -> Result<(), String> {
        let op = to_wide_null("open");
        let target = to_wide_null(url);
        // SW_SHOWNORMAL = 1; 返回值 > 32 表示调用成功
        let ret = unsafe {
            ShellExecuteW(
                ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                ptr::null(),
                ptr::null(),
                1,
            )
        };
        if ret > 32 {
            Ok(())
        } else {
            Err(format!("ShellExecuteW 失败，返回码 {ret}"))
        }
    }

    pub fn show_message_box(title: &str, message: &str) {
        let caption = to_wide_null(title);
        let text = to_wide_null(message);
        // MB_OK (0x0) | MB_ICONERROR (0x10)
        unsafe {
            MessageBoxW(
                ptr::null_mut(),
                text.as_ptr(),
                caption.as_ptr(),
                0x0000_0010,
            );
        }
    }
}

/// 跨平台探测可用于 `--app=` 独立窗口模式的 Chromium 系浏览器。
pub fn find_chromium_app_runtime() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let mut candidates = Vec::new();
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            candidates
                .push(PathBuf::from(&local_app).join(r"Google\Chrome\Application\chrome.exe"));
            candidates
                .push(PathBuf::from(&local_app).join(r"Microsoft\Edge\Application\msedge.exe"));
            candidates.push(
                PathBuf::from(&local_app)
                    .join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
            );
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            candidates.push(PathBuf::from(&pf).join(r"Google\Chrome\Application\chrome.exe"));
            candidates.push(PathBuf::from(&pf).join(r"Microsoft\Edge\Application\msedge.exe"));
            candidates.push(
                PathBuf::from(&pf).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
            );
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            candidates.push(PathBuf::from(&pf86).join(r"Microsoft\Edge\Application\msedge.exe"));
            candidates.push(PathBuf::from(&pf86).join(r"Google\Chrome\Application\chrome.exe"));
        }
        candidates.into_iter().find(|p| p.is_file())
    }

    #[cfg(target_os = "macos")]
    {
        let mut candidates = vec![
            PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            PathBuf::from("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
            PathBuf::from("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
        ];
        if let Ok(home) = std::env::var("HOME") {
            let h = PathBuf::from(home).join("Applications");
            candidates.push(h.join("Google Chrome.app/Contents/MacOS/Google Chrome"));
            candidates.push(h.join("Microsoft Edge.app/Contents/MacOS/Microsoft Edge"));
            candidates.push(h.join("Chromium.app/Contents/MacOS/Chromium"));
            candidates.push(h.join("Brave Browser.app/Contents/MacOS/Brave Browser"));
        }
        candidates.into_iter().find(|p| p.is_file())
    }

    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "android")))]
    {
        if !has_linux_display() {
            return None;
        }
        let names = [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "microsoft-edge",
            "microsoft-edge-stable",
            "brave-browser",
        ];
        for name in names {
            if let Some(found) = find_in_path(name) {
                return Some(found);
            }
        }
        None
    }

    #[cfg(target_os = "android")]
    {
        None
    }
}

#[cfg(all(unix, not(target_os = "macos"), not(target_os = "android")))]
fn has_linux_display() -> bool {
    std::env::var("DISPLAY").is_ok_and(|v| !v.trim().is_empty())
        || std::env::var("WAYLAND_DISPLAY").is_ok_and(|v| !v.trim().is_empty())
}

#[cfg(all(unix, not(target_os = "macos"), not(target_os = "android")))]
fn find_in_path(bin: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if let Ok(meta) = std::fs::metadata(&candidate) {
            if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
                return Some(candidate);
            }
        }
    }
    None
}

/// 跨平台安全打开本地 URL（严禁调用 `cmd /C start`，彻底杜绝 `&` 命令注入）。
pub fn open_in_default_browser(url: &str) -> Result<()> {
    if url.chars().any(char::is_control) {
        return Err(anyhow!("拒绝打开含控制字符的 URL"));
    }

    #[cfg(target_os = "windows")]
    {
        if win32::shell_execute_open(url).is_ok() {
            return Ok(());
        }
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| anyhow!("无法拉起 Windows 默认浏览器: {e}"))?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|e| anyhow!("无法通过 open 拉起默认浏览器: {e}"))?;
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "android")))]
    {
        if !has_linux_display() {
            eprintln!("未检测到图形桌面环境 (DISPLAY/WAYLAND_DISPLAY)，请在浏览器打开：{url}");
            return Ok(());
        }
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|e| anyhow!("无法通过 xdg-open 拉起默认浏览器: {e}"))?;
        Ok(())
    }

    #[cfg(target_os = "android")]
    {
        let _ = url;
        Ok(())
    }
}

/// 返回兼容 Snap / Flatpak 沙箱的临时 Chromium Profile 根目录（Linux 不使用 `/tmp`）。
pub fn chromium_profile_base_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return PathBuf::from(local).join("phishprobe").join("profiles");
            }
        }
        std::env::temp_dir().join("phishprobe_profiles")
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home)
                    .join("Library")
                    .join("Caches")
                    .join("phishprobe")
                    .join("profiles");
            }
        }
        std::env::temp_dir().join("phishprobe_profiles")
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("phishprobe").join("profiles");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home)
                    .join(".cache")
                    .join("phishprobe")
                    .join("profiles");
            }
        }
        std::env::temp_dir().join("phishprobe_profiles")
    }
}

/// 启动时清理历史遗留的临时 Chromium Profile 目录，防止长期运行堆积数十 MB 残留。
pub fn cleanup_stale_browser_profiles() {
    let current_tag = format!("phishprobe_app_profile_{}", std::process::id());
    let cutoff = Duration::from_secs(600);
    let now = SystemTime::now();

    let mut roots = vec![chromium_profile_base_dir(), std::env::temp_dir()];
    roots.dedup();

    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("phishprobe_app_profile_") || name == current_tag {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            let is_old = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .is_some_and(|age| age >= cutoff);
            if is_old {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
}

/// 退出时带指数退避重试清理临时 Profile（解决 Windows Crashpad 子进程短暂占锁）。
pub async fn remove_dir_with_retry(path: PathBuf) {
    let mut delay_ms = 200u64;
    for _ in 0..5 {
        match tokio::fs::remove_dir_all(&path).await {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                delay_ms = delay_ms.saturating_mul(2);
            }
        }
    }
}

/// 跨平台原生错误可视化提示（防止无控制台 GUI 启动失败时静默秒退）。
pub fn show_native_error(title: &str, message: &str) {
    eprintln!("[phishprobe] {title}: {message}");

    #[cfg(target_os = "windows")]
    {
        win32::show_message_box(title, message);
    }

    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "display dialog (item 2 of argv) with title (item 1 of argv) buttons {\"确定\"} default button 1 with icon stop",
                "-e",
                "end run",
                "--",
                title,
                message,
            ])
            .status();
    }

    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "android")))]
    {
        if has_linux_display() {
            if find_in_path("zenity").is_some() {
                let _ = std::process::Command::new("zenity")
                    .args(["--error", "--title", title, "--text", message])
                    .status();
            } else if find_in_path("notify-send").is_some() {
                let _ = std::process::Command::new("notify-send")
                    .args(["-u", "critical", title, message])
                    .status();
            }
        }
    }
}
