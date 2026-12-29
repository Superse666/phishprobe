use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/phishprobe.ico");
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let ico_path = manifest_dir.join("assets").join("phishprobe.ico");
    if !ico_path.is_file() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
    let rc_path = out_dir.join("phishprobe_icon.rc");
    let ico_escaped = ico_path.to_string_lossy().replace('\\', "\\\\");
    let rc_content = format!("1 ICON \"{ico_escaped}\"\r\n");
    if fs::write(&rc_path, rc_content).is_err() {
        return;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    if target_env == "gnu" {
        let obj_path = out_dir.join("phishprobe_icon.o");
        let ok = Command::new("windres")
            .args([
                rc_path.to_string_lossy().as_ref(),
                "-O",
                "coff",
                "-o",
                obj_path.to_string_lossy().as_ref(),
            ])
            .status()
            .is_ok_and(|s| s.success());
        if ok && obj_path.is_file() {
            println!("cargo:rustc-link-arg={}", obj_path.display());
        }
    } else if target_env == "msvc" {
        let res_path = out_dir.join("phishprobe_icon.res");
        let rc_exe = find_msvc_rc(&target_arch);
        if let Some(rc_bin) = rc_exe {
            let ok = Command::new(rc_bin)
                .args([
                    "/nologo",
                    "/fo",
                    res_path.to_string_lossy().as_ref(),
                    rc_path.to_string_lossy().as_ref(),
                ])
                .status()
                .is_ok_and(|s| s.success());
            if ok && res_path.is_file() {
                println!("cargo:rustc-link-arg={}", res_path.display());
            }
        }
    }
}

fn find_msvc_rc(target_arch: &str) -> Option<PathBuf> {
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = fs::read_dir(kits_bin).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|v| v.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();

    let arch_dirs: &[&str] = match target_arch {
        "aarch64" => &["arm64", "x64", "x86"],
        "x86" => &["x86", "x64"],
        _ => &["x64", "x86"],
    };

    for ver in versions {
        for arch in arch_dirs {
            let cand = ver.join(arch).join("rc.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}
