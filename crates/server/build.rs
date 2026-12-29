//! Windows 构建脚本：为 `xianyu-hub.exe` 与 `xianyu-hub-desktop.exe` 嵌入蓝色小鱼应用图标资源。
//! 仅在目标系统为 Windows 时生效；Linux/macOS 构建为零开销空操作。

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../desktop/app.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let icon_path = manifest_dir.join("../../desktop/app.ico");
    if !icon_path.is_file() {
        println!(
            "cargo:warning=desktop/app.ico not found at {}, skipping EXE icon embedding",
            icon_path.display()
        );
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("app_icon.rc");
    let escaped_icon = icon_path
        .canonicalize()
        .unwrap_or(icon_path)
        .to_string_lossy()
        .replace('\\', "/");
    // 去掉 Windows UNC 前缀 `//?/`（rc.exe 与 windres 均不接受 `//?/C:/...`）
    let clean_icon = escaped_icon
        .strip_prefix("//?/")
        .unwrap_or(&escaped_icon);
    let rc_content = format!("1 ICON \"{clean_icon}\"\n");
    std::fs::write(&rc_path, rc_content).expect("failed writing app_icon.rc");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        let obj_path = out_dir.join("app_icon.o");
        let windres = find_windres().expect("x86_64-w64-mingw32-windres or windres not found");
        let status = Command::new(&windres)
            .args([
                "-i",
                rc_path.to_str().unwrap(),
                "-o",
                obj_path.to_str().unwrap(),
                "-O",
                "coff",
            ])
            .status()
            .expect("failed executing windres");
        assert!(status.success(), "windres failed compiling app_icon.rc");
        println!("cargo:rustc-link-arg-bins={}", obj_path.display());
    } else if target_env == "msvc" {
        let res_path = out_dir.join("app_icon.res");
        let rc_exe = find_msvc_rc().expect("Windows SDK rc.exe not found");
        let status = Command::new(&rc_exe)
            .args([
                "/nologo",
                "/fo",
                res_path.to_str().unwrap(),
                rc_path.to_str().unwrap(),
            ])
            .status()
            .expect("failed executing rc.exe");
        assert!(status.success(), "rc.exe failed compiling app_icon.rc");
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
    }
}

fn find_windres() -> Option<PathBuf> {
    for cand in ["x86_64-w64-mingw32-windres", "windres"] {
        if Command::new(cand).arg("--version").output().is_ok() {
            return Some(PathBuf::from(cand));
        }
    }
    None
}

fn find_msvc_rc() -> Option<PathBuf> {
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }
    let kits_root = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = std::fs::read_dir(kits_root) {
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for ver_dir in versions {
            let candidate = ver_dir.join("x64").join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}
