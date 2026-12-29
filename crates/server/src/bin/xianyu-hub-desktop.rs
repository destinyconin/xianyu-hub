//! Windows 无黑窗桌面启动器（`xianyu-hub-desktop.exe`，零外部依赖，体积极小）。
//!
//! - 编译为 `windows_subsystem = "windows"`，双击桌面图标启动时完全无闪烁黑框；
//! - 若本机已有正在运行的 `xianyu-hub` 桌面实例，直接唤起独立应用窗口并退出；
//! - 否则以后台无窗方式拉起同目录 `xianyu-hub.exe desktop`，并将运行日志写入本地日志目录（>10MB 自动截断）。

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

fn main() {
    let extra_args: Vec<String> = std::env::args().skip(1).collect();
    let custom_dir = extract_data_dir_arg(&extra_args)
        .or_else(|| std::env::var("XIANYU_DESKTOP__DATA_DIR").ok());
    let root_dir = resolve_root_dir(custom_dir.as_deref());
    let data_dir = root_dir.join("data");
    let logs_dir = data_dir.join("logs");
    let port_file = data_dir.join("desktop.port");
    let _ = std::fs::create_dir_all(&logs_dir);

    // 1. 单实例检测：已运行则通过系统默认浏览器直接打开控制台（带 3 秒防抖，绝不连开标签）
    if let Some(existing_url) = probe_running_sync(&port_file) {
        launch_window(&existing_url, &data_dir);
        return;
    }

    // 2. 启动同目录主程序 `xianyu-hub.exe desktop`（无黑窗，日志重定向至本地文件）
    let exe_name = if cfg!(windows) {
        "xianyu-hub.exe"
    } else {
        "xianyu-hub"
    };
    let core_exe: PathBuf = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(exe_name)))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(exe_name));

    let log_path = logs_dir.join("desktop-server.log");
    truncate_log_if_large(&log_path);

    let mut cmd = Command::new(&core_exe);
    cmd.arg("desktop");
    for arg in &extra_args {
        cmd.arg(arg);
    }

    if let Ok(log_file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        if let Ok(err_file) = log_file.try_clone() {
            cmd.stdout(Stdio::from(log_file))
                .stderr(Stdio::from(err_file));
        }
    } else {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }
    cmd.stdin(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            show_error_dialog(
                "Xianyu Hub 启动失败",
                &format!(
                    "无法启动主程序（{}）：{}\n\n请检查杀毒软件是否误拦截，或重新运行安装包修复。",
                    core_exe.display(),
                    err
                ),
            );
            return;
        }
    };

    // 启动看护：等待最多 10 秒确认主服务真正就绪并稳定运行；若意外提前退出则弹出可读错误详情
    for _ in 0..65 {
        if let Ok(Some(status)) = child.try_wait() {
            if probe_running_sync(&port_file).is_some() {
                return;
            }
            let log_tail = read_log_tail(&log_path, 12);
            show_error_dialog(
                "Xianyu Hub 启动异常",
                &format!(
                    "本地后台服务启动后提前退出（退出码：{:?}）。\n\n日志摘要：\n{}\n\n完整日志：{}",
                    status.code(),
                    if log_tail.is_empty() {
                        "（无日志输出，请检查是否被杀毒软件拦截）"
                    } else {
                        &log_tail
                    },
                    log_path.display()
                ),
            );
            return;
        }
        if probe_running_sync(&port_file).is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn read_log_tail(path: &Path, max_lines: usize) -> String {
    let Ok(content) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

fn extract_data_dir_arg(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if let Some(val) = args[i].strip_prefix("--data-dir=") {
            if !val.trim().is_empty() {
                return Some(val.trim().to_owned());
            }
        } else if args[i] == "--data-dir" {
            if let Some(next) = args.get(i + 1) {
                if !next.trim().is_empty() {
                    return Some(next.trim().to_owned());
                }
            }
        }
        i += 1;
    }
    None
}

fn truncate_log_if_large(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() > MAX_LOG_BYTES {
            let _ = std::fs::write(path, b"");
        }
    }
}

fn resolve_root_dir(custom: Option<&str>) -> PathBuf {
    if let Some(dir) = custom.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return PathBuf::from(local).join("XianyuHub");
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile).join("XianyuHub");
            }
        }
        PathBuf::from(".").join("xianyu-hub-local")
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("xianyu-hub");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("xianyu-hub");
            }
        }
        PathBuf::from(".").join("data-desktop")
    }
}

fn probe_running_sync(port_file: &Path) -> Option<String> {
    let port: u16 = std::fs::read_to_string(port_file)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(400)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));
    let req = format!(
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    if resp.contains("200 OK")
        && resp.contains("\"status\":\"ok\"")
        && resp.contains("\"desktop_mode\":true")
    {
        Some(format!("http://127.0.0.1:{port}"))
    } else {
        None
    }
}

fn should_open_browser_now(data_dir: &Path) -> bool {
    let stamp_path = data_dir.join("last-open.ts");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if let Ok(raw) = std::fs::read_to_string(&stamp_path) {
        if let Ok(prev) = raw.trim().parse::<u64>() {
            if now.saturating_sub(prev) < 3_000 {
                return false;
            }
        }
    }
    let _ = std::fs::create_dir_all(data_dir);
    let _ = std::fs::write(&stamp_path, now.to_string());
    true
}

fn launch_window(url: &str, data_dir: &Path) {
    if !url.starts_with("http://127.0.0.1:") && !url.starts_with("http://localhost:") {
        return;
    }
    if !should_open_browser_now(data_dir) {
        return;
    }
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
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
        let to_wide = |s: &str| -> Vec<u16> {
            OsStr::new(s)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        };
        let op = to_wide("open");
        let target = to_wide(url);
        const SW_SHOWNORMAL: i32 = 1;
        unsafe {
            let _ = ShellExecuteW(
                core::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                SW_SHOWNORMAL,
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

#[cfg(windows)]
fn show_error_dialog(title: &str, message: &str) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            utype: u32,
        ) -> i32;
    }
    let to_wide = |s: &str| -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let w_text = to_wide(message);
    let w_title = to_wide(title);
    const MB_ICONERROR: u32 = 0x0000_0010;
    unsafe {
        MessageBoxW(
            core::ptr::null_mut(),
            w_text.as_ptr(),
            w_title.as_ptr(),
            MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
fn show_error_dialog(title: &str, message: &str) {
    eprintln!("{title}: {message}");
}
