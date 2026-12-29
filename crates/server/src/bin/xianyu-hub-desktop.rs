//! Windows 原生桌面应用壳程序（`xianyu-hub-desktop.exe`，基于 WebView2 + `tao`/`wry`）。
//!
//! - 编译为 `windows_subsystem = "windows"`，双击桌面图标直接弹出真正的独立原生 Windows 桌面窗口
//!   （带蓝色小鱼标题栏与任务栏图标，无浏览器地址栏、无标签页、绝不弹出 Chrome/Edge 网页）；
//! - 单实例窗口守护：若桌面窗口已打开，再次双击图标自动将现有窗口置顶激活；
//! - 后台托管解耦：自动拉起同目录 `xianyu-hub.exe desktop --no-browser` 本地服务，关闭窗口时后台自动发货继续运行，
//!   在界面右上角点击「运行环境 -> 退出本地后台服务」可同时关闭窗口与本地服务；
//! - 支持 `--no-browser` 参数用于 CI/自动化无头烟雾测试。

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
#[cfg(windows)]
const WINDOW_TITLE: &str = "Xianyu Hub";
#[cfg(windows)]
const WINDOW_CLASS_NAME: &str = "XianyuHubDesktopWindowClass";
#[cfg(windows)]
const APP_ICON_PNG: &[u8] = include_bytes!("../../web/icon.png");
#[cfg(windows)]
const WEBVIEW2_DOWNLOAD_URL: &str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";

fn main() {
    let extra_args: Vec<String> = std::env::args().skip(1).collect();
    let headless_mode = has_no_browser_flag(&extra_args);
    let custom_dir = extract_data_dir_arg(&extra_args).or_else(|| {
        std::env::var("XIANYU_DESKTOP__DATA_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });
    let root_dir = resolve_root_dir(custom_dir.as_deref());
    let data_dir = root_dir.join("data");
    let logs_dir = data_dir.join("logs");
    let port_file = data_dir.join("desktop.port");
    let _ = std::fs::create_dir_all(&logs_dir);

    // 1. 原生桌面窗口单实例互斥：若已有窗口打开，直接置顶激活并退出（绝不重复开窗或弹网页）
    #[cfg(windows)]
    let single_instance_mutex = if !headless_mode && custom_dir.is_none() {
        match acquire_window_mutex() {
            WindowMutexState::Acquired(guard) => Some(guard),
            WindowMutexState::AlreadyRunning => {
                focus_existing_desktop_window();
                return;
            }
        }
    } else {
        None
    };

    // 2. 确保本地后台服务 `xianyu-hub.exe desktop --no-browser` 已运行且健康就绪
    let local_url = match ensure_backend_running(&port_file, &logs_dir, &extra_args) {
        Ok(url) => url,
        Err(msg) => {
            if !headless_mode {
                show_error_dialog("Xianyu Hub 启动异常", &msg);
            } else {
                eprintln!("Xianyu Hub startup failed: {msg}");
            }
            std::process::exit(1);
        }
    };

    // CI 无头烟雾测试模式：确认本地后台健康存活后立即返回
    if headless_mode {
        return;
    }

    // 3. 在 Windows 上打开真正的原生 WebView2 桌面应用窗口
    #[cfg(windows)]
    {
        let webview_data_dir = root_dir.join("webview2-data");
        run_native_desktop_window(&local_url, &webview_data_dir, single_instance_mutex);
    }

    #[cfg(not(windows))]
    {
        let _ = open_external_url(&local_url);
    }
}

/// 若本地后台尚未启动，以无黑窗方式启动 `xianyu-hub.exe desktop --no-browser` 并等待 `/healthz` 就绪。
fn ensure_backend_running(
    port_file: &Path,
    logs_dir: &Path,
    extra_args: &[String],
) -> Result<String, String> {
    if let Some(existing_url) = probe_running_sync(port_file) {
        return Ok(existing_url);
    }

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
    if !has_no_browser_flag(extra_args) {
        cmd.arg("--no-browser");
    }
    for arg in extra_args {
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

    let mut child = cmd.spawn().map_err(|err| {
        format!(
            "无法启动本地主程序（{}）：{}\n\n请检查杀毒软件是否误拦截，或重新运行安装包修复。",
            core_exe.display(),
            err
        )
    })?;

    // 最长等待 12 秒确认本地服务就绪；若提前异常退出则立即带日志摘要报错
    for _ in 0..80 {
        if let Some(url) = probe_running_sync(port_file) {
            return Ok(url);
        }
        if let Ok(Some(status)) = child.try_wait() {
            if let Some(url) = probe_running_sync(port_file) {
                return Ok(url);
            }
            let log_tail = read_log_tail(&log_path, 12);
            return Err(format!(
                "本地后台服务启动后提前退出（退出码：{:?}）。\n\n日志摘要：\n{}\n\n完整日志：{}",
                status.code(),
                if log_tail.is_empty() {
                    "（无日志输出，请检查是否被杀毒软件拦截）"
                } else {
                    &log_tail
                },
                log_path.display()
            ));
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    let log_tail = read_log_tail(&log_path, 12);
    Err(format!(
        "等待本地后台服务就绪超时（12 秒）。\n\n日志摘要：\n{}\n\n完整日志：{}",
        if log_tail.is_empty() {
            "（暂无日志输出）"
        } else {
            &log_tail
        },
        log_path.display()
    ))
}

#[cfg(windows)]
#[derive(Debug)]
enum AppEvent {
    Quit,
}

#[cfg(windows)]
fn run_native_desktop_window(
    local_url: &str,
    webview_data_dir: &Path,
    single_instance_mutex: Option<WindowMutexGuard>,
) {
    use tao::dpi::{LogicalSize, PhysicalPosition, PhysicalSize};
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::platform::windows::WindowBuilderExtWindows;
    use tao::window::WindowBuilder;
    use wry::{NewWindowResponse, WebContext, WebViewBuilder, WebViewBuilderExtWindows};

    // 1. 校验 Windows 系统已具备 Microsoft Edge WebView2 运行时（Win10/11 均自带）
    if wry::webview_version().is_err() {
        let open_download = show_yes_no_dialog(
            "缺少桌面运行组件（WebView2）",
            "您的系统尚未安装微软官方桌面组件「Microsoft Edge WebView2 运行时」，因此暂时无法显示原生桌面窗口。\n\n点击「是」将打开微软官方安装程序下载页（安装后重新打开 Xianyu Hub 即可）；\n点击「否」将临时在默认浏览器中打开本地控制台。",
        );
        if open_download {
            let _ = open_external_url(WEBVIEW2_DOWNLOAD_URL);
        } else {
            let _ = open_external_url(local_url);
        }
        return;
    }

    let _ = std::fs::create_dir_all(webview_data_dir);

    let event_loop = EventLoopBuilder::<AppEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let app_icon = load_app_icon();
    let window = match WindowBuilder::new()
        .with_title(WINDOW_TITLE)
        .with_window_classname(WINDOW_CLASS_NAME)
        .with_inner_size(LogicalSize::new(1320.0_f64, 860.0_f64))
        .with_min_inner_size(LogicalSize::new(800.0_f64, 540.0_f64))
        .with_window_icon(app_icon.clone())
        .with_taskbar_icon(app_icon)
        .with_visible(false)
        .build(&event_loop)
    {
        Ok(w) => w,
        Err(err) => {
            show_error_dialog("Xianyu Hub 窗口创建失败", &format!("无法创建桌面窗口：{err}"));
            return;
        }
    };

    // 根据主显示器实际 DPI 与可用空间自适应缩放并严格居中，避免在 1080p@150% / 1366x768@125% 笔记本上被任务栏遮挡
    if let Some(monitor) = window.primary_monitor().or_else(|| window.current_monitor()) {
        let scale = monitor.scale_factor().max(1.0);
        let mon_size = monitor.size();
        let mon_pos = monitor.position();
        let logical_w = mon_size.width as f64 / scale;
        let logical_h = mon_size.height as f64 / scale;
        let target_w = 1320.0_f64.min((logical_w * 0.90).max(800.0));
        let target_h = 860.0_f64.min((logical_h * 0.84).max(540.0));
        let phys_w = (target_w * scale).round().max(1.0) as u32;
        let phys_h = (target_h * scale).round().max(1.0) as u32;
        window.set_inner_size(PhysicalSize::new(phys_w, phys_h));
        let outer = window.outer_size();
        let x = mon_pos.x + ((mon_size.width as i32 - outer.width as i32) / 2).max(0);
        let y = mon_pos.y + ((mon_size.height as i32 - outer.height as i32) / 2).max(0);
        window.set_outer_position(PhysicalPosition::new(x, y));
    }

    let allowed_origin = local_url.trim_end_matches('/').to_owned();
    let nav_origin = allowed_origin.clone();
    let ipc_origin = allowed_origin.clone();

    let mut web_context = WebContext::new(Some(webview_data_dir.to_path_buf()));
    let webview = match WebViewBuilder::new_with_web_context(&mut web_context)
        .with_url(local_url)
        .with_background_color((245, 245, 247, 255))
        .with_devtools(false)
        .with_browser_accelerator_keys(false)
        .with_navigation_handler(move |target_url| {
            if is_allowed_local_navigation(&target_url, &nav_origin) {
                true
            } else {
                if let Some(safe_url) = validate_external_https_url(&target_url) {
                    let _ = open_external_url(&safe_url);
                }
                false
            }
        })
        .with_new_window_req_handler(move |target_url, _features| {
            if let Some(safe_url) = validate_external_https_url(&target_url) {
                let _ = open_external_url(&safe_url);
            }
            NewWindowResponse::Deny
        })
        .with_ipc_handler(move |req| {
            if is_allowed_local_navigation(&req.uri().to_string(), &ipc_origin)
                && req.body().trim() == "quit_app"
            {
                let _ = proxy.send_event(AppEvent::Quit);
            }
        })
        .build(&window)
    {
        Ok(wv) => wv,
        Err(err) => {
            show_error_dialog(
                "Xianyu Hub 桌面组件初始化失败",
                &format!(
                    "WebView2 桌面渲染引擎初始化失败：{err}\n\n请确认系统已安装 Microsoft Edge WebView2 运行时后重试。"
                ),
            );
            return;
        }
    };

    window.set_visible(true);
    window.set_focus();

    let mut webview_holder = Some(webview);
    let mut window_holder = Some(window);
    let mut context_holder = Some(web_context);
    let mut mutex_holder = single_instance_mutex;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            }
            | Event::UserEvent(AppEvent::Quit) => {
                // 严格按 WebView -> Window -> WebContext -> Mutex 顺序释放 COM/Win32 资源
                let _ = webview_holder.take();
                let _ = window_holder.take();
                let _ = context_holder.take();
                let _ = mutex_holder.take();
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}

#[cfg(windows)]
fn load_app_icon() -> Option<tao::window::Icon> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(APP_ICON_PNG));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::ALPHA);
    let mut reader = decoder.read_info().ok()?;
    let buf_size = reader.output_buffer_size()?;
    let mut buf = vec![0u8; buf_size];
    let info = reader.next_frame(&mut buf).ok()?;
    if info.color_type != png::ColorType::Rgba {
        return None;
    }
    let bytes = buf[..info.buffer_size()].to_vec();
    tao::window::Icon::from_rgba(bytes, info.width, info.height).ok()
}

/// 严格白名单校验桌面 WebView 内允许加载的地址，仅放行本机后端同源 URL，防止跳转外部网页。
#[cfg(any(windows, test))]
fn is_allowed_local_navigation(target_url: &str, allowed_origin: &str) -> bool {
    if target_url == "about:blank" {
        return true;
    }
    let origin = allowed_origin.trim_end_matches('/');
    if target_url == origin {
        return true;
    }
    match target_url.strip_prefix(origin) {
        Some(rest) => {
            rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('#')
        }
        None => false,
    }
}

/// 严格校验外链 URL 后才允许交给系统 `ShellExecuteW` 打开，防止畸形链接或协议注入。
#[cfg(any(windows, test))]
fn validate_external_https_url(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 2048 {
        return None;
    }
    if raw
        .chars()
        .any(|c| c.is_ascii_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '\\'))
    {
        return None;
    }
    let parsed = url::Url::parse(raw).ok()?;
    if parsed.scheme() != "https" || parsed.host().is_none() {
        return None;
    }
    Some(parsed.as_str().to_owned())
}

fn has_no_browser_flag(args: &[String]) -> bool {
    args.iter().any(|a| a == "--no-browser")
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

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
struct WindowMutexGuard {
    handle: *mut core::ffi::c_void,
}

#[cfg(windows)]
impl Drop for WindowMutexGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
        }
        unsafe {
            if !self.handle.is_null() {
                CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
enum WindowMutexState {
    Acquired(WindowMutexGuard),
    AlreadyRunning,
}

#[cfg(windows)]
fn acquire_window_mutex() -> WindowMutexState {
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(
            lp_mutex_attributes: *mut core::ffi::c_void,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> *mut core::ffi::c_void;
        fn GetLastError() -> u32;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }
    const ERROR_ALREADY_EXISTS: u32 = 183;
    let name = to_wide("Local\\XianyuHubDesktopWindowMutex");
    unsafe {
        let handle = CreateMutexW(core::ptr::null_mut(), 0, name.as_ptr());
        if handle.is_null() {
            return WindowMutexState::Acquired(WindowMutexGuard {
                handle: core::ptr::null_mut(),
            });
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            WindowMutexState::AlreadyRunning
        } else {
            WindowMutexState::Acquired(WindowMutexGuard { handle })
        }
    }
}

#[cfg(windows)]
fn focus_existing_desktop_window() {
    #[link(name = "user32")]
    extern "system" {
        fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> *mut core::ffi::c_void;
        fn ShowWindow(hwnd: *mut core::ffi::c_void, n_cmd_show: i32) -> i32;
        fn SetForegroundWindow(hwnd: *mut core::ffi::c_void) -> i32;
        fn IsIconic(hwnd: *mut core::ffi::c_void) -> i32;
    }
    const SW_RESTORE: i32 = 9;
    const SW_SHOW: i32 = 5;
    let class_name = to_wide(WINDOW_CLASS_NAME);
    let title = to_wide(WINDOW_TITLE);
    for _ in 0..20 {
        let hwnd = unsafe { FindWindowW(class_name.as_ptr(), title.as_ptr()) };
        if !hwnd.is_null() {
            unsafe {
                if IsIconic(hwnd) != 0 {
                    ShowWindow(hwnd, SW_RESTORE);
                } else {
                    ShowWindow(hwnd, SW_SHOW);
                }
                SetForegroundWindow(hwnd);
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn open_external_url(url: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    {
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
        let op = to_wide("open");
        let target = to_wide(url);
        const SW_SHOWNORMAL: i32 = 1;
        let res = unsafe {
            ShellExecuteW(
                core::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if res > 32 {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("ShellExecuteW failed with code {res}"),
            ))
        }
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(url).spawn().map(|_| ())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open").arg(url).spawn().map(|_| ())
    }
}

#[cfg(windows)]
fn show_error_dialog(title: &str, message: &str) {
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            utype: u32,
        ) -> i32;
    }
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

#[cfg(windows)]
fn show_yes_no_dialog(title: &str, message: &str) -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            utype: u32,
        ) -> i32;
    }
    let w_text = to_wide(message);
    let w_title = to_wide(title);
    const MB_YESNO: u32 = 0x0000_0004;
    const MB_ICONINFORMATION: u32 = 0x0000_0040;
    const IDYES: i32 = 6;
    unsafe {
        MessageBoxW(
            core::ptr::null_mut(),
            w_text.as_ptr(),
            w_title.as_ptr(),
            MB_YESNO | MB_ICONINFORMATION,
        ) == IDYES
    }
}

#[cfg(not(windows))]
fn show_error_dialog(title: &str, message: &str) {
    eprintln!("{title}: {message}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigation_whitelist_allows_only_exact_local_origin() {
        let origin = "http://127.0.0.1:18080";
        assert!(is_allowed_local_navigation("http://127.0.0.1:18080", origin));
        assert!(is_allowed_local_navigation("http://127.0.0.1:18080/", origin));
        assert!(is_allowed_local_navigation("http://127.0.0.1:18080/?invite=ABC", origin));
        assert!(is_allowed_local_navigation("http://127.0.0.1:18080/#dashboard", origin));
        assert!(is_allowed_local_navigation("about:blank", origin));

        assert!(!is_allowed_local_navigation("http://127.0.0.1:18080.evil.com/", origin));
        assert!(!is_allowed_local_navigation("http://127.0.0.1:18081/", origin));
        assert!(!is_allowed_local_navigation("https://yubot.xxbot.org/", origin));
        assert!(!is_allowed_local_navigation("file:///C:/Windows/System32", origin));
        assert!(!is_allowed_local_navigation("javascript:alert(1)", origin));
    }

    #[test]
    fn external_https_url_validation_blocks_malformed_or_non_https() {
        assert_eq!(
            validate_external_https_url("https://go.microsoft.com/fwlink/p/?LinkId=2124703")
                .as_deref(),
            Some("https://go.microsoft.com/fwlink/p/?LinkId=2124703")
        );
        assert!(validate_external_https_url("https://").is_none());
        assert!(validate_external_https_url("http://example.com").is_none());
        assert!(validate_external_https_url("file:///C:/Windows/win.ini").is_none());
        assert!(validate_external_https_url("https://example.com/a b").is_none());
        assert!(validate_external_https_url("https://example.com/\"--flag").is_none());
        assert!(validate_external_https_url("https://example.com/\\evil").is_none());
        assert!(validate_external_https_url(&format!("https://example.com/{}", "a".repeat(2050))).is_none());
    }

    #[test]
    fn cli_arg_helpers_parse_correctly() {
        let args = vec![
            "--data-dir".to_owned(),
            "C:\\tmp\\xh".to_owned(),
            "--no-browser".to_owned(),
        ];
        assert!(has_no_browser_flag(&args));
        assert_eq!(extract_data_dir_arg(&args).as_deref(), Some("C:\\tmp\\xh"));
    }
}
