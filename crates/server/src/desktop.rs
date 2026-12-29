//! 桌面本地安装版（Windows EXE）核心运行时：
//!
//! 1. **本地数据隔离**：数据库（SQLite WAL）、加密主密钥（`master.key`）与运行日志全部保存在本机目录
//!    （Windows 默认 `%LOCALAPPDATA%\XianyuHub\data`），绝不向中心服务器上传任何业务数据；
//! 2. **中心注册与鉴权代理（`RemoteAuthClient`）**：仅注册（校验中心服务器管理员发放的邀请码）、
//!    登录、会话有效性复核、改密与登出通过 HTTPS 连接中心服务器（默认 `https://yubot.xxbot.org`）；
//! 3. **动态 Sidecar 热切换（`DynamicSessionRefresher`）**：支持一键安装完本地 Python 与扫码依赖后
//!    无需重启主程序，立即热启动本地扫码 Sidecar；
//! 4. **本机运行环境检测与一键下载安装（`DesktopEnvManager`）**：自动检测浏览器（Edge/Chrome）、
//!    Python 3.10+、扫码核心依赖与可选 Playwright 浏览器内核，并在缺失时提供一键下载安装与实时日志。

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use dashmap::DashMap;
use rand::RngCore;
use reqwest::header::{COOKIE, SET_COOKIE};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(windows)]
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, BufReader};
#[cfg(windows)]
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use url::Url;
use xh_domain::account::ProxyConfig;
use xh_domain::crypto::Crypto;
use xh_domain::ids::AccountId;
use xh_domain::secret::SecretString;
use xh_domain::time::now_ms;
use xh_protocol::AccountContext;
use xh_session_keeper::manual::ManualCookieRefresher;
use xh_session_keeper::sidecar::{HttpSidecarRefresher, SidecarClientConfig};
use xh_session_keeper::{QrCodeChallenge, QrPollStatus, RefreshOutcome, SessionError, SessionRefresher};

use crate::api::auth::SESSION_COOKIE_NAME;
use crate::api::error::ApiError;

/// 内嵌官方扫码 Sidecar 脚本，确保独立单文件 EXE 也可离线/本地自解压运行。
pub const EMBEDDED_QR_SIDECAR_PY: &str = include_str!("../../../sidecar/qr_sidecar.py");

/// Windows 嵌入式 Python 3.12.8 官方包地址与官方 SHA-256 校验值。
#[cfg(windows)]
const PYTHON_EMBED_URLS: &[&str] = &[
    "https://mirrors.huaweicloud.com/python/3.12.8/python-3.12.8-embed-amd64.zip",
    "https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip",
];

#[cfg(windows)]
const PYTHON_EMBED_SHA256: &str =
    "8d3f33be9eb810f23c102f08475af2854e50484b8e4e06275e937be61ce3d2fb";

#[cfg(windows)]
const GET_PIP_URLS: &[&str] = &[
    "https://bootstrap.pypa.io/get-pip.py",
    "https://mirrors.aliyun.com/pypi/get-pip.py",
];

const MAX_DESKTOP_LOG_BYTES: u64 = 10 * 1024 * 1024;

const SIDECAR_CORE_PACKAGES: &[&str] = &[
    "fastapi>=0.115.0",
    "uvicorn[standard]>=0.32.0",
    "httpx[socks]>=0.27.0",
    "qrcode[pil]>=7.4.2",
];

const PYPI_TSINGHUA_INDEX: &str = "https://pypi.tuna.tsinghua.edu.cn/simple";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 在 Windows 上为子进程附加 `CREATE_NO_WINDOW`，防止弹出黑色控制台窗口。
#[cfg(windows)]
fn hide_console(cmd: &mut Command) -> &mut Command {
    cmd.creation_flags(CREATE_NO_WINDOW)
}

#[cfg(not(windows))]
fn hide_console(cmd: &mut Command) -> &mut Command {
    cmd
}

// =========================================================================
// 1. 动态热切换 SessionRefresher
// =========================================================================

pub struct DynamicSessionRefresher {
    inner: RwLock<Arc<dyn SessionRefresher>>,
    enabled: AtomicBool,
}

impl DynamicSessionRefresher {
    pub fn new(initial: Arc<dyn SessionRefresher>, enabled: bool) -> Self {
        Self {
            inner: RwLock::new(initial),
            enabled: AtomicBool::new(enabled),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub fn set_refresher(&self, refresher: Arc<dyn SessionRefresher>, enabled: bool) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        *guard = refresher;
        self.enabled.store(enabled, Ordering::Release);
    }

    fn current(&self) -> Arc<dyn SessionRefresher> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[async_trait]
impl SessionRefresher for DynamicSessionRefresher {
    fn kind(&self) -> &'static str {
        self.current().kind()
    }

    async fn refresh_cookie(&self, ctx: &AccountContext) -> Result<RefreshOutcome, SessionError> {
        self.current().refresh_cookie(ctx).await
    }

    async fn start_qr_login(
        &self,
        account_id: AccountId,
        proxy: &ProxyConfig,
    ) -> Result<QrCodeChallenge, SessionError> {
        self.current().start_qr_login(account_id, proxy).await
    }

    async fn poll_qr_login(&self, session_token: &str) -> Result<QrPollStatus, SessionError> {
        self.current().poll_qr_login(session_token).await
    }
}

// =========================================================================
// 2. 桌面本地路径规划与本地主密钥自动管理
// =========================================================================

#[derive(Debug, Clone)]
pub struct DesktopPaths {
    pub app_dir: PathBuf,
    pub root_dir: PathBuf,
    pub data_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub portable_python_dir: PathBuf,
    pub sidecar_venv_dir: PathBuf,
    pub playwright_browsers_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub db_path: PathBuf,
    pub master_key_path: PathBuf,
    pub port_file_path: PathBuf,
    pub lock_file_path: PathBuf,
}

impl DesktopPaths {
    pub fn resolve(custom_root: Option<&str>) -> Self {
        let app_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));

        let root_dir = if let Some(dir) = custom_root.map(str::trim).filter(|s| !s.is_empty()) {
            PathBuf::from(dir)
        } else {
            default_desktop_root_dir()
        };

        let data_dir = root_dir.join("data");
        let runtime_dir = root_dir.join("runtime");
        let portable_python_dir = runtime_dir.join("python");
        let sidecar_venv_dir = root_dir.join("sidecar-venv");
        let playwright_browsers_dir = runtime_dir.join("ms-playwright");
        let logs_dir = data_dir.join("logs");
        let db_path = data_dir.join("xianyu-hub.db");
        let master_key_path = data_dir.join("master.key");
        let port_file_path = data_dir.join("desktop.port");
        let lock_file_path = data_dir.join("desktop.lock");

        Self {
            app_dir,
            root_dir,
            data_dir,
            runtime_dir,
            portable_python_dir,
            sidecar_venv_dir,
            playwright_browsers_dir,
            logs_dir,
            db_path,
            master_key_path,
            port_file_path,
            lock_file_path,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [&self.root_dir, &self.data_dir, &self.runtime_dir, &self.logs_dir] {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("failed creating desktop directory: {}", dir.display()))?;
        }
        Ok(())
    }

    /// 读取或首次自动生成本机专属加密主密钥 `master.key`（严禁上传至中心服务器）。
    pub fn load_or_create_crypto(&self) -> Result<Crypto> {
        self.ensure_dirs()?;
        if self.master_key_path.exists() {
            let encoded = std::fs::read_to_string(&self.master_key_path).with_context(|| {
                format!("failed reading local master key: {}", self.master_key_path.display())
            })?;
            return Crypto::from_encoded_key(encoded.trim())
                .context("invalid local master.key format");
        }

        let generated = Crypto::generate_master_key();
        write_secret_file(&self.master_key_path, &generated)?;
        info!(
            path = %self.master_key_path.display(),
            "generated new local desktop master key"
        );
        Crypto::from_encoded_key(&generated).context("failed parsing generated master key")
    }

    /// 确保本机可用的 `qr_sidecar.py` 脚本路径（优先使用安装目录自带，否则释放内置脚本）。
    pub fn ensure_sidecar_script(&self) -> Result<PathBuf> {
        let bundled = self.app_dir.join("sidecar").join("qr_sidecar.py");
        if bundled.is_file() {
            return Ok(bundled);
        }
        let target_dir = self.runtime_dir.join("sidecar");
        std::fs::create_dir_all(&target_dir)?;
        let extracted = target_dir.join("qr_sidecar.py");
        let needs_write = match std::fs::read_to_string(&extracted) {
            Ok(existing) => existing != EMBEDDED_QR_SIDECAR_PY,
            Err(_) => true,
        };
        if needs_write {
            std::fs::write(&extracted, EMBEDDED_QR_SIDECAR_PY).with_context(|| {
                format!("failed writing embedded qr_sidecar.py to {}", extracted.display())
            })?;
        }
        Ok(extracted)
    }

    pub fn portable_python_exe(&self) -> PathBuf {
        #[cfg(windows)]
        {
            self.portable_python_dir.join("python.exe")
        }
        #[cfg(not(windows))]
        {
            self.portable_python_dir.join("bin").join("python3")
        }
    }

    pub fn venv_python_exe(&self) -> PathBuf {
        #[cfg(windows)]
        {
            self.sidecar_venv_dir.join("Scripts").join("python.exe")
        }
        #[cfg(not(windows))]
        {
            self.sidecar_venv_dir.join("bin").join("python")
        }
    }
}

fn default_desktop_root_dir() -> PathBuf {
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
                return PathBuf::from(home).join(".local").join("share").join("xianyu-hub");
            }
        }
        PathBuf::from(".").join("data-desktop")
    }
}

fn write_secret_file(path: &Path, content: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(content.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, content)?;
    }
    Ok(())
}

// =========================================================================
// 3. 中心注册认证服务器客户端（RemoteAuthClient）
// =========================================================================

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RemoteUser {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub role: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct RemoteLoginResult {
    pub user: RemoteUser,
    pub session_cookie: SecretString,
}

#[derive(Debug, Clone)]
pub enum RemoteMeStatus {
    Valid(RemoteUser),
    Invalid(String),
    TransientError(String),
}

#[derive(Clone)]
pub struct RemoteAuthClient {
    base_url: String,
    display_host: String,
    http: reqwest::Client,
}

impl RemoteAuthClient {
    pub fn new(base_url: &str) -> Result<Self> {
        let trimmed = base_url.trim().trim_end_matches('/').to_owned();
        let parsed = Url::parse(&trimmed).with_context(|| format!("invalid auth server url: {trimmed}"))?;
        let display_host = match parsed.port() {
            Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or(&trimmed)),
            None => parsed.host_str().unwrap_or(&trimmed).to_owned(),
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(12))
            .connect_timeout(Duration::from_secs(6))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("XianyuHub-Desktop/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .context("failed building remote auth HTTP client")?;
        Ok(Self {
            base_url: trimmed,
            display_host,
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn display_host(&self) -> &str {
        &self.display_host
    }

    /// 检测中心认证服务器连通性与延迟（ms）。
    pub async fn check_health(&self) -> Result<u64, String> {
        let start = Instant::now();
        let url = format!("{}/healthz", self.base_url);
        let resp = self
            .http
            .get(&url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| format!("无法连接注册服务器：{e}"))?;
        if !resp.status().is_success() {
            return Err(format!("注册服务器响应异常（HTTP {}）", resp.status().as_u16()));
        }
        Ok(start.elapsed().as_millis() as u64)
    }

    /// 通过中心服务器校验管理员邀请码并注册新账号（注册成功后自动注销中心临时会话，要求用户随后重新登录）。
    pub async fn register(
        &self,
        username: &str,
        password: &str,
        display_name: Option<&str>,
        email: Option<&str>,
        invite_code: &str,
    ) -> Result<RemoteUser, ApiError> {
        let url = format!("{}/api/v1/auth/register", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "username": username,
                "password": password,
                "display_name": display_name,
                "email": email,
                "invite_code": invite_code,
            }))
            .send()
            .await
            .map_err(|e| {
                ApiError::Unprocessable(format!(
                    "无法连接中心注册服务器（{}），请检查网络：{e}",
                    self.display_host
                ))
            })?;

        let status = resp.status();
        let remote_cookie = extract_session_cookie_from_headers(resp.headers());
        let body = resp.text().await.unwrap_or_default();

        if !status.is_success() {
            return Err(map_remote_error(status, &body));
        }

        // 中心 VPS 默认注册成功会签发会话 Cookie；桌面版要求「注册完成后再登录」，顺手注销临时远程会话。
        if let Some(tok) = remote_cookie {
            self.logout(&tok).await;
        }

        let parsed: Value = serde_json::from_str(&body)
            .map_err(|_| ApiError::Unprocessable("中心服务器返回格式异常".into()))?;
        let user: RemoteUser = serde_json::from_value(parsed["user"].clone())
            .map_err(|_| ApiError::Unprocessable("中心服务器未返回有效用户信息".into()))?;
        Ok(user)
    }

    /// 通过中心服务器校验用户名与密码并签发中心会话凭证。
    pub async fn login(&self, username: &str, password: &str) -> Result<RemoteLoginResult, ApiError> {
        let url = format!("{}/api/v1/auth/login", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "username": username,
                "password": password,
            }))
            .send()
            .await
            .map_err(|e| {
                ApiError::Unprocessable(format!(
                    "无法连接中心认证服务器（{}），请检查网络：{e}",
                    self.display_host
                ))
            })?;

        let status = resp.status();
        let remote_cookie = extract_session_cookie_from_headers(resp.headers());
        let body = resp.text().await.unwrap_or_default();

        if !status.is_success() {
            return Err(map_remote_error(status, &body));
        }

        let Some(tok) = remote_cookie else {
            return Err(ApiError::Unprocessable(
                "中心认证服务器未返回有效登录凭证".into(),
            ));
        };

        let parsed: Value = serde_json::from_str(&body)
            .map_err(|_| ApiError::Unprocessable("中心服务器返回格式异常".into()))?;
        let user: RemoteUser = serde_json::from_value(parsed["user"].clone())
            .map_err(|_| ApiError::Unprocessable("中心服务器未返回有效用户信息".into()))?;
        if user.status != "active" {
            return Err(ApiError::Forbidden("该账号已被管理员禁用，请联系管理员".into()));
        }

        Ok(RemoteLoginResult {
            user,
            session_cookie: SecretString::new(tok),
        })
    }

    /// 向中心服务器复核当前会话是否仍有效（用于定期复核与立即响应管理员禁用/删号）。
    pub async fn verify_me(&self, remote_session: &str) -> RemoteMeStatus {
        let url = format!("{}/api/v1/auth/me", self.base_url);
        let resp = match self
            .http
            .get(&url)
            .header(COOKIE, format!("{SESSION_COOKIE_NAME}={remote_session}"))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => return RemoteMeStatus::TransientError(e.to_string()),
        };

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();

        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            let msg = extract_remote_error_msg(&body)
                .unwrap_or_else(|| "账号会话已失效或已被管理员禁用，请重新登录".to_owned());
            return RemoteMeStatus::Invalid(msg);
        }
        if !status.is_success() {
            return RemoteMeStatus::TransientError(format!("HTTP {}", status.as_u16()));
        }

        match serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| serde_json::from_value::<RemoteUser>(v["user"].clone()).ok())
        {
            Some(u) if u.status == "active" => RemoteMeStatus::Valid(u),
            Some(_) => RemoteMeStatus::Invalid("该账号已被管理员禁用，请联系管理员".into()),
            None => RemoteMeStatus::TransientError("invalid response payload".into()),
        }
    }

    /// 通知中心服务器注销会话（尽力而为，不阻断本地登出）。
    pub async fn logout(&self, remote_session: &str) {
        let url = format!("{}/api/v1/auth/logout", self.base_url);
        let _ = self
            .http
            .post(&url)
            .header(COOKIE, format!("{SESSION_COOKIE_NAME}={remote_session}"))
            .timeout(Duration::from_secs(5))
            .send()
            .await;
    }

    /// 转发修改密码请求到中心服务器。
    pub async fn change_password(
        &self,
        remote_session: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), ApiError> {
        let url = format!("{}/api/v1/auth/password", self.base_url);
        let resp = self
            .http
            .post(&url)
            .header(COOKIE, format!("{SESSION_COOKIE_NAME}={remote_session}"))
            .json(&json!({
                "current_password": current_password,
                "new_password": new_password,
            }))
            .send()
            .await
            .map_err(|e| {
                ApiError::Unprocessable(format!(
                    "无法连接中心认证服务器（{}）：{e}",
                    self.display_host
                ))
            })?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(map_remote_error(status, &body));
        }
        Ok(())
    }
}

fn extract_session_cookie_from_headers(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let prefix = format!("{SESSION_COOKIE_NAME}=");
    for hv in headers.get_all(SET_COOKIE) {
        if let Ok(raw) = hv.to_str() {
            if let Some(rest) = raw.strip_prefix(&prefix) {
                let value = rest.split(';').next().unwrap_or("").trim();
                if !value.is_empty() {
                    return Some(value.to_owned());
                }
            }
        }
    }
    None
}

fn extract_remote_error_msg(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v["error"]["message"].as_str().map(str::to_owned))
        .filter(|s| !s.trim().is_empty())
}

fn map_remote_error(status: StatusCode, body: &str) -> ApiError {
    let msg = extract_remote_error_msg(body)
        .unwrap_or_else(|| format!("中心认证服务器返回错误（HTTP {}）", status.as_u16()));
    match status {
        StatusCode::BAD_REQUEST => ApiError::BadRequest(msg),
        StatusCode::UNAUTHORIZED => ApiError::Unauthorized(msg),
        StatusCode::FORBIDDEN => ApiError::Forbidden(msg),
        StatusCode::NOT_FOUND => ApiError::NotFound(msg),
        StatusCode::CONFLICT => ApiError::Conflict(msg),
        StatusCode::TOO_MANY_REQUESTS => ApiError::TooManyRequests(msg),
        _ => ApiError::Unprocessable(msg),
    }
}

// =========================================================================
// 4. 运行环境检测、一键下载安装与内置 Sidecar 管理器
// =========================================================================

#[derive(Debug, Clone, Serialize)]
pub struct ToolCheckItem {
    pub id: String,
    pub name: String,
    /// required | recommended | optional
    pub category: String,
    /// ready | missing | warning
    pub status: String,
    pub version: Option<String>,
    pub detail: String,
    pub path: Option<String>,
    pub can_install: bool,
    pub manual_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DesktopEnvReport {
    pub platform: String,
    pub desktop_mode: bool,
    pub auth_server_url: String,
    pub auth_server_host: String,
    pub data_dir: String,
    pub db_path: String,
    pub sidecar_running: bool,
    pub sidecar_port: u16,
    pub all_required_ready: bool,
    pub qr_ready: bool,
    pub tools: Vec<ToolCheckItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallTaskState {
    pub task_id: String,
    pub target: String,
    /// running | succeeded | failed
    pub status: String,
    pub progress: u8,
    pub message: String,
    pub logs: Vec<String>,
    pub started_at: i64,
    pub finished_at: Option<i64>,
}

pub struct DesktopEnvManager {
    pub paths: DesktopPaths,
    pub auth_client: Arc<RemoteAuthClient>,
    pub sidecar_port: u16,
    active_sidecar_port: Arc<AtomicU16>,
    sidecar_instance_id: String,
    sidecar_token: SecretString,
    sidecar_child: Arc<Mutex<Option<Child>>>,
    sidecar_start_lock: Arc<Mutex<()>>,
    #[cfg(windows)]
    sidecar_job: Option<WindowsJobObject>,
    refresher: Arc<DynamicSessionRefresher>,
    tasks: Arc<DashMap<String, InstallTaskState>>,
    install_sem: Arc<Semaphore>,
    /// 外网下载用 HTTP 客户端（强制 HTTPS 重定向策略，允许系统代理，仅 Windows 便携 Python 下载使用）。
    #[cfg(windows)]
    http: reqwest::Client,
    /// 本机回环探活用 HTTP 客户端（显式禁用代理 `.no_proxy()`，防 Clash/v2rayN 劫持 127.0.0.1）。
    loopback_http: reqwest::Client,
    shutdown_token: CancellationToken,
}

impl DesktopEnvManager {
    pub fn new(
        paths: DesktopPaths,
        auth_client: Arc<RemoteAuthClient>,
        sidecar_port: u16,
        refresher: Arc<DynamicSessionRefresher>,
        shutdown_token: CancellationToken,
    ) -> Result<Self> {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let sidecar_token = SecretString::new(hex::encode(raw));

        let mut inst_raw = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut inst_raw);
        let sidecar_instance_id = format!("xhsc_{}", hex::encode(inst_raw));

        #[cfg(windows)]
        let http = {
            let https_only_redirect = reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    attempt.error("too many redirects")
                } else if attempt.url().scheme() != "https" {
                    attempt.error("refused insecure non-HTTPS redirect during tool download")
                } else {
                    attempt.follow()
                }
            });

            reqwest::Client::builder()
                .timeout(Duration::from_secs(180))
                .connect_timeout(Duration::from_secs(15))
                .redirect(https_only_redirect)
                .user_agent(format!("XianyuHub-Desktop/{}", env!("CARGO_PKG_VERSION")))
                .build()
                .context("failed building desktop installer HTTP client")?
        };

        let loopback_http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .connect_timeout(Duration::from_secs(2))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed building desktop loopback HTTP client")?;

        Ok(Self {
            paths,
            auth_client,
            sidecar_port,
            active_sidecar_port: Arc::new(AtomicU16::new(sidecar_port)),
            sidecar_instance_id,
            sidecar_token,
            sidecar_child: Arc::new(Mutex::new(None)),
            sidecar_start_lock: Arc::new(Mutex::new(())),
            #[cfg(windows)]
            sidecar_job: WindowsJobObject::create_kill_on_close(),
            refresher,
            tasks: Arc::new(DashMap::new()),
            install_sem: Arc::new(Semaphore::new(1)),
            #[cfg(windows)]
            http,
            loopback_http,
            shutdown_token,
        })
    }

    pub fn request_shutdown(&self) {
        self.shutdown_token.cancel();
    }

    /// 全面检测本机运行所需工具、网络连通性与扫码组件状态。
    pub async fn inspect_env(&self) -> DesktopEnvReport {
        let auth_health = self.auth_client.check_health().await;
        let browser = detect_desktop_browser();
        let python_info = detect_python(&self.paths).await;
        let sidecar_py = self.resolve_ready_sidecar_python().await;
        let sidecar_port_now = self.active_sidecar_port.load(Ordering::Acquire);
        let sidecar_health = self.probe_sidecar_health(sidecar_port_now).await;
        let sidecar_running = sidecar_health.is_some() && self.refresher.is_enabled();
        let playwright_ready = if let Some(ref py) = sidecar_py {
            check_playwright_ready(py, &self.paths.playwright_browsers_dir).await
        } else {
            false
        };

        let db_size_kb = std::fs::metadata(&self.paths.db_path)
            .map(|m| m.len().div_ceil(1024))
            .unwrap_or(0);

        let mut tools = Vec::new();

        // 1. 核心本地引擎与 SQLite 数据库
        tools.push(ToolCheckItem {
            id: "core_engine".into(),
            name: "核心本地引擎与 SQLite 数据库".into(),
            category: "required".into(),
            status: "ready".into(),
            version: Some(format!("yu ·v{}", env!("CARGO_PKG_VERSION"))),
            detail: format!("所有账号、商品、卡密与订单数据均加密保存在本机（当前库大小 {} KB）", db_size_kb),
            path: Some(self.paths.db_path.display().to_string()),
            can_install: false,
            manual_url: None,
        });

        // 2. 中心注册认证服务器连通性
        let auth_ok = auth_health.is_ok();
        tools.push(ToolCheckItem {
            id: "auth_server".into(),
            name: "中心注册与认证服务器".into(),
            category: "required".into(),
            status: if auth_ok { "ready".into() } else { "warning".into() },
            version: auth_health.as_ref().ok().map(|ms| format!("{ms} ms")),
            detail: match &auth_health {
                Ok(ms) => format!(
                    "已连通 {}（延迟 {}ms），仅用于邀请码注册与账号鉴权",
                    self.auth_client.display_host(),
                    ms
                ),
                Err(err) => format!("连接异常：{}，请检查网络或代理设置", err),
            },
            path: Some(self.auth_client.base_url().to_owned()),
            can_install: false,
            manual_url: None,
        });

        // 3. 桌面渲染内核（WebView2 / Edge）
        tools.push(ToolCheckItem {
            id: "browser".into(),
            name: "桌面应用渲染内核（WebView2 / Edge）".into(),
            category: "recommended".into(),
            status: if browser.is_some() { "ready".into() } else { "missing".into() },
            version: browser.as_ref().map(|(name, _)| (*name).to_owned()),
            detail: match &browser {
                Some((name, _)) => format!("已检测到 {name}，启动时自动以原生独立桌面应用窗口运行"),
                None => "未检测到 Microsoft Edge WebView2 运行时，建议一键安装以启用原生桌面窗口".into(),
            },
            path: browser.as_ref().map(|(_, p)| p.display().to_string()),
            can_install: browser.is_none(),
            manual_url: Some("https://go.microsoft.com/fwlink/p/?LinkId=2124703".into()),
        });

        // 4. Python 3.10+ 运行环境（用于本地扫码登录）
        tools.push(ToolCheckItem {
            id: "python".into(),
            name: "Python 3 运行环境（扫码登录必备）".into(),
            category: "recommended".into(),
            status: if python_info.is_some() { "ready".into() } else { "missing".into() },
            version: python_info.as_ref().map(|p| p.version.clone()),
            detail: match &python_info {
                Some(p) if p.is_portable => format!("已就绪（内置绿色版 {}，免管理员权限）", p.version),
                Some(p) => format!("已检测到本机系统 {}，可用于运行本地扫码组件", p.version),
                None => "未检测到 Python 3.10+。点击「一键安装」将自动下载独立便携版 Python 3.12（约 15MB，无需管理员权限）".into(),
            },
            path: python_info.as_ref().map(|p| p.exe.display().to_string()),
            can_install: python_info.is_none(),
            manual_url: Some("https://www.python.org/downloads/windows/".into()),
        });

        // 5. 闲鱼扫码登录组件（FastAPI + httpx + qrcode + 本地 Sidecar 服务）
        let sidecar_status = if sidecar_running {
            "ready"
        } else if sidecar_py.is_some() {
            "warning"
        } else {
            "missing"
        };
        tools.push(ToolCheckItem {
            id: "sidecar_deps".into(),
            name: "闲鱼扫码登录组件（本地 Sidecar）".into(),
            category: "recommended".into(),
            status: sidecar_status.into(),
            version: if sidecar_running {
                Some(format!("运行中 :{}", sidecar_port_now))
            } else if sidecar_py.is_some() {
                Some("已安装（未启动）".into())
            } else {
                None
            },
            detail: if sidecar_running {
                "本地闲鱼扫码服务已就绪，添加账号时可直接生成二维码扫码登录（不依赖手动复制 Cookie）".into()
            } else if sidecar_py.is_some() {
                "扫码核心依赖已安装，但本地服务尚未启动，点击「一键安装/启动」可立即热启用".into()
            } else {
                "尚未安装扫码依赖包（fastapi / uvicorn / httpx / qrcode）。未安装时仍可使用「手动粘贴 Cookie」模式，一键安装约 20 秒即可启用扫码登录".into()
            },
            path: sidecar_py.as_ref().map(|p| p.display().to_string()),
            can_install: !sidecar_running,
            manual_url: None,
        });

        // 6. Playwright 浏览器内核（可选增强：深度自动续期兜底）
        tools.push(ToolCheckItem {
            id: "playwright".into(),
            name: "Playwright Chromium 内核（可选增强）".into(),
            category: "optional".into(),
            status: if playwright_ready { "ready".into() } else { "missing".into() },
            version: if playwright_ready { Some("已就绪".into()) } else { None },
            detail: if playwright_ready {
                "已安装 Playwright 及本地 Chromium 内核，当轻量 HTTP 续期失效时自动提供浏览器兜底续期".into()
            } else {
                "可选组件（约 160MB）。扫码登录与常规轻量续期无需此项；如需浏览器兜底续期可按需一键安装".into()
            },
            path: if playwright_ready {
                Some(self.paths.playwright_browsers_dir.display().to_string())
            } else {
                None
            },
            can_install: !playwright_ready,
            manual_url: None,
        });

        DesktopEnvReport {
            platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            desktop_mode: true,
            auth_server_url: self.auth_client.base_url().to_owned(),
            auth_server_host: self.auth_client.display_host().to_owned(),
            data_dir: self.paths.data_dir.display().to_string(),
            db_path: self.paths.db_path.display().to_string(),
            sidecar_running,
            sidecar_port: sidecar_port_now,
            all_required_ready: auth_ok,
            qr_ready: sidecar_running,
            tools,
        }
    }

    pub fn get_task(&self, task_id: &str) -> Option<InstallTaskState> {
        self.tasks.get(task_id).map(|e| e.value().clone())
    }

    pub fn list_tasks(&self) -> Vec<InstallTaskState> {
        let mut out: Vec<_> = self.tasks.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        out.truncate(10);
        out
    }

    /// 发起异步一键下载安装任务（同时只允许 1 个安装任务执行，防止并发冲突）。
    pub fn start_install_task(
        self: &Arc<Self>,
        target: &str,
    ) -> Result<InstallTaskState, ApiError> {
        let normalized = match target.trim() {
            "all" => "all",
            "python" => "python",
            "sidecar_deps" => "sidecar_deps",
            "playwright" => "playwright",
            "browser" => "browser",
            "start_sidecar" => "start_sidecar",
            other => {
                return Err(ApiError::BadRequest(format!(
                    "不支持的安装目标 `{other}`"
                )));
            }
        };

        let permit = self.install_sem.clone().try_acquire_owned().map_err(|_| {
            ApiError::Conflict("已有环境安装任务正在执行中，请等待当前任务完成".into())
        })?;

        let mut id_bytes = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut id_bytes);
        let task_id = format!("inst_{}", hex::encode(id_bytes));

        let initial = InstallTaskState {
            task_id: task_id.clone(),
            target: normalized.to_owned(),
            status: "running".into(),
            progress: 5,
            message: "正在初始化安装任务...".into(),
            logs: vec![format!("开始执行一键安装任务：{}", target_display_name(normalized))],
            started_at: now_ms(),
            finished_at: None,
        };
        self.tasks.insert(task_id.clone(), initial.clone());

        let mgr = Arc::clone(self);
        let tid = task_id.clone();
        let tgt = normalized.to_owned();
        tokio::spawn(async move {
            let _permit = permit;
            let res = mgr.execute_install(&tid, &tgt).await;
            if let Some(mut entry) = mgr.tasks.get_mut(&tid) {
                match res {
                    Ok(summary) => {
                        entry.status = "succeeded".into();
                        entry.progress = 100;
                        entry.message = summary.clone();
                        entry.logs.push(format!("完成：{summary}"));
                        entry.finished_at = Some(now_ms());
                    }
                    Err(err) => {
                        entry.status = "failed".into();
                        entry.message = err.clone();
                        entry.logs.push(format!("安装失败：{err}"));
                        entry.finished_at = Some(now_ms());
                    }
                }
            }
        });

        Ok(initial)
    }

    fn push_log(&self, task_id: &str, progress: u8, msg: impl Into<String>) {
        let text = msg.into();
        if let Some(mut entry) = self.tasks.get_mut(task_id) {
            entry.progress = progress.max(entry.progress).min(99);
            entry.message = text.clone();
            if entry.logs.len() >= 150 {
                entry.logs.remove(0);
            }
            entry.logs.push(text);
        }
    }

    async fn execute_install(&self, task_id: &str, target: &str) -> Result<String, String> {
        self.paths
            .ensure_dirs()
            .map_err(|e| format!("无法创建本地运行目录：{e}"))?;

        match target {
            "python" => {
                self.ensure_python_installed(task_id).await?;
                Ok("Python 3 运行环境已安装就绪".into())
            }
            "sidecar_deps" => {
                self.ensure_sidecar_deps_installed(task_id).await?;
                self.push_log(task_id, 88, "正在热启动本地扫码登录服务...");
                let started = self.try_start_sidecar().await?;
                if started {
                    Ok("扫码登录组件已安装并立即热启用（无需重启程序）".into())
                } else {
                    Err("扫码依赖已安装，但本地扫码服务启动超时，请查看本地日志".into())
                }
            }
            "start_sidecar" => {
                self.push_log(task_id, 40, "正在启动本地扫码登录服务...");
                let started = self.try_start_sidecar().await?;
                if started {
                    Ok("本地扫码服务已启动就绪".into())
                } else {
                    Err("尚未检测到完整的扫码依赖，请先一键安装「闲鱼扫码登录组件」".into())
                }
            }
            "playwright" => {
                let py = self.ensure_sidecar_deps_installed(task_id).await?;
                self.install_playwright_kernel(task_id, &py).await?;
                self.push_log(task_id, 92, "正在重启本地扫码服务以载入 Playwright 内核...");
                self.stop_sidecar().await;
                let _ = self.try_start_sidecar().await;
                Ok("Playwright 及 Chromium 浏览器内核已安装完成".into())
            }
            "browser" => {
                self.install_desktop_browser(task_id).await?;
                Ok("桌面渲染内核（WebView2）安装引导已执行完成".into())
            }
            "all" => {
                if detect_desktop_browser().is_none() {
                    self.push_log(task_id, 10, "未检测到 WebView2 桌面运行时，尝试引导安装...");
                    let _ = self.install_desktop_browser(task_id).await;
                }
                self.ensure_sidecar_deps_installed(task_id).await?;
                self.push_log(task_id, 90, "正在热启动本地闲鱼扫码服务...");
                let started = self.try_start_sidecar().await?;
                if started {
                    Ok("全部必备运行环境已安装就绪，扫码登录已立即启用！".into())
                } else {
                    Err("依赖安装完成，但本地扫码服务未能正常启动，请点击刷新重试".into())
                }
            }
            _ => Err("未知安装目标".into()),
        }
    }

    /// 确保可用 Python 3.10+ 已安装，返回可用于运行/安装依赖的 Python 可执行文件路径。
    async fn ensure_python_installed(&self, task_id: &str) -> Result<PythonInfo, String> {
        if let Some(found) = detect_python(&self.paths).await {
            self.push_log(
                task_id,
                25,
                format!("检测到已有 {}（{}）", found.version, found.exe.display()),
            );
            return Ok(found);
        }

        #[cfg(windows)]
        {
            self.install_portable_python_windows(task_id).await
        }
        #[cfg(not(windows))]
        {
            let _ = task_id;
            Err("当前 Linux/macOS 系统未检测到 Python 3.10+，请通过系统包管理器安装 python3 与 python3-venv 后重试".into())
        }
    }

    #[cfg(windows)]
    async fn install_portable_python_windows(&self, task_id: &str) -> Result<PythonInfo, String> {
        let zip_path = self.paths.runtime_dir.join("python-3.12.8-embed-amd64.zip");
        self.push_log(
            task_id,
            12,
            "正在下载独立便携版 Python 3.12.8（免管理员权限，约 11MB，下载后自动校验 SHA-256）...",
        );
        self.download_with_fallback(
            PYTHON_EMBED_URLS,
            &zip_path,
            Some(PYTHON_EMBED_SHA256),
            task_id,
            15,
            35,
        )
        .await?;

        self.push_log(task_id, 38, "SHA-256 校验通过，正在解压 Python 3.12.8 到本地运行目录...");
        let dst = &self.paths.portable_python_dir;
        let _ = std::fs::remove_dir_all(dst);
        std::fs::create_dir_all(dst).map_err(|e| format!("创建 Python 目录失败：{e}"))?;

        let mut cmd = Command::new("powershell.exe");
        hide_console(&mut cmd);
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Expand-Archive -LiteralPath $env:XH_ZIP -DestinationPath $env:XH_DST -Force",
        ])
        .env("XH_ZIP", &zip_path)
        .env("XH_DST", dst);
        let output = cmd
            .output()
            .await
            .map_err(|e| format!("调用 PowerShell 解压失败：{e}"))?;
        let _ = std::fs::remove_file(&zip_path);
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            let _ = std::fs::remove_dir_all(dst);
            return Err(format!("解压便携版 Python 失败：{err}"));
        }

        // 启用 embeddable Python 的 site-packages 支持（修改 python312._pth）
        let pth_file = dst.join("python312._pth");
        if pth_file.is_file() {
            let content = std::fs::read_to_string(&pth_file).unwrap_or_default();
            let mut lines: Vec<String> = content
                .lines()
                .map(|l| {
                    if l.trim() == "#import site" {
                        "import site".to_owned()
                    } else {
                        l.to_owned()
                    }
                })
                .collect();
            if !lines.iter().any(|l| l.trim() == "Lib\\site-packages") {
                lines.insert(0, "Lib\\site-packages".to_owned());
            }
            if !lines.iter().any(|l| l.trim() == "import site") {
                lines.push("import site".to_owned());
            }
            std::fs::write(&pth_file, lines.join("\r\n") + "\r\n")
                .map_err(|e| format!("配置 python312._pth 失败：{e}"))?;
        }

        let py_exe = self.paths.portable_python_exe();
        if !py_exe.is_file() {
            let _ = std::fs::remove_dir_all(dst);
            return Err("解压后未找到 python.exe，请检查杀毒软件是否误拦截".into());
        }

        // 下载并安装 pip（失败时自动清理半成品目录，确保重试不会卡死）
        let get_pip_path = self.paths.runtime_dir.join("get-pip.py");
        self.push_log(task_id, 45, "正在下载并初始化 pip 包管理器...");
        if let Err(err) = self
            .download_with_fallback(GET_PIP_URLS, &get_pip_path, None, task_id, 46, 52)
            .await
        {
            let _ = std::fs::remove_dir_all(dst);
            return Err(err);
        }

        let mut pip_cmd = Command::new(&py_exe);
        hide_console(&mut pip_cmd);
        pip_cmd.args([
            get_pip_path.to_string_lossy().as_ref(),
            "--no-warn-script-location",
            "-i",
            PYPI_TSINGHUA_INDEX,
        ]);
        let pip_out = pip_cmd
            .output()
            .await
            .map_err(|e| format!("执行 get-pip.py 失败：{e}"))?;
        if !pip_out.status.success() {
            // 回退官方 PyPI
            let mut retry_cmd = Command::new(&py_exe);
            hide_console(&mut retry_cmd);
            retry_cmd.args([
                get_pip_path.to_string_lossy().as_ref(),
                "--no-warn-script-location",
            ]);
            let retry_out = retry_cmd
                .output()
                .await
                .map_err(|e| format!("回退官方源安装 pip 失败：{e}"))?;
            if !retry_out.status.success() {
                let err = String::from_utf8_lossy(&retry_out.stderr);
                let _ = std::fs::remove_file(&get_pip_path);
                let _ = std::fs::remove_dir_all(dst);
                return Err(format!("安装 pip 失败：{}", tail_lines(&err, 6)));
            }
        }
        let _ = std::fs::remove_file(&get_pip_path);

        if !check_pip_available(&py_exe).await {
            let _ = std::fs::remove_dir_all(dst);
            return Err("便携版 Python 安装后 pip 自检未通过，请重试".into());
        }

        let ver = query_python_version(&py_exe)
            .await
            .unwrap_or_else(|| "Python 3.12.8".into());
        self.push_log(task_id, 56, format!("便携版 {ver} 与 pip 安装完成"));
        Ok(PythonInfo {
            exe: py_exe,
            version: ver,
            is_portable: true,
        })
    }

    /// 确保独立 Sidecar Python 环境与扫码核心依赖全部就绪，返回可执行 Python 路径。
    async fn ensure_sidecar_deps_installed(&self, task_id: &str) -> Result<PathBuf, String> {
        let py_info = self.ensure_python_installed(task_id).await?;

        // 便携版 Python 本身即为独立隔离环境；系统 Python 则创建专属 sidecar-venv 避免污染系统包
        let target_py = if py_info.is_portable {
            py_info.exe.clone()
        } else {
            let venv_py = self.paths.venv_python_exe();
            let venv_healthy = venv_py.is_file() && check_pip_available(&venv_py).await;
            if venv_healthy {
                venv_py
            } else {
                let _ = std::fs::remove_dir_all(&self.paths.sidecar_venv_dir);
                self.push_log(task_id, 58, "正在创建独立本地虚拟环境（sidecar-venv）...");
                let mut cmd = Command::new(&py_info.exe);
                hide_console(&mut cmd);
                cmd.args(["-m", "venv", self.paths.sidecar_venv_dir.to_string_lossy().as_ref()]);
                let out = cmd
                    .output()
                    .await
                    .map_err(|e| format!("创建 Python 虚拟环境失败：{e}"))?;
                let created_ok = out.status.success()
                    && venv_py.is_file()
                    && check_pip_available(&venv_py).await;
                if created_ok {
                    venv_py
                } else {
                    let err = String::from_utf8_lossy(&out.stderr);
                    let _ = std::fs::remove_dir_all(&self.paths.sidecar_venv_dir);
                    #[cfg(windows)]
                    {
                        self.push_log(
                            task_id,
                            60,
                            format!(
                                "本机系统 Python 虚拟环境不可用（{}），自动切换下载独立便携版 Python 3.12...",
                                tail_lines(&err, 2)
                            ),
                        );
                        self.install_portable_python_windows(task_id).await?.exe
                    }
                    #[cfg(not(windows))]
                    {
                        return Err(format!("创建 Python 虚拟环境失败：{}", tail_lines(&err, 5)));
                    }
                }
            }
        };

        if check_sidecar_imports(&target_py).await {
            self.push_log(task_id, 82, "扫码核心依赖包已完整安装");
            return Ok(target_py);
        }

        self.push_log(
            task_id,
            64,
            "正在安装闲鱼扫码登录组件（fastapi / uvicorn / httpx / qrcode），优先使用国内镜像...",
        );
        self.pip_install_with_mirror(&target_py, SIDECAR_CORE_PACKAGES, task_id, 66, 84)
            .await?;

        if !check_sidecar_imports(&target_py).await {
            return Err("依赖安装完成但模块自检未通过，请重试或检查杀毒软件拦截".into());
        }
        Ok(target_py)
    }

    async fn install_playwright_kernel(
        &self,
        task_id: &str,
        target_py: &Path,
    ) -> Result<(), String> {
        self.push_log(task_id, 30, "正在安装 playwright Python 包...");
        self.pip_install_with_mirror(target_py, &["playwright>=1.49.0"], task_id, 35, 55)
            .await?;

        std::fs::create_dir_all(&self.paths.playwright_browsers_dir)
            .map_err(|e| format!("创建 Playwright 目录失败：{e}"))?;

        self.push_log(
            task_id,
            58,
            "正在下载 Chromium 浏览器内核（约 160MB，优先使用国内镜像，请耐心等待）...",
        );
        let mirror_ok = self
            .run_command_streaming(
                target_py,
                &["-m", "playwright", "install", "chromium"],
                &[
                    (
                        "PLAYWRIGHT_BROWSERS_PATH",
                        self.paths.playwright_browsers_dir.to_string_lossy().as_ref(),
                    ),
                    (
                        "PLAYWRIGHT_DOWNLOAD_HOST",
                        "https://npmmirror.com/mirrors/playwright/",
                    ),
                ],
                task_id,
                60,
                88,
            )
            .await;

        if mirror_ok.is_err() {
            self.push_log(task_id, 72, "国内镜像下载失败，自动回退 Playwright 官方源重试...");
            self.run_command_streaming(
                target_py,
                &["-m", "playwright", "install", "chromium"],
                &[(
                    "PLAYWRIGHT_BROWSERS_PATH",
                    self.paths.playwright_browsers_dir.to_string_lossy().as_ref(),
                )],
                task_id,
                74,
                90,
            )
            .await?;
        }
        Ok(())
    }

    async fn install_desktop_browser(&self, task_id: &str) -> Result<(), String> {
        if let Some((name, _)) = detect_desktop_browser() {
            self.push_log(task_id, 80, format!("本机已安装 {name}"));
            return Ok(());
        }
        #[cfg(windows)]
        {
            self.push_log(task_id, 30, "尝试通过 Windows winget 一键安装 Microsoft Edge WebView2 运行时...");
            let mut cmd = Command::new("winget");
            hide_console(&mut cmd);
            cmd.args([
                "install",
                "--id",
                "Microsoft.EdgeWebView2Runtime",
                "--silent",
                "--accept-package-agreements",
                "--accept-source-agreements",
            ]);
            match cmd.output().await {
                Ok(out) if out.status.success() => {
                    self.push_log(task_id, 90, "Microsoft Edge WebView2 运行时安装完成");
                    return Ok(());
                }
                _ => {
                    self.push_log(
                        task_id,
                        70,
                        "winget 不可用，已为您打开微软 WebView2 运行时官方下载...",
                    );
                    let _ = open_external_url("https://go.microsoft.com/fwlink/p/?LinkId=2124703");
                    return Ok(());
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = task_id;
            Err("请使用系统包管理器安装 Chromium 或 Google Chrome".into())
        }
    }

    async fn pip_install_with_mirror(
        &self,
        python_exe: &Path,
        packages: &[&str],
        task_id: &str,
        start_pct: u8,
        end_pct: u8,
    ) -> Result<(), String> {
        let mut mirror_args = vec![
            "-m",
            "pip",
            "install",
            "--no-warn-script-location",
            "--disable-pip-version-check",
            "-i",
            PYPI_TSINGHUA_INDEX,
        ];
        mirror_args.extend_from_slice(packages);

        if self
            .run_command_streaming(python_exe, &mirror_args, &[], task_id, start_pct, end_pct)
            .await
            .is_ok()
        {
            return Ok(());
        }

        self.push_log(task_id, start_pct.saturating_add(5), "镜像安装受阻，自动切换官方 PyPI 重试...");
        let mut official_args = vec![
            "-m",
            "pip",
            "install",
            "--no-warn-script-location",
            "--disable-pip-version-check",
        ];
        official_args.extend_from_slice(packages);

        self.run_command_streaming(python_exe, &official_args, &[], task_id, start_pct + 5, end_pct)
            .await
    }

    async fn run_command_streaming(
        &self,
        exe: &Path,
        args: &[&str],
        envs: &[(&str, &str)],
        task_id: &str,
        start_pct: u8,
        end_pct: u8,
    ) -> Result<(), String> {
        let mut cmd = Command::new(exe);
        hide_console(&mut cmd);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("PYTHONIOENCODING", "utf-8");
        for (k, v) in envs {
            cmd.env(k, v);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("启动命令 {} 失败：{e}", exe.display()))?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let tasks = Arc::clone(&self.tasks);
        let tid = task_id.to_owned();

        let out_handle = tokio::spawn(async move {
            let mut lines_seen = 0u8;
            if let Some(out) = stdout {
                let mut reader = BufReader::new(out).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let clean = line.trim();
                    if clean.is_empty() {
                        continue;
                    }
                    lines_seen = lines_seen.saturating_add(1);
                    let pct = start_pct
                        .saturating_add(lines_seen.min(end_pct.saturating_sub(start_pct)));
                    if let Some(mut entry) = tasks.get_mut(&tid) {
                        entry.progress = entry.progress.max(pct).min(end_pct);
                        if entry.logs.len() >= 150 {
                            entry.logs.remove(0);
                        }
                        entry.logs.push(clean.chars().take(240).collect());
                    }
                }
            }
        });

        let err_handle = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(err) = stderr {
                let mut reader = BufReader::new(err).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let clean = line.trim();
                    if !clean.is_empty() {
                        if buf.len() >= 12 {
                            buf.remove(0);
                        }
                        buf.push(clean.chars().take(240).collect::<String>());
                    }
                }
            }
            buf
        });

        let status = child
            .wait()
            .await
            .map_err(|e| format!("等待安装命令退出失败：{e}"))?;
        let _ = out_handle.await;
        let stderr_tail = err_handle.await.unwrap_or_default();

        if !status.success() {
            let detail = if stderr_tail.is_empty() {
                format!("退出码 {:?}", status.code())
            } else {
                stderr_tail.join(" | ")
            };
            return Err(detail);
        }
        Ok(())
    }

    #[cfg(windows)]
    async fn download_with_fallback(
        &self,
        urls: &[&str],
        dest: &Path,
        expected_sha256: Option<&str>,
        task_id: &str,
        start_pct: u8,
        end_pct: u8,
    ) -> Result<(), String> {
        let mut last_err = String::new();
        for url in urls {
            self.push_log(task_id, start_pct, format!("正在连接下载源：{url}"));
            match self
                .download_file(url, dest, expected_sha256, task_id, start_pct, end_pct)
                .await
            {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = e;
                    self.push_log(task_id, start_pct, format!("该下载源失败（{last_err}），尝试备用源..."));
                }
            }
        }
        Err(format!("所有下载源均失败：{last_err}"))
    }

    #[cfg(windows)]
    async fn download_file(
        &self,
        url: &str,
        dest: &Path,
        expected_sha256: Option<&str>,
        task_id: &str,
        start_pct: u8,
        end_pct: u8,
    ) -> Result<(), String> {
        let mut resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| format!("下载请求失败：{e}"))?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }

        let total = resp.content_length().unwrap_or(0);
        let tmp = dest.with_extension("part");
        let mut file = tokio::fs::File::create(&tmp)
            .await
            .map_err(|e| format!("创建临时文件失败：{e}"))?;

        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("网络传输中断：{e}"))?
        {
            hasher.update(&chunk);
            file.write_all(&chunk)
                .await
                .map_err(|e| format!("写入文件失败：{e}"))?;
            downloaded += chunk.len() as u64;
            if total > 0 {
                let span = (end_pct.saturating_sub(start_pct)) as u64;
                let pct = start_pct + ((downloaded.saturating_mul(span)) / total) as u8;
                if let Some(mut entry) = self.tasks.get_mut(task_id) {
                    entry.progress = entry.progress.max(pct).min(end_pct);
                }
            }
        }
        file.flush().await.map_err(|e| format!("刷盘失败：{e}"))?;
        drop(file);

        if let Some(expected) = expected_sha256 {
            let actual = hex::encode(hasher.finalize());
            if !actual.eq_ignore_ascii_case(expected) {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(format!(
                    "安装包完整性校验失败（SHA-256 不匹配：实际 {actual}）"
                ));
            }
        }

        tokio::fs::rename(&tmp, dest)
            .await
            .map_err(|e| format!("保存下载文件失败：{e}"))?;
        Ok(())
    }

    /// 如果本机已具备扫码 Python 依赖，立即在后台拉起本地 Sidecar 并热启用扫码能力。
    /// 使用串行锁防止并发启动竞争，动态选取空闲回环端口并校验 `instance_id` 防止串连残留进程。
    pub async fn try_start_sidecar(&self) -> Result<bool, String> {
        let _start_guard = self.sidecar_start_lock.lock().await;

        let cur_port = self.active_sidecar_port.load(Ordering::Acquire);
        let child_alive = {
            let mut guard = self.sidecar_child.lock().await;
            match guard.as_mut() {
                Some(ch) => ch.try_wait().ok().flatten().is_none(),
                None => false,
            }
        };
        if child_alive
            && self.refresher.is_enabled()
            && self.probe_sidecar_health(cur_port).await.is_some()
        {
            return Ok(true);
        }

        let Some(python_exe) = self.resolve_ready_sidecar_python().await else {
            return Ok(false);
        };

        let script_path = self
            .paths
            .ensure_sidecar_script()
            .map_err(|e| format!("准备本地扫码脚本失败：{e}"))?;
        self.paths
            .ensure_dirs()
            .map_err(|e| format!("准备日志目录失败：{e}"))?;

        let log_path = self.paths.logs_dir.join("sidecar.log");
        truncate_log_if_large(&log_path);
        let stdout_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| format!("打开扫码日志文件失败：{e}"))?;
        let stderr_file = stdout_file
            .try_clone()
            .map_err(|e| format!("复制日志文件句柄失败：{e}"))?;

        // 选取一个真正空闲的 127.0.0.1 端口，避免与异常残留进程端口冲突
        let bind_port = pick_free_loopback_port(self.sidecar_port)
            .ok_or_else(|| "无法分配可用的本地扫码端口".to_owned())?;
        self.active_sidecar_port.store(bind_port, Ordering::Release);

        {
            let mut guard = self.sidecar_child.lock().await;
            if let Some(mut existing) = guard.take() {
                let _ = existing.kill().await;
                let _ = existing.wait().await;
            }

            let mut cmd = Command::new(&python_exe);
            hide_console(&mut cmd);
            cmd.arg("-u")
                .arg(&script_path)
                .env("SIDECAR_HOST", "127.0.0.1")
                .env("SIDECAR_PORT", bind_port.to_string())
                .env("SIDECAR_TOKEN", self.sidecar_token.expose())
                .env("SIDECAR_INSTANCE_ID", &self.sidecar_instance_id)
                .env("SIDECAR_HEADLESS", "true")
                .env("SIDECAR_MAX_SESSIONS", "4")
                .env("PYTHONIOENCODING", "utf-8")
                .env(
                    "PLAYWRIGHT_BROWSERS_PATH",
                    &self.paths.playwright_browsers_dir,
                )
                .stdout(Stdio::from(stdout_file))
                .stderr(Stdio::from(stderr_file))
                .kill_on_drop(true);

            let child = cmd
                .spawn()
                .map_err(|e| format!("启动本地扫码 Sidecar 失败：{e}"))?;
            #[cfg(windows)]
            if let (Some(job), Some(handle)) = (&self.sidecar_job, child.raw_handle()) {
                job.assign_process(handle);
            }
            *guard = Some(child);
        }

        // 等待本实例 Sidecar 健康检查就绪（最多 15 秒；子进程提前退出立即快速失败）
        for _ in 0..50 {
            let exited = {
                let mut guard = self.sidecar_child.lock().await;
                guard
                    .as_mut()
                    .and_then(|c| c.try_wait().ok().flatten())
                    .is_some()
            };
            if exited {
                warn!("local desktop QR sidecar exited prematurely during startup");
                self.stop_sidecar().await;
                return Err("本地扫码服务启动异常退出，请查看 data/logs/sidecar.log".into());
            }

            if self.probe_sidecar_health(bind_port).await.is_some() {
                let base_url = format!("http://127.0.0.1:{bind_port}");
                let sidecar = HttpSidecarRefresher::new(SidecarClientConfig {
                    base_url: base_url.clone(),
                    auth_token: Some(self.sidecar_token.clone()),
                    timeout_ms: 30_000,
                })
                .map_err(|e| format!("初始化本地 Sidecar 客户端失败：{e}"))?;
                self.refresher.set_refresher(Arc::new(sidecar), true);
                info!(%base_url, "local desktop QR sidecar started and hot-enabled");
                return Ok(true);
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }

        warn!("local desktop QR sidecar did not become healthy within 15s");
        self.stop_sidecar().await;
        Ok(false)
    }

    pub async fn stop_sidecar(&self) {
        self.refresher
            .set_refresher(Arc::new(ManualCookieRefresher), false);
        let mut guard = self.sidecar_child.lock().await;
        if let Some(mut child) = guard.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
            info!("local desktop QR sidecar stopped");
        }
    }

    async fn resolve_ready_sidecar_python(&self) -> Option<PathBuf> {
        let candidates = [
            self.paths.portable_python_exe(),
            self.paths.venv_python_exe(),
        ];
        for cand in candidates {
            if cand.is_file() && check_sidecar_imports(&cand).await {
                return Some(cand);
            }
        }
        None
    }

    async fn probe_sidecar_health(&self, port: u16) -> Option<Value> {
        let url = format!("http://127.0.0.1:{port}/healthz");
        let resp = self
            .loopback_http
            .get(&url)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body = resp.json::<Value>().await.ok()?;
        if body.get("status").and_then(|v| v.as_str()) != Some("ok") {
            return None;
        }
        let got_id = body.get("instance_id").and_then(|v| v.as_str()).unwrap_or("");
        if got_id != self.sidecar_instance_id {
            return None;
        }
        Some(body)
    }

    /// 打开本地数据存储目录（便于用户备份或查看 SQLite 数据库与日志）。
    pub fn open_data_dir(&self) -> Result<(), ApiError> {
        self.paths
            .ensure_dirs()
            .map_err(|e| ApiError::Internal(format!("ensure data dir failed: {e}")))?;

        #[cfg(windows)]
        {
            let mut cmd = std::process::Command::new("explorer.exe");
            cmd.arg(&self.paths.data_dir);
            cmd.spawn()
                .map_err(|e| ApiError::Internal(format!("open explorer failed: {e}")))?;
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open")
                .arg(&self.paths.data_dir)
                .spawn()
                .map_err(|e| ApiError::Internal(format!("open finder failed: {e}")))?;
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::process::Command::new("xdg-open")
                .arg(&self.paths.data_dir)
                .spawn()
                .map_err(|e| ApiError::Internal(format!("xdg-open failed: {e}")))?;
        }
        Ok(())
    }
}

// =========================================================================
// 5. 本机环境探针与桌面应用窗口拉起
// =========================================================================

#[derive(Debug, Clone)]
struct PythonInfo {
    exe: PathBuf,
    version: String,
    is_portable: bool,
}

async fn detect_python(paths: &DesktopPaths) -> Option<PythonInfo> {
    let portable = paths.portable_python_exe();
    if portable.is_file() {
        if let Some(ver) = query_python_version(&portable).await {
            if check_pip_available(&portable).await {
                return Some(PythonInfo {
                    exe: portable,
                    version: ver,
                    is_portable: true,
                });
            }
        }
    }

    let candidates: &[&str] = if cfg!(windows) {
        &["python", "py"]
    } else {
        &["python3", "python"]
    };

    for cand in candidates {
        let resolved = if *cand == "py" {
            query_py_launcher_exe().await
        } else {
            resolve_exe_in_path(cand).await
        };
        if let Some(exe) = resolved {
            if let Some(ver) = query_python_version(&exe).await {
                if is_python_version_supported(&ver) {
                    return Some(PythonInfo {
                        exe,
                        version: ver,
                        is_portable: false,
                    });
                }
            }
        }
    }
    None
}

async fn query_py_launcher_exe() -> Option<PathBuf> {
    let mut cmd = Command::new("py");
    hide_console(&mut cmd);
    cmd.args(["-3", "-c", "import sys; print(sys.executable)"]);
    let out = cmd.output().await.ok()?;
    if !out.status.success() {
        return None;
    }
    let path = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let pb = PathBuf::from(path);
    pb.is_file().then_some(pb)
}

async fn resolve_exe_in_path(name: &str) -> Option<PathBuf> {
    let mut cmd = Command::new(name);
    hide_console(&mut cmd);
    cmd.args(["-c", "import sys; print(sys.executable)"]);
    let out = cmd.output().await.ok()?;
    if !out.status.success() {
        return None;
    }
    let path = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let pb = PathBuf::from(path);
    pb.is_file().then_some(pb)
}

async fn query_python_version(exe: &Path) -> Option<String> {
    let mut cmd = Command::new(exe);
    hide_console(&mut cmd);
    cmd.arg("--version");
    let out = cmd.output().await.ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    let ver = if !stdout.is_empty() { stdout } else { stderr };
    ver.starts_with("Python ").then_some(ver)
}

fn is_python_version_supported(ver: &str) -> bool {
    let nums = ver.trim().strip_prefix("Python ").unwrap_or(ver);
    let mut parts = nums.split('.');
    let major = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    major > 3 || (major == 3 && minor >= 10)
}

async fn check_pip_available(python_exe: &Path) -> bool {
    let mut cmd = Command::new(python_exe);
    hide_console(&mut cmd);
    cmd.args(["-m", "pip", "--version"]);
    cmd.output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

async fn check_sidecar_imports(python_exe: &Path) -> bool {
    let mut cmd = Command::new(python_exe);
    hide_console(&mut cmd);
    cmd.args([
        "-c",
        "import fastapi, uvicorn, httpx, qrcode, PIL; print('ok')",
    ]);
    cmd.output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

async fn check_playwright_ready(python_exe: &Path, browsers_dir: &Path) -> bool {
    let mut cmd = Command::new(python_exe);
    hide_console(&mut cmd);
    cmd.args(["-c", "import playwright; print('ok')"])
        .env("PLAYWRIGHT_BROWSERS_PATH", browsers_dir);
    let pkg_ok = cmd
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !pkg_ok {
        return false;
    }
    // 确认本地 Chromium 目录已实际下载（非空目录）
    std::fs::read_dir(browsers_dir)
        .ok()
        .map(|mut d| d.any(|e| {
            e.ok()
                .and_then(|x| x.file_name().into_string().ok())
                .is_some_and(|n| n.starts_with("chromium"))
        }))
        .unwrap_or(false)
}

/// 检测本机可用的桌面渲染内核（Windows 严格检测 Microsoft Edge WebView2 运行时，不误判 Chrome/Edge 浏览器）。
pub fn detect_desktop_browser() -> Option<(&'static str, PathBuf)> {
    #[cfg(windows)]
    {
        if let Ok(ver) = wry::webview_version() {
            return Some(("Microsoft Edge WebView2", PathBuf::from(format!("WebView2 {ver}"))));
        }
        None
    }
    #[cfg(not(windows))]
    {
        let bins = [
            ("Microsoft Edge", "/usr/bin/microsoft-edge"),
            ("Google Chrome", "/usr/bin/google-chrome"),
            ("Chromium", "/usr/bin/chromium"),
            ("Chromium", "/usr/bin/chromium-browser"),
        ];
        for (name, p) in bins {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some((name, pb));
            }
        }
        None
    }
}

/// 检测本机是否已有正在运行的桌面版实例，若是则直接返回其监听地址（禁用代理直连 127.0.0.1）。
pub async fn probe_existing_desktop_instance(paths: &DesktopPaths) -> Option<String> {
    let raw = std::fs::read_to_string(&paths.port_file_path).ok()?;
    let port: u16 = raw.trim().parse().ok()?;
    let url = format!("http://127.0.0.1:{port}/healthz");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(800))
        .build()
        .ok()?;
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.json::<Value>().await.ok()?;
    if body.get("status").and_then(|v| v.as_str()) == Some("ok")
        && body.get("desktop_mode").and_then(|v| v.as_bool()) == Some(true)
    {
        return Some(format!("http://127.0.0.1:{port}"));
    }
    None
}

/// 进程级单实例独占锁（防止快速双击启动两个后端实例并发操作同一 SQLite 与闲鱼账号）。
pub struct DesktopInstanceLock {
    _file: std::fs::File,
    #[cfg(not(windows))]
    path: PathBuf,
}

#[cfg(not(windows))]
impl Drop for DesktopInstanceLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn acquire_desktop_instance_lock(paths: &DesktopPaths) -> Result<Option<DesktopInstanceLock>> {
    paths.ensure_dirs()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .share_mode(0)
            .open(&paths.lock_file_path)
        {
            Ok(file) => Ok(Some(DesktopInstanceLock { _file: file })),
            Err(e) if e.raw_os_error() == Some(32) || e.raw_os_error() == Some(33) => Ok(None),
            Err(e) => Err(e).with_context(|| {
                format!("failed acquiring desktop lockfile: {}", paths.lock_file_path.display())
            }),
        }
    }
    #[cfg(not(windows))]
    {
        use std::io::Write;
        for _ in 0..2 {
            match std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&paths.lock_file_path)
            {
                Ok(mut file) => {
                    let _ = write!(file, "{}", std::process::id());
                    return Ok(Some(DesktopInstanceLock {
                        _file: file,
                        path: paths.lock_file_path.clone(),
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let stale = std::fs::read_to_string(&paths.lock_file_path)
                        .ok()
                        .and_then(|s| s.trim().parse::<u32>().ok())
                        .map(|pid| !Path::new(&format!("/proc/{pid}")).exists())
                        .unwrap_or(true);
                    if stale {
                        let _ = std::fs::remove_file(&paths.lock_file_path);
                        continue;
                    }
                    return Ok(None);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(None)
    }
}

fn pick_free_loopback_port(preferred: u16) -> Option<u16> {
    let start = if preferred == 0 { 19100 } else { preferred };
    for offset in 0..30u16 {
        let port = start.saturating_add(offset);
        if std::net::TcpListener::bind(std::net::SocketAddr::from(([127, 0, 0, 1], port))).is_ok() {
            return Some(port);
        }
    }
    std::net::TcpListener::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
}

fn truncate_log_if_large(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() > MAX_DESKTOP_LOG_BYTES {
            let _ = std::fs::write(path, b"");
        }
    }
}

/// Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）：
/// 确保即便主进程崩溃或被强杀，子进程（本地 Sidecar python.exe）也会由内核自动级联终止，绝不遗留僵尸进程。
#[cfg(windows)]
struct WindowsJobObject {
    handle: *mut core::ffi::c_void,
}

#[cfg(windows)]
unsafe impl Send for WindowsJobObject {}
#[cfg(windows)]
unsafe impl Sync for WindowsJobObject {}

#[cfg(windows)]
impl WindowsJobObject {
    fn create_kill_on_close() -> Option<Self> {
        #[repr(C)]
        struct JobObjectBasicLimitInformation {
            per_process_user_time_limit: i64,
            per_job_user_time_limit: i64,
            limit_flags: u32,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }
        #[repr(C)]
        struct IoCounters {
            read_operation_count: u64,
            write_operation_count: u64,
            other_operation_count: u64,
            read_transfer_count: u64,
            write_transfer_count: u64,
            other_transfer_count: u64,
        }
        #[repr(C)]
        struct JobObjectExtendedLimitInformation {
            basic_limit_information: JobObjectBasicLimitInformation,
            io_info: IoCounters,
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateJobObjectW(
                lp_job_attributes: *mut core::ffi::c_void,
                lp_name: *const u16,
            ) -> *mut core::ffi::c_void;
            fn SetInformationJobObject(
                h_job: *mut core::ffi::c_void,
                job_object_information_class: u32,
                lp_job_object_information: *const core::ffi::c_void,
                cb_job_object_information_length: u32,
            ) -> i32;
            fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
        }
        const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

        unsafe {
            let handle = CreateJobObjectW(core::ptr::null_mut(), core::ptr::null());
            if handle.is_null() {
                return None;
            }
            let mut info: JobObjectExtendedLimitInformation = core::mem::zeroed();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&info as *const JobObjectExtendedLimitInformation).cast(),
                core::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            );
            if ok == 0 {
                CloseHandle(handle);
                return None;
            }
            Some(Self { handle })
        }
    }

    fn assign_process(&self, process_handle: *mut core::ffi::c_void) {
        #[link(name = "kernel32")]
        extern "system" {
            fn AssignProcessToJobObject(
                h_job: *mut core::ffi::c_void,
                h_process: *mut core::ffi::c_void,
            ) -> i32;
        }
        unsafe {
            let _ = AssignProcessToJobObject(self.handle, process_handle);
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsJobObject {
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

/// 防抖保护：3 秒内最多唤起一次系统默认浏览器，防止快速双击或并发拉起连开多个标签页。
pub fn should_open_browser_now(data_dir: &Path) -> bool {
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

/// 唤起桌面控制台界面：
/// - Windows 上优先启动同目录原生桌面壳 `xianyu-hub-desktop.exe`（弹出/置顶独立 WebView2 桌面窗口，绝不弹浏览器标签），
///   并透传自定义 `--data-dir` 防止误连默认数据目录；
/// - 非 Windows 或缺失桌面壳时回退到系统默认浏览器（带 3 秒防抖）。
pub fn launch_desktop_window(url: &str, data_dir: &Path, custom_root_dir: Option<&str>) {
    if !url.starts_with("http://127.0.0.1:") && !url.starts_with("http://localhost:") {
        return;
    }
    if !should_open_browser_now(data_dir) {
        return;
    }
    #[cfg(windows)]
    {
        if let Some(desktop_shell) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("xianyu-hub-desktop.exe")))
            .filter(|p| p.is_file())
        {
            let mut cmd = std::process::Command::new(desktop_shell);
            if let Some(dir) = custom_root_dir.map(str::trim).filter(|s| !s.is_empty()) {
                cmd.arg("--data-dir").arg(dir);
            }
            if cmd.spawn().is_ok() {
                return;
            }
        }
    }
    #[cfg(not(windows))]
    let _ = custom_root_dir;
    let _ = open_external_url(url);
}

fn open_external_url(url: &str) -> std::io::Result<()> {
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
        std::process::Command::new("open")
            .arg(url)
            .spawn()
            .map(|_| ())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map(|_| ())
    }
}

fn target_display_name(target: &str) -> &'static str {
    match target {
        "all" => "全部必备运行环境",
        "python" => "Python 3 运行环境",
        "sidecar_deps" => "闲鱼扫码登录组件",
        "playwright" => "Playwright Chromium 浏览器内核",
        "browser" => "桌面应用渲染内核（WebView2）",
        "start_sidecar" => "启动本地扫码登录服务",
        _ => "运行环境组件",
    }
}

fn tail_lines(text: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_version_parser_checks_min_3_10() {
        assert!(is_python_version_supported("Python 3.12.8"));
        assert!(is_python_version_supported("Python 3.10.0"));
        assert!(!is_python_version_supported("Python 3.9.18"));
        assert!(!is_python_version_supported("Python 2.7.18"));
    }

    #[test]
    fn extract_session_cookie_parses_set_cookie_header() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            SET_COOKIE,
            "xh_session=abc123def456; Path=/; HttpOnly; SameSite=Lax; Secure"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            extract_session_cookie_from_headers(&headers).as_deref(),
            Some("abc123def456")
        );
    }

    #[test]
    fn desktop_paths_create_and_reload_master_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let paths = DesktopPaths::resolve(Some(dir.path().to_str().unwrap()));
        let c1 = paths.load_or_create_crypto().unwrap();
        let c2 = paths.load_or_create_crypto().unwrap();
        assert_eq!(c1.key_id(), c2.key_id());
        let ct = c1.encrypt_str("hello-local", xh_domain::crypto::aad::REMOTE_SESSION).unwrap();
        assert_eq!(
            c2.decrypt_string(&ct, xh_domain::crypto::aad::REMOTE_SESSION).unwrap(),
            "hello-local"
        );
    }

    #[test]
    fn browser_launch_debounce_prevents_rapid_duplicate_tabs() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(should_open_browser_now(dir.path()));
        assert!(!should_open_browser_now(dir.path()));
    }
}
