//! 用户会话鉴权、PBKDF2-HMAC-SHA256 密码哈希、角色控制与多用户资源归属校验。

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN};
use axum::http::{HeaderMap, Method};
use axum::middleware::Next;
use axum::response::Response;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::Row;
use tracing::warn;
use url::Url;
use xh_domain::account::ProxyConfig;
use xh_domain::crypto::aad;
use xh_domain::ids::AccountId;
use xh_domain::time::now_ms;
use xh_storage::DbPool;

use crate::api::error::ApiError;
use crate::api::state::{AppState, RemoteCacheEntry};
use crate::desktop::{RemoteAuthClient, RemoteMeStatus};

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "xh_session";
const PBKDF2_ITERATIONS: u32 = 200_000;
const PBKDF2_SALT_LEN: usize = 16;
const PBKDF2_DK_LEN: usize = 32;
pub const AUTH_RATE_MAX_IP_ATTEMPTS: u32 = 15;
pub const AUTH_RATE_MAX_USER_ATTEMPTS: u32 = 10;
pub const QR_RATE_MAX_PER_MIN: u32 = 4;
/// 用于不存在用户名登录时的固定耗时校验，消除用户名枚举时间侧信道。
const DUMMY_PBKDF2_HASH: &str = "pbkdf2_sha256$200000$000102030405060708090a0b0c0d0e0f$0000000000000000000000000000000000000000000000000000000000000000";

/// 当前已认证用户上下文（由 `require_user_auth` 注入请求 Extension）。
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub session_token_hash: Option<String>,
}

impl AuthUser {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
}

/// 首次启动引导管理员账号：若 `users` 表为空则自动创建初始管理员，并将存量无主资源归属其名下。
pub async fn ensure_bootstrap_admin(
    pool: &DbPool,
    username: &str,
    password: &str,
) -> Result<Option<i64>, ApiError> {
    let user_count: i64 = match pool {
        DbPool::Sqlite(p) => sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(p)
            .await?,
        DbPool::Postgres(p) => sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(p)
            .await?,
    };
    if user_count > 0 {
        return Ok(None);
    }

    let uname = normalize_username(username)?;
    if password.len() < 8 {
        return Err(ApiError::BadRequest(
            "初始管理员密码长度至少为 8 位".into(),
        ));
    }
    let pw_hash = tokio::task::spawn_blocking({
        let pw = password.to_owned();
        move || hash_password(&pw)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("password hash task failed: {e}")))?;
    let now = now_ms();

    let admin_id: i64 = match pool {
        DbPool::Sqlite(p) => {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO users (username, display_name, password_hash, role, status, created_at, updated_at) \
                 VALUES (?, ?, ?, 'admin', 'active', ?, ?) RETURNING id",
            )
            .bind(&uname)
            .bind("系统管理员")
            .bind(&pw_hash)
            .bind(now)
            .bind(now)
            .fetch_one(p)
            .await?;
            for table in ["accounts", "card_groups", "reply_rules", "knowledge_snippets"] {
                let sql = format!("UPDATE {table} SET owner_user_id = ? WHERE owner_user_id IS NULL");
                let _ = sqlx::query(&sql).bind(id).execute(p).await;
            }
            id
        }
        DbPool::Postgres(p) => {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO users (username, display_name, password_hash, role, status, created_at, updated_at) \
                 VALUES ($1, $2, $3, 'admin', 'active', $4, $5) RETURNING id",
            )
            .bind(&uname)
            .bind("系统管理员")
            .bind(&pw_hash)
            .bind(now)
            .bind(now)
            .fetch_one(p)
            .await?;
            for table in ["accounts", "card_groups", "reply_rules", "knowledge_snippets"] {
                let sql = format!("UPDATE {table} SET owner_user_id = $1 WHERE owner_user_id IS NULL");
                let _ = sqlx::query(&sql).bind(id).execute(p).await;
            }
            id
        }
    };

    Ok(Some(admin_id))
}

/// 用户名规范化（3-32 位，仅允许字母、数字、下划线、短横线，统一小写存储）。
pub fn normalize_username(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() < 3 || trimmed.len() > 32 {
        return Err(ApiError::BadRequest(
            "用户名长度须在 3 到 32 个字符之间".into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(ApiError::BadRequest(
            "用户名仅支持字母、数字、下划线(_)与短横线(-)".into(),
        ));
    }
    Ok(trimmed)
}

/// 密码复杂度校验（8-128 位）。
pub fn validate_password(raw: &str) -> Result<(), ApiError> {
    if raw.len() < 8 {
        return Err(ApiError::BadRequest("密码长度至少需要 8 位".into()));
    }
    if raw.len() > 128 {
        return Err(ApiError::BadRequest("密码长度不能超过 128 位".into()));
    }
    Ok(())
}

/// 异步卸载到 blocking 线程池执行 PBKDF2 密码哈希（避免阻塞 Tokio 异步工作线程）。
pub async fn hash_password_async(state: &AppState, password: String) -> Result<String, ApiError> {
    let _permit = state
        .password_hash_sem
        .acquire()
        .await
        .map_err(|_| ApiError::Internal("password hash semaphore closed".into()))?;
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|e| ApiError::Internal(format!("password hash join error: {e}")))
}

/// 异步卸载到 blocking 线程池执行 PBKDF2 密码验证。
pub async fn verify_password_async(
    state: &AppState,
    password: String,
    stored: String,
) -> Result<bool, ApiError> {
    let _permit = state
        .password_hash_sem
        .acquire()
        .await
        .map_err(|_| ApiError::Internal("password hash semaphore closed".into()))?;
    tokio::task::spawn_blocking(move || verify_password(&password, &stored))
        .await
        .map_err(|e| ApiError::Internal(format!("password verify join error: {e}")))
}

/// 不存在用户时执行等耗时伪校验，消除用户名枚举时间侧信道。
pub async fn dummy_verify_password_async(state: &AppState, password: String) {
    let _ = verify_password_async(state, password, DUMMY_PBKDF2_HASH.to_owned()).await;
}

/// 使用 PBKDF2-HMAC-SHA256 生成随机加盐密码哈希。
pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; PBKDF2_SALT_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let dk = pbkdf2_hmac_sha256(password.as_bytes(), &salt, PBKDF2_ITERATIONS, PBKDF2_DK_LEN);
    format!(
        "pbkdf2_sha256${PBKDF2_ITERATIONS}${}${}",
        hex::encode(salt),
        hex::encode(dk)
    )
}

/// 常量时间校验明文密码与存储哈希。
pub fn verify_password(password: &str, stored: &str) -> bool {
    let mut parts = stored.split('$');
    let Some("pbkdf2_sha256") = parts.next() else {
        return false;
    };
    let Some(iters_s) = parts.next() else {
        return false;
    };
    let Some(salt_hex) = parts.next() else {
        return false;
    };
    let Some(dk_hex) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let Ok(iters) = iters_s.parse::<u32>() else {
        return false;
    };
    if !(10_000..=2_000_000).contains(&iters) {
        return false;
    }
    let Ok(salt) = hex::decode(salt_hex) else {
        return false;
    };
    let Ok(expected) = hex::decode(dk_hex) else {
        return false;
    };
    if expected.is_empty() {
        return false;
    }
    let actual = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iters, expected.len());
    constant_time_eq(&actual, &expected)
}

/// RFC 2898 PBKDF2-HMAC-SHA256 实现。
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let h_len = 32usize;
    let blocks = dk_len.div_ceil(h_len);
    let mut dk = Vec::with_capacity(blocks * h_len);

    for block_idx in 1..=(blocks as u32) {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key");
        mac.update(salt);
        mac.update(&block_idx.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;

        for _ in 1..iterations {
            let mut mac_i =
                <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key");
            mac_i.update(&u);
            u = mac_i.finalize().into_bytes();
            for (tb, ub) in t.iter_mut().zip(u.iter()) {
                *tb ^= *ub;
            }
        }
        dk.extend_from_slice(&t);
    }
    dk.truncate(dk_len);
    dk
}

/// 生成 32 字节高熵随机 Session Token（64 位 hex）。
pub fn generate_session_token() -> String {
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// 计算 Session Token 的 SHA-256 哈希（存库避免明文泄漏）。
pub fn hash_session_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn build_session_cookie(raw_token: &str, max_age_secs: i64, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={raw_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{sec}"
    )
}

pub fn build_clear_session_cookie(secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{sec}")
}

/// 从请求头提取客户端 IP（兼容 Nginx `X-Real-IP` / `X-Forwarded-For`）。
pub fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ip.to_owned();
    }
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return xff.to_owned();
    }
    "unknown".to_owned()
}

/// 登录 / 注册频率限制（有界 moka 缓存 + 原子计数，防暴力破解、邀请码枚举与内存 DoS）。
pub async fn check_auth_rate_limit(
    state: &AppState,
    bucket: &str,
    max_attempts: u32,
) -> Result<(), ApiError> {
    let counter = state
        .auth_rate_limits
        .get_with(bucket.to_owned(), async { Arc::new(AtomicU32::new(0)) })
        .await;
    let prev = counter.fetch_add(1, Ordering::Relaxed);
    if prev >= max_attempts {
        return Err(ApiError::TooManyRequests(
            "请求过于频繁，请 1 分钟后再试".into(),
        ));
    }
    Ok(())
}

/// 按用户维度的扫码启动频率限制，防止刷爆 Sidecar 浏览器内存。
pub async fn check_qr_rate_limit(state: &AppState, user_id: i64) -> Result<(), ApiError> {
    let counter = state
        .qr_rate_limits
        .get_with(user_id, async { Arc::new(AtomicU32::new(0)) })
        .await;
    let prev = counter.fetch_add(1, Ordering::Relaxed);
    if prev >= QR_RATE_MAX_PER_MIN {
        return Err(ApiError::TooManyRequests(
            "发起扫码过于频繁，请 1 分钟后再试".into(),
        ));
    }
    Ok(())
}

/// 校验代理配置的目标地址是否安全（禁止回环、内网、云元数据与内部容器主机名，防 SSRF）。
pub async fn validate_proxy_ssrf(proxy: &ProxyConfig) -> Result<(), ApiError> {
    if proxy.is_direct() {
        return Ok(());
    }
    xh_delivery::validate_public_host_port(&proxy.host, proxy.port)
        .await
        .map_err(|msg| ApiError::BadRequest(format!("代理地址不合法：{msg}")))?;
    Ok(())
}

/// 重新校验已连接会话（用于 WebSocket 心跳保活与权限变更即时踢下线）。
pub async fn verify_active_session_user(
    state: &AppState,
    user: &AuthUser,
) -> Result<Option<AuthUser>, ApiError> {
    if let Some(token_hash) = user.session_token_hash.as_deref() {
        let Some(fresh) = lookup_session_user(&state.pool, token_hash, now_ms()).await? else {
            return Ok(None);
        };
        if let Some(remote) = state.desktop_auth.as_ref() {
            if verify_desktop_remote_session(state, remote, token_hash, fresh.id, false)
                .await
                .is_err()
            {
                return Ok(None);
            }
        }
        return Ok(Some(fresh));
    }
    if state.is_desktop_mode() {
        return Ok(None);
    }
    // 运维 ADMIN_TOKEN 连接：核对对应管理员用户仍处于 active + admin
    let row_opt: Option<(i64, String, String, String)> = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query_as(
            "SELECT id, username, display_name, role FROM users WHERE id = ? AND status = 'active'",
        )
        .bind(user.id)
        .fetch_optional(p)
        .await?,
        DbPool::Postgres(p) => sqlx::query_as(
            "SELECT id, username, display_name, role FROM users WHERE id = $1 AND status = 'active'",
        )
        .bind(user.id)
        .fetch_optional(p)
        .await?,
    };
    Ok(row_opt.map(|(id, username, display_name, role)| AuthUser {
        id,
        username,
        display_name,
        role,
        session_token_hash: None,
    }))
}

fn parse_single_header_str<'a>(
    headers: &'a HeaderMap,
    name: &axum::http::HeaderName,
) -> Result<Option<&'a str>, ApiError> {
    let mut vals = headers.get_all(name).iter();
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err(ApiError::Forbidden("拒绝包含重复安全请求头的访问".into()));
    }
    let s = first
        .to_str()
        .map_err(|_| ApiError::Forbidden("拒绝包含非法编码请求头的访问".into()))?
        .trim();
    if s.is_empty() {
        return Err(ApiError::Forbidden("请求头不能为空".into()));
    }
    Ok(Some(s))
}

fn is_loopback_authority(raw: &str) -> bool {
    let trimmed = raw.trim();
    let (host, port_opt) = if let Some(rest) = trimmed.strip_prefix("[::1]") {
        if rest.is_empty() {
            ("[::1]", None)
        } else if let Some(port) = rest.strip_prefix(':') {
            ("[::1]", Some(port))
        } else {
            return false;
        }
    } else if let Some((h, p)) = trimmed.split_once(':') {
        (h, Some(p))
    } else {
        (trimmed, None)
    };
    if !matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]"
    ) {
        return false;
    }
    match port_opt {
        None => true,
        Some(p) => {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok()
        }
    }
}

/// 桌面本地版安全守卫：严格限制 Host / Origin / Sec-Fetch-Site 为本机回环同源，
/// 彻底防御 DNS 重绑定、跨站表单 POST 与恶意网页跨站调用本机 `127.0.0.1` 管理与安装接口。
pub async fn desktop_loopback_guard(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    if !state.is_desktop_mode() {
        return Ok(next.run(req).await);
    }

    let headers = req.headers();
    let host_hdr = parse_single_header_str(headers, &HOST)?;
    if let Some(host) = host_hdr {
        if !is_loopback_authority(host) {
            warn!(host, "desktop loopback guard rejected non-loopback Host header");
            return Err(ApiError::Forbidden("桌面本地服务仅接受本机回环地址访问".into()));
        }
    }

    if let Some(origin) = parse_single_header_str(headers, &ORIGIN)? {
        let parsed = Url::parse(origin)
            .map_err(|_| ApiError::Forbidden("桌面本地服务拒绝非法 Origin 请求".into()))?;
        let origin_host = parsed.host_str().unwrap_or("");
        let origin_authority = match parsed.port() {
            Some(p) => format!("{origin_host}:{p}"),
            None => origin_host.to_owned(),
        };
        if parsed.scheme() != "http" || !is_loopback_authority(&origin_authority) {
            warn!(origin, "desktop loopback guard rejected cross-origin request");
            return Err(ApiError::Forbidden("拒绝外部站点访问本地桌面服务".into()));
        }
        if let Some(req_host) = host_hdr {
            if !origin_authority.eq_ignore_ascii_case(req_host) {
                warn!(origin, host = req_host, "desktop loopback guard rejected mismatched port/host");
                return Err(ApiError::Forbidden("拒绝跨端口或跨源访问本地桌面服务".into()));
            }
        }
    }

    let path = req.uri().path();
    let is_api_or_ws = path.starts_with("/api/") || path.starts_with("/ws/");
    let is_mutating = !matches!(req.method(), &Method::GET | &Method::HEAD | &Method::OPTIONS);
    if is_api_or_ws || is_mutating {
        let sfs_name = axum::http::HeaderName::from_static("sec-fetch-site");
        if let Some(sfs) = parse_single_header_str(headers, &sfs_name)? {
            if !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") {
                warn!(sec_fetch_site = sfs, path, "desktop loopback guard rejected cross-site fetch");
                return Err(ApiError::Forbidden("拒绝跨站请求访问本地桌面服务".into()));
            }
        }
    }

    // 拦截浏览器简易表单跨站 POST（如 application/x-www-form-urlencoded / text/plain / multipart）
    if is_mutating && path.starts_with("/api/") {
        if let Some(ct) = parse_single_header_str(headers, &CONTENT_TYPE)? {
            let lower = ct.to_ascii_lowercase();
            if lower.starts_with("application/x-www-form-urlencoded")
                || lower.starts_with("text/plain")
                || lower.starts_with("multipart/form-data")
            {
                return Err(ApiError::Forbidden("本地管理接口仅接受同源 JSON 请求".into()));
            }
        }
    }

    Ok(next.run(req).await)
}

/// 读取当前本地会话绑定的远程中心服务器 Session Token（已解密）。
pub async fn load_session_remote_token(
    state: &AppState,
    token_hash: &str,
) -> Result<Option<(String, Option<i64>)>, ApiError> {
    let row: Option<(Option<Vec<u8>>, Option<i64>)> = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query_as(
            "SELECT remote_session_enc, remote_verified_at FROM user_sessions \
             WHERE token_hash = ? AND revoked_at IS NULL",
        )
        .bind(token_hash)
        .fetch_optional(p)
        .await?,
        DbPool::Postgres(p) => sqlx::query_as(
            "SELECT remote_session_enc, remote_verified_at FROM user_sessions \
             WHERE token_hash = $1 AND revoked_at IS NULL",
        )
        .bind(token_hash)
        .fetch_optional(p)
        .await?,
    };
    let Some((Some(enc), verified_at)) = row else {
        return Ok(None);
    };
    let raw = state
        .crypto
        .decrypt_string(&enc, aad::REMOTE_SESSION)
        .map_err(|_| ApiError::Unauthorized("本地登录凭证解密失败，请重新登录".into()))?;
    Ok(Some((raw, verified_at)))
}

/// 桌面模式向中心服务器复核当前会话有效性（带 5 分钟缓存 + 断网 45 秒退避；被管理员禁用或删除时立即吊销本地会话并暂停本机托管账号）。
pub async fn verify_desktop_remote_session(
    state: &AppState,
    remote: &RemoteAuthClient,
    token_hash: &str,
    user_id: i64,
    force_refresh: bool,
) -> Result<(), ApiError> {
    let now = now_ms();
    if !force_refresh {
        match state.remote_auth_cache.get(token_hash).await {
            Some(RemoteCacheEntry::Verified) => return Ok(()),
            Some(RemoteCacheEntry::TransientGraceUntil(until)) if now < until => return Ok(()),
            _ => {}
        }
    }

    let Some((remote_token, last_verified_at)) =
        load_session_remote_token(state, token_hash).await?
    else {
        revoke_session_by_hash(&state.pool, token_hash, now).await;
        state.remote_auth_cache.invalidate(token_hash).await;
        state.notify_user_revoked(user_id);
        return Err(ApiError::Unauthorized(
            "本地会话未绑定中心服务器认证，请重新登录".into(),
        ));
    };

    match remote.verify_me(&remote_token).await {
        RemoteMeStatus::Valid(remote_user) => {
            match &state.pool {
                DbPool::Sqlite(p) => {
                    let _ = sqlx::query(
                        "UPDATE user_sessions SET remote_verified_at = ? WHERE token_hash = ?",
                    )
                    .bind(now)
                    .bind(token_hash)
                    .execute(p)
                    .await;
                    let _ = sqlx::query(
                        "UPDATE users SET display_name = ?, email = ?, updated_at = ? WHERE id = ?",
                    )
                    .bind(&remote_user.display_name)
                    .bind(remote_user.email.as_deref())
                    .bind(now)
                    .bind(user_id)
                    .execute(p)
                    .await;
                }
                DbPool::Postgres(p) => {
                    let _ = sqlx::query(
                        "UPDATE user_sessions SET remote_verified_at = $1 WHERE token_hash = $2",
                    )
                    .bind(now)
                    .bind(token_hash)
                    .execute(p)
                    .await;
                    let _ = sqlx::query(
                        "UPDATE users SET display_name = $1, email = $2, updated_at = $3 WHERE id = $4",
                    )
                    .bind(&remote_user.display_name)
                    .bind(remote_user.email.as_deref())
                    .bind(now)
                    .bind(user_id)
                    .execute(p)
                    .await;
                }
            }
            state
                .remote_auth_cache
                .insert(token_hash.to_owned(), RemoteCacheEntry::Verified)
                .await;
            Ok(())
        }
        RemoteMeStatus::Invalid(msg) => {
            revoke_session_by_hash(&state.pool, token_hash, now).await;
            state.remote_auth_cache.invalidate(token_hash).await;
            state.notify_user_revoked(user_id);
            // 管理员明确禁用/删除账号时，同步停止本机该用户托管中的闲鱼账号
            if let Ok(owned) = list_owned_account_ids(&state.pool, user_id).await {
                for aid in owned {
                    let _ = state
                        .supervisor
                        .pause_account(AccountId(aid), Some("中心账号已被管理员禁用或注销".to_owned()))
                        .await;
                }
            }
            Err(ApiError::Unauthorized(msg))
        }
        RemoteMeStatus::TransientError(err) => {
            warn!(error = %err, "desktop remote session check encountered transient network error");
            // 24 小时断网宽限窗口，并设置 45 秒本地退避缓存避免每次接口请求都卡顿 6-12 秒
            let within_grace = last_verified_at
                .is_some_and(|ts| now.saturating_sub(ts) < 24 * 3_600_000);
            if within_grace {
                state
                    .remote_auth_cache
                    .insert(
                        token_hash.to_owned(),
                        RemoteCacheEntry::TransientGraceUntil(now + 45_000),
                    )
                    .await;
                Ok(())
            } else {
                Err(ApiError::Unauthorized(
                    "长时间无法连接中心认证服务器，请检查网络后重新登录".into(),
                ))
            }
        }
    }
}

async fn revoke_session_by_hash(pool: &DbPool, token_hash: &str, now: i64) {
    match pool {
        DbPool::Sqlite(p) => {
            let _ = sqlx::query(
                "UPDATE user_sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(token_hash)
            .execute(p)
            .await;
        }
        DbPool::Postgres(p) => {
            let _ = sqlx::query(
                "UPDATE user_sessions SET revoked_at = $1 WHERE token_hash = $2 AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(token_hash)
            .execute(p)
            .await;
        }
    }
}

/// 从请求头提取原始会话凭证（优先 HttpOnly Cookie，其次 `Authorization: Bearer`）。
pub fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    if let Some(cookie_hdr) = headers.get(COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                if k.trim() == SESSION_COOKIE_NAME {
                    let val = v.trim();
                    if !val.is_empty() {
                        return Some(val.to_owned());
                    }
                }
            }
        }
    }
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| {
            raw.strip_prefix("Bearer ")
                .or_else(|| raw.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// 受保护路由用户鉴权中间件。
pub async fn require_user_auth(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let raw_token = extract_session_token(req.headers())
        .ok_or_else(|| ApiError::Unauthorized("未登录或登录会话已失效，请先登录".into()))?;

    // 1. 兼容可选的运维 Bearer ADMIN_TOKEN（映射到首个活跃管理员；桌面模式禁用）
    if !state.is_desktop_mode() {
        if let Some(expected) = &state.admin_token {
            if constant_time_eq(raw_token.as_bytes(), expected.expose().as_bytes()) {
                let admin = load_first_active_admin(&state.pool).await?.ok_or_else(|| {
                    ApiError::Unauthorized("系统未初始化活跃管理员账号".into())
                })?;
                req.extensions_mut().insert(admin);
                return Ok(next.run(req).await);
            }
        }
    }

    // 2. 标准数据库会话校验
    let token_hash = hash_session_token(&raw_token);
    let now = now_ms();
    let user = lookup_session_user(&state.pool, &token_hash, now)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("登录会话已过期或被吊销，请重新登录".into()))?;

    // 3. 桌面本地版：复核中心认证服务器会话（5 分钟缓存，立即响应管理员禁用/删号）
    if let Some(remote) = state.desktop_auth.as_ref() {
        verify_desktop_remote_session(&state, remote, &token_hash, user.id, false).await?;
    }

    req.extensions_mut().insert(user);
    Ok(next.run(req).await)
}

/// 管理员专属路由鉴权中间件（须挂在 `require_user_auth` 之后）。
pub async fn require_admin_role(req: Request, next: Next) -> Result<Response, ApiError> {
    let user = req
        .extensions()
        .get::<AuthUser>()
        .ok_or_else(|| ApiError::Unauthorized("未登录".into()))?;
    if !user.is_admin() {
        return Err(ApiError::Forbidden("仅管理员有权访问该功能".into()));
    }
    Ok(next.run(req).await)
}

async fn load_first_active_admin(pool: &DbPool) -> Result<Option<AuthUser>, ApiError> {
    let sql = "SELECT id, username, display_name, role FROM users \
               WHERE role = 'admin' AND status = 'active' ORDER BY id ASC LIMIT 1";
    let row_opt = match pool {
        DbPool::Sqlite(p) => sqlx::query(sql)
            .fetch_optional(p)
            .await?
            .map(|r| -> Result<AuthUser, sqlx::Error> {
                Ok(AuthUser {
                    id: r.try_get("id")?,
                    username: r.try_get("username")?,
                    display_name: r.try_get("display_name")?,
                    role: r.try_get("role")?,
                    session_token_hash: None,
                })
            })
            .transpose()?,
        DbPool::Postgres(p) => sqlx::query(sql)
            .fetch_optional(p)
            .await?
            .map(|r| -> Result<AuthUser, sqlx::Error> {
                Ok(AuthUser {
                    id: r.try_get("id")?,
                    username: r.try_get("username")?,
                    display_name: r.try_get("display_name")?,
                    role: r.try_get("role")?,
                    session_token_hash: None,
                })
            })
            .transpose()?,
    };
    Ok(row_opt)
}

async fn lookup_session_user(
    pool: &DbPool,
    token_hash: &str,
    now: i64,
) -> Result<Option<AuthUser>, ApiError> {
    let found: Option<(i64, String, String, String, i64, i64)> = match pool {
        DbPool::Sqlite(p) => sqlx::query_as(
            "SELECT u.id, u.username, u.display_name, u.role, s.id, s.last_seen_at \
             FROM user_sessions s \
             INNER JOIN users u ON u.id = s.user_id \
             WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ? AND u.status = 'active'",
        )
        .bind(token_hash)
        .bind(now)
        .fetch_optional(p)
        .await?,
        DbPool::Postgres(p) => sqlx::query_as(
            "SELECT u.id, u.username, u.display_name, u.role, s.id, s.last_seen_at \
             FROM user_sessions s \
             INNER JOIN users u ON u.id = s.user_id \
             WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > $2 AND u.status = 'active'",
        )
        .bind(token_hash)
        .bind(now)
        .fetch_optional(p)
        .await?,
    };

    let Some((uid, username, display_name, role, session_id, last_seen_at)) = found else {
        return Ok(None);
    };

    // 降低写放大：距上次活跃超过 5 分钟再刷新 last_seen_at
    if now - last_seen_at > 300_000 {
        match pool {
            DbPool::Sqlite(p) => {
                let _ = sqlx::query("UPDATE user_sessions SET last_seen_at = ? WHERE id = ?")
                    .bind(now)
                    .bind(session_id)
                    .execute(p)
                    .await;
            }
            DbPool::Postgres(p) => {
                let _ = sqlx::query("UPDATE user_sessions SET last_seen_at = $1 WHERE id = $2")
                    .bind(now)
                    .bind(session_id)
                    .execute(p)
                    .await;
            }
        }
    }

    Ok(Some(AuthUser {
        id: uid,
        username,
        display_name,
        role,
        session_token_hash: Some(token_hash.to_owned()),
    }))
}

// =========================================================================
// 多用户资源归属隔离校验辅助函数（防止水平越权 IDOR）
// =========================================================================

pub async fn ensure_account_access(
    pool: &DbPool,
    user: &AuthUser,
    account_id: i64,
) -> Result<(), ApiError> {
    let owner: Option<Option<i64>> = match pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar("SELECT owner_user_id FROM accounts WHERE id = ?")
                .bind(account_id)
                .fetch_optional(p)
                .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_scalar("SELECT owner_user_id FROM accounts WHERE id = $1")
                .bind(account_id)
                .fetch_optional(p)
                .await?
        }
    };
    match owner {
        None => Err(ApiError::NotFound(format!("账号 {account_id} 不存在"))),
        Some(_) if user.is_admin() => Ok(()),
        Some(Some(uid)) if uid == user.id => Ok(()),
        Some(_) => Err(ApiError::Forbidden("无权访问或操作该账号".into())),
    }
}

pub async fn ensure_card_group_access(
    pool: &DbPool,
    user: &AuthUser,
    group_id: i64,
) -> Result<(), ApiError> {
    let owner: Option<Option<i64>> = match pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar("SELECT owner_user_id FROM card_groups WHERE id = ?")
                .bind(group_id)
                .fetch_optional(p)
                .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_scalar("SELECT owner_user_id FROM card_groups WHERE id = $1")
                .bind(group_id)
                .fetch_optional(p)
                .await?
        }
    };
    match owner {
        None => Err(ApiError::NotFound(format!("卡密分组 {group_id} 不存在"))),
        Some(_) if user.is_admin() => Ok(()),
        Some(Some(uid)) if uid == user.id => Ok(()),
        Some(_) => Err(ApiError::Forbidden("无权访问或操作该卡密分组".into())),
    }
}

pub async fn ensure_card_key_access(
    pool: &DbPool,
    user: &AuthUser,
    card_key_id: i64,
) -> Result<(), ApiError> {
    let owner: Option<Option<i64>> = match pool {
        DbPool::Sqlite(p) => sqlx::query_scalar(
            "SELECT g.owner_user_id FROM card_keys k \
             INNER JOIN card_groups g ON g.id = k.group_id WHERE k.id = ?",
        )
        .bind(card_key_id)
        .fetch_optional(p)
        .await?,
        DbPool::Postgres(p) => sqlx::query_scalar(
            "SELECT g.owner_user_id FROM card_keys k \
             INNER JOIN card_groups g ON g.id = k.group_id WHERE k.id = $1",
        )
        .bind(card_key_id)
        .fetch_optional(p)
        .await?,
    };
    match owner {
        None => Err(ApiError::NotFound(format!("卡密 {card_key_id} 不存在"))),
        Some(_) if user.is_admin() => Ok(()),
        Some(Some(uid)) if uid == user.id => Ok(()),
        Some(_) => Err(ApiError::Forbidden("无权操作该卡密".into())),
    }
}

pub async fn ensure_binding_access(
    pool: &DbPool,
    user: &AuthUser,
    binding_id: i64,
) -> Result<(), ApiError> {
    let owner: Option<Option<i64>> = match pool {
        DbPool::Sqlite(p) => sqlx::query_scalar(
            "SELECT a.owner_user_id FROM delivery_bindings b \
             INNER JOIN accounts a ON a.id = b.account_id WHERE b.id = ?",
        )
        .bind(binding_id)
        .fetch_optional(p)
        .await?,
        DbPool::Postgres(p) => sqlx::query_scalar(
            "SELECT a.owner_user_id FROM delivery_bindings b \
             INNER JOIN accounts a ON a.id = b.account_id WHERE b.id = $1",
        )
        .bind(binding_id)
        .fetch_optional(p)
        .await?,
    };
    match owner {
        None => Err(ApiError::NotFound(format!("发货绑定 {binding_id} 不存在"))),
        Some(_) if user.is_admin() => Ok(()),
        Some(Some(uid)) if uid == user.id => Ok(()),
        Some(_) => Err(ApiError::Forbidden("无权操作该发货绑定".into())),
    }
}

pub async fn ensure_rule_access(
    pool: &DbPool,
    user: &AuthUser,
    rule_id: i64,
) -> Result<(), ApiError> {
    let owner: Option<Option<i64>> = match pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar("SELECT owner_user_id FROM reply_rules WHERE id = ?")
                .bind(rule_id)
                .fetch_optional(p)
                .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_scalar("SELECT owner_user_id FROM reply_rules WHERE id = $1")
                .bind(rule_id)
                .fetch_optional(p)
                .await?
        }
    };
    match owner {
        None => Err(ApiError::NotFound(format!("规则 {rule_id} 不存在"))),
        Some(_) if user.is_admin() => Ok(()),
        Some(Some(uid)) if uid == user.id => Ok(()),
        Some(_) => Err(ApiError::Forbidden("无权修改或删除该回复规则".into())),
    }
}

pub async fn ensure_knowledge_access(
    pool: &DbPool,
    user: &AuthUser,
    knowledge_id: i64,
) -> Result<(), ApiError> {
    let owner: Option<Option<i64>> = match pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar("SELECT owner_user_id FROM knowledge_snippets WHERE id = ?")
                .bind(knowledge_id)
                .fetch_optional(p)
                .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_scalar("SELECT owner_user_id FROM knowledge_snippets WHERE id = $1")
                .bind(knowledge_id)
                .fetch_optional(p)
                .await?
        }
    };
    match owner {
        None => Err(ApiError::NotFound(format!("知识片段 {knowledge_id} 不存在"))),
        Some(_) if user.is_admin() => Ok(()),
        Some(Some(uid)) if uid == user.id => Ok(()),
        Some(_) => Err(ApiError::Forbidden("无权删除该知识片段".into())),
    }
}

pub async fn list_owned_account_ids(
    pool: &DbPool,
    user_id: i64,
) -> Result<std::collections::HashSet<i64>, ApiError> {
    let ids: Vec<i64> = match pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar("SELECT id FROM accounts WHERE owner_user_id = ?")
                .bind(user_id)
                .fetch_all(p)
                .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_scalar("SELECT id FROM accounts WHERE owner_user_id = $1")
                .bind(user_id)
                .fetch_all(p)
                .await?
        }
    };
    Ok(ids.into_iter().collect())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_rfc6070_like_vector() {
        // RFC 7914 / NIST PBKDF2-HMAC-SHA256 vector: password="password", salt="salt", c=1, dkLen=32
        let dk = pbkdf2_hmac_sha256(b"password", b"salt", 1, 32);
        assert_eq!(
            hex::encode(dk),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 2, 32);
        assert_eq!(
            hex::encode(dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn password_hash_and_verify_roundtrip() {
        let h = hash_password("StrongPass!2026");
        assert!(verify_password("StrongPass!2026", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("StrongPass!2026", "bad_format"));
    }

    #[test]
    fn username_validation() {
        assert_eq!(normalize_username(" Admin_01 ").unwrap(), "admin_01");
        assert!(normalize_username("ab").is_err());
        assert!(normalize_username("bad user").is_err());
        assert!(normalize_username("bad@name").is_err());
    }
}
