//! 用户认证（登录 / 邀请码注册 / 登出 / 修改密码）与管理员专属用户管理、邀请码管理接口。

use axum::extract::{Extension, Path, State};
use axum::http::header::{SET_COOKIE, USER_AGENT};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use xh_domain::crypto::aad;
use xh_domain::ids::AccountId;
use xh_domain::time::now_ms;
use xh_storage::{DbPool, StorageError};

use crate::api::auth::{
    build_clear_session_cookie, build_session_cookie, check_auth_rate_limit,
    dummy_verify_password_async, extract_client_ip, extract_session_token, generate_session_token,
    hash_password_async, hash_session_token, list_owned_account_ids, load_session_remote_token,
    normalize_username, validate_password, verify_desktop_remote_session, verify_password_async,
    AuthUser, AUTH_RATE_MAX_IP_ATTEMPTS, AUTH_RATE_MAX_USER_ATTEMPTS,
};
use crate::api::error::ApiError;
use crate::api::state::AppState;

/// 去除易混淆字符（0/O/1/I/L）的邀请码字符集。
const INVITE_ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";

#[derive(Serialize)]
pub struct UserProfile {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub role: String,
    pub status: String,
    pub invited_by: Option<i64>,
    pub invited_by_username: Option<String>,
    pub invite_code_used: Option<String>,
    pub account_count: i64,
    pub last_login_at: Option<i64>,
    pub created_at: i64,
}

// =========================================================================
// 公开认证接口：运行模式查询 / 登录 / 邀请码注册 / 登出
// =========================================================================

/// 查询当前部署模式（VPS 服务端 vs 桌面本地安装版）及前端默认认证页签。
pub async fn auth_mode(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let local_users: i64 = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(p)
            .await?,
        DbPool::Postgres(p) => sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(p)
            .await?,
    };
    let desktop_mode = state.is_desktop_mode();
    let has_local_users = local_users > 0;
    let default_auth_tab = if desktop_mode && !has_local_users {
        "register"
    } else {
        "login"
    };
    Ok(Json(json!({
        "desktop_mode": desktop_mode,
        "auth_server_url": state.desktop_auth.as_ref().map(|r| r.base_url()),
        "auth_server_host": state.desktop_auth.as_ref().map(|r| r.display_host()),
        "has_local_users": has_local_users,
        "default_auth_tab": default_auth_tab,
        "require_login_after_register": desktop_mode,
        "sidecar_enabled": state.is_sidecar_enabled(),
    })))
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let ip = extract_client_ip(&headers);
    check_auth_rate_limit(&state, &format!("login_ip:{ip}"), AUTH_RATE_MAX_IP_ATTEMPTS).await?;

    let username = req.username.trim().to_ascii_lowercase();
    if username.is_empty() || req.password.is_empty() {
        return Err(ApiError::BadRequest("请输入用户名和密码".into()));
    }
    check_auth_rate_limit(
        &state,
        &format!("login_user:{username}"),
        AUTH_RATE_MAX_USER_ATTEMPTS,
    )
    .await?;

    // 桌面本地版：通过 HTTPS 中心认证服务器验证账号密码，仅在本机创建影子用户与加密远程会话绑定
    if let Some(remote) = state.desktop_auth.as_ref() {
        let remote_res = remote.login(&username, &req.password).await?;
        let now = now_ms();
        let uid = upsert_desktop_shadow_user(
            &state.pool,
            &remote_res.user.username,
            &remote_res.user.display_name,
            remote_res.user.email.as_deref(),
            now,
        )
        .await?;

        let ua = headers
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(256).collect::<String>());
        let remote_enc = state
            .crypto
            .encrypt_str(remote_res.session_cookie.expose(), aad::REMOTE_SESSION)?;
        let raw_token = create_user_session(
            &state,
            uid,
            ua.as_deref(),
            &ip,
            now,
            Some(&remote_enc),
            Some(now),
        )
        .await?;
        let token_hash = hash_session_token(&raw_token);
        state
            .remote_auth_cache
            .insert(token_hash, crate::api::state::RemoteCacheEntry::Verified)
            .await;

        let cookie =
            build_session_cookie(&raw_token, state.session_ttl_ms / 1000, state.cookie_secure);
        let mut resp = Json(json!({
            "desktop_mode": true,
            "user": {
                "id": uid,
                "username": remote_res.user.username,
                "display_name": remote_res.user.display_name,
                "email": remote_res.user.email,
                "role": "user",
                "status": "active",
            }
        }))
        .into_response();
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(SET_COOKIE, hv);
        }
        return Ok(resp);
    }

    let found: Option<(i64, String, String, Option<String>, String, String, String)> =
        match &state.pool {
            DbPool::Sqlite(p) => sqlx::query_as(
                "SELECT id, username, display_name, email, password_hash, role, status \
                 FROM users WHERE username = ?",
            )
            .bind(&username)
            .fetch_optional(p)
            .await?,
            DbPool::Postgres(p) => sqlx::query_as(
                "SELECT id, username, display_name, email, password_hash, role, status \
                 FROM users WHERE username = $1",
            )
            .bind(&username)
            .fetch_optional(p)
            .await?,
        };

    let Some((uid, uname, display_name, email, pw_hash, role, status)) = found else {
        // 统一执行等耗时 PBKDF2 伪验证，消除用户名枚举时间侧信道
        dummy_verify_password_async(&state, req.password).await;
        return Err(ApiError::Unauthorized("用户名或密码错误".into()));
    };

    if !verify_password_async(&state, req.password, pw_hash).await? {
        return Err(ApiError::Unauthorized("用户名或密码错误".into()));
    }
    if status != "active" {
        return Err(ApiError::Forbidden("该账号已被管理员禁用，请联系管理员".into()));
    }

    let now = now_ms();
    let ua = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(256).collect::<String>());
    let raw_token = create_user_session(&state, uid, ua.as_deref(), &ip, now, None, None).await?;

    match &state.pool {
        DbPool::Sqlite(p) => {
            let _ = sqlx::query("UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?")
                .bind(now)
                .bind(now)
                .bind(uid)
                .execute(p)
                .await;
        }
        DbPool::Postgres(p) => {
            let _ = sqlx::query("UPDATE users SET last_login_at = $1, updated_at = $2 WHERE id = $3")
                .bind(now)
                .bind(now)
                .bind(uid)
                .execute(p)
                .await;
        }
    }

    let cookie = build_session_cookie(&raw_token, state.session_ttl_ms / 1000, state.cookie_secure);
    let mut resp = Json(json!({
        "user": {
            "id": uid,
            "username": uname,
            "display_name": display_name,
            "email": email,
            "role": role,
            "status": status,
        }
    }))
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub password: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub invite_code: String,
}

/// 邀请码注册：无邀请码、无效/过期/作废/用尽邀请码一律拒绝；单事务原子消耗，防止并发双花。
pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<Response, ApiError> {
    let ip = extract_client_ip(&headers);
    check_auth_rate_limit(&state, &format!("register_ip:{ip}"), 10).await?;

    let username = normalize_username(&req.username)?;
    validate_password(&req.password)?;

    let invite_code = req.invite_code.trim().to_ascii_uppercase();
    if invite_code.is_empty() {
        return Err(ApiError::BadRequest("必须填写管理员发放的邀请码才能注册".into()));
    }

    let display_name = req
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(40).collect::<String>())
        .unwrap_or_else(|| username.clone());
    let email = req
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(120).collect::<String>());

    // 桌面本地版：通过中心服务器验证管理员邀请码并注册，注册成功后要求用户手动登录再进入系统
    if let Some(remote) = state.desktop_auth.as_ref() {
        let remote_user = remote
            .register(
                &username,
                &req.password,
                Some(&display_name),
                email.as_deref(),
                &invite_code,
            )
            .await?;
        return Ok(Json(json!({
            "registered": true,
            "require_login": true,
            "desktop_mode": true,
            "user": {
                "username": remote_user.username,
                "display_name": remote_user.display_name,
                "email": remote_user.email,
                "role": "user",
                "status": "active",
            }
        }))
        .into_response());
    }

    let pw_hash = hash_password_async(&state, req.password).await?;
    let now = now_ms();

    let uid: i64 = match &state.pool {
        DbPool::Sqlite(p) => {
            let mut tx = DbPool::begin_sqlite_immediate(p).await?;

            // 1. 原子条件扣减邀请码可用次数，防并发超发
            let claimed = sqlx::query(
                "UPDATE invite_codes SET used_count = used_count + 1, updated_at = ? \
                 WHERE code = ? AND revoked = FALSE AND used_count < max_uses \
                   AND (expires_at IS NULL OR expires_at > ?)",
            )
            .bind(now)
            .bind(&invite_code)
            .bind(now)
            .execute(&mut *tx)
            .await?
            .rows_affected();

            if claimed == 0 {
                tx.rollback().await?;
                return Err(ApiError::BadRequest(
                    "邀请码无效、已过期、已作废或使用次数已用尽".into(),
                ));
            }

            let (invite_id, created_by): (i64, i64) =
                sqlx::query_as("SELECT id, created_by FROM invite_codes WHERE code = ?")
                    .bind(&invite_code)
                    .fetch_one(&mut *tx)
                    .await?;

            let existing: Option<i64> =
                sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
                    .bind(&username)
                    .fetch_optional(&mut *tx)
                    .await?;
            if existing.is_some() {
                tx.rollback().await?;
                return Err(ApiError::Conflict("该用户名已被注册".into()));
            }

            let new_uid: i64 = sqlx::query_scalar(
                "INSERT INTO users \
                 (username, display_name, email, password_hash, role, status, invited_by, invite_code_used, last_login_at, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, 'user', 'active', ?, ?, ?, ?, ?) RETURNING id",
            )
            .bind(&username)
            .bind(&display_name)
            .bind(email.as_deref())
            .bind(&pw_hash)
            .bind(created_by)
            .bind(&invite_code)
            .bind(now)
            .bind(now)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO invite_redemptions (invite_code_id, user_id, used_at) VALUES (?, ?, ?)",
            )
            .bind(invite_id)
            .bind(new_uid)
            .bind(now)
            .execute(&mut *tx)
            .await?;

            tx.commit().await?;
            new_uid
        }
        DbPool::Postgres(p) => {
            let mut tx = DbPool::begin_postgres(p).await?;

            let claimed: Option<(i64, i64)> = sqlx::query_as(
                "UPDATE invite_codes SET used_count = used_count + 1, updated_at = $1 \
                 WHERE code = $2 AND revoked = FALSE AND used_count < max_uses \
                   AND (expires_at IS NULL OR expires_at > $3) \
                 RETURNING id, created_by",
            )
            .bind(now)
            .bind(&invite_code)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?;

            let Some((invite_id, created_by)) = claimed else {
                tx.rollback().await?;
                return Err(ApiError::BadRequest(
                    "邀请码无效、已过期、已作废或使用次数已用尽".into(),
                ));
            };

            let existing: Option<i64> =
                sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
                    .bind(&username)
                    .fetch_optional(&mut *tx)
                    .await?;
            if existing.is_some() {
                tx.rollback().await?;
                return Err(ApiError::Conflict("该用户名已被注册".into()));
            }

            let new_uid: i64 = sqlx::query_scalar(
                "INSERT INTO users \
                 (username, display_name, email, password_hash, role, status, invited_by, invite_code_used, last_login_at, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, 'user', 'active', $5, $6, $7, $8, $9) RETURNING id",
            )
            .bind(&username)
            .bind(&display_name)
            .bind(email.as_deref())
            .bind(&pw_hash)
            .bind(created_by)
            .bind(&invite_code)
            .bind(now)
            .bind(now)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO invite_redemptions (invite_code_id, user_id, used_at) VALUES ($1, $2, $3)",
            )
            .bind(invite_id)
            .bind(new_uid)
            .bind(now)
            .execute(&mut *tx)
            .await?;

            tx.commit().await?;
            new_uid
        }
    };

    let ua = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(256).collect::<String>());
    let raw_token = create_user_session(&state, uid, ua.as_deref(), &ip, now, None, None).await?;
    let cookie = build_session_cookie(&raw_token, state.session_ttl_ms / 1000, state.cookie_secure);

    let mut resp = Json(json!({
        "user": {
            "id": uid,
            "username": username,
            "display_name": display_name,
            "email": email,
            "role": "user",
            "status": "active",
        }
    }))
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    if let Some(raw) = extract_session_token(&headers) {
        let token_hash = hash_session_token(&raw);
        if let Some(remote) = state.desktop_auth.as_ref() {
            if let Ok(Some((remote_tok, _))) = load_session_remote_token(&state, &token_hash).await {
                remote.logout(&remote_tok).await;
            }
            state.remote_auth_cache.invalidate(&token_hash).await;
        }
        let now = now_ms();
        let revoked_uid: Option<i64> = match &state.pool {
            DbPool::Sqlite(p) => sqlx::query_scalar(
                "UPDATE user_sessions SET revoked_at = ? \
                 WHERE token_hash = ? AND revoked_at IS NULL RETURNING user_id",
            )
            .bind(now)
            .bind(&token_hash)
            .fetch_optional(p)
            .await
            .ok()
            .flatten(),
            DbPool::Postgres(p) => sqlx::query_scalar(
                "UPDATE user_sessions SET revoked_at = $1 \
                 WHERE token_hash = $2 AND revoked_at IS NULL RETURNING user_id",
            )
            .bind(now)
            .bind(&token_hash)
            .fetch_optional(p)
            .await
            .ok()
            .flatten(),
        };
        if let Some(uid) = revoked_uid {
            state.notify_user_revoked(uid);
        }
    }

    let clear = build_clear_session_cookie(state.cookie_secure);
    let mut resp = Json(json!({ "logged_out": true })).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

// =========================================================================
// 已登录用户自助接口：获取自身资料 / 修改密码
// =========================================================================

pub async fn me(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<Value>, ApiError> {
    if let Some(remote) = state.desktop_auth.as_ref() {
        let token_hash = user
            .session_token_hash
            .as_deref()
            .ok_or_else(|| ApiError::Unauthorized("无效会话，请重新登录".into()))?;
        verify_desktop_remote_session(&state, remote, token_hash, user.id, true).await?;
    }
    let profile = fetch_user_profile(&state.pool, user.id).await?;
    Ok(Json(json!({
        "user": profile,
        "sidecar_enabled": state.is_sidecar_enabled(),
        "desktop_mode": state.is_desktop_mode(),
        "auth_server_host": state.desktop_auth.as_ref().map(|r| r.display_host()),
    })))
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_password(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<Value>, ApiError> {
    validate_password(&req.new_password)?;

    // 桌面本地版：转发改密请求至中心服务器并吊销本机其他会话
    if let Some(remote) = state.desktop_auth.as_ref() {
        let token_hash = user
            .session_token_hash
            .as_deref()
            .ok_or_else(|| ApiError::Unauthorized("无效会话，请重新登录".into()))?;
        let Some((remote_tok, _)) = load_session_remote_token(&state, token_hash).await? else {
            return Err(ApiError::Unauthorized("登录凭证已失效，请重新登录".into()));
        };
        remote
            .change_password(&remote_tok, &req.current_password, &req.new_password)
            .await?;
        let now = now_ms();
        match &state.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND token_hash != ? AND revoked_at IS NULL",
                )
                .bind(now)
                .bind(user.id)
                .bind(token_hash)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "UPDATE user_sessions SET revoked_at = $1 WHERE user_id = $2 AND token_hash != $3 AND revoked_at IS NULL",
                )
                .bind(now)
                .bind(user.id)
                .bind(token_hash)
                .execute(p)
                .await?;
            }
        }
        state.notify_user_revoked(user.id);
        return Ok(Json(json!({ "updated": true })));
    }
    let stored_hash: String = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
            .bind(user.id)
            .fetch_one(p)
            .await?,
        DbPool::Postgres(p) => {
            sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
                .bind(user.id)
                .fetch_one(p)
                .await?
        }
    };
    if !verify_password_async(&state, req.current_password, stored_hash).await? {
        return Err(ApiError::BadRequest("当前密码不正确".into()));
    }

    let new_hash = hash_password_async(&state, req.new_password).await?;
    let now = now_ms();
    match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
                .bind(&new_hash)
                .bind(now)
                .bind(user.id)
                .execute(p)
                .await?;
            // 吊销其他所有设备的旧会话
            if let Some(cur) = user.session_token_hash.as_deref() {
                sqlx::query(
                    "UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND token_hash != ? AND revoked_at IS NULL",
                )
                .bind(now)
                .bind(user.id)
                .bind(cur)
                .execute(p)
                .await?;
            }
        }
        DbPool::Postgres(p) => {
            sqlx::query("UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3")
                .bind(&new_hash)
                .bind(now)
                .bind(user.id)
                .execute(p)
                .await?;
            if let Some(cur) = user.session_token_hash.as_deref() {
                sqlx::query(
                    "UPDATE user_sessions SET revoked_at = $1 WHERE user_id = $2 AND token_hash != $3 AND revoked_at IS NULL",
                )
                .bind(now)
                .bind(user.id)
                .bind(cur)
                .execute(p)
                .await?;
            }
        }
    }
    state.notify_user_revoked(user.id);

    Ok(Json(json!({ "updated": true })))
}

// =========================================================================
// 管理员专属：用户管理系统
// =========================================================================

pub async fn list_users(State(state): State<AppState>) -> Result<Json<Vec<UserProfile>>, ApiError> {
    let sql = "SELECT u.id, u.username, u.display_name, u.email, u.role, u.status, \
               u.invited_by, inv.username AS invited_by_username, u.invite_code_used, \
               (SELECT COUNT(*) FROM accounts a WHERE a.owner_user_id = u.id) AS account_count, \
               u.last_login_at, u.created_at \
               FROM users u \
               LEFT JOIN users inv ON inv.id = u.invited_by \
               ORDER BY u.id ASC";

    macro_rules! map_u {
        ($r:expr) => {
            Ok::<UserProfile, sqlx::Error>(UserProfile {
                id: $r.try_get("id")?,
                username: $r.try_get("username")?,
                display_name: $r.try_get("display_name")?,
                email: $r.try_get("email")?,
                role: $r.try_get("role")?,
                status: $r.try_get("status")?,
                invited_by: $r.try_get("invited_by")?,
                invited_by_username: $r.try_get("invited_by_username")?,
                invite_code_used: $r.try_get("invite_code_used")?,
                account_count: $r.try_get("account_count")?,
                last_login_at: $r.try_get("last_login_at")?,
                created_at: $r.try_get("created_at")?,
            })
        };
    }

    let list = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query(sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_u!(r))
            .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(p) => sqlx::query(sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_u!(r))
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(Json(list))
}

#[derive(Deserialize)]
pub struct AdminCreateUserRequest {
    pub username: String,
    pub password: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    #[serde(default = "default_user_role")]
    pub role: String,
}

fn default_user_role() -> String {
    "user".to_owned()
}

pub async fn admin_create_user(
    State(state): State<AppState>,
    Extension(admin): Extension<AuthUser>,
    Json(req): Json<AdminCreateUserRequest>,
) -> Result<Json<UserProfile>, ApiError> {
    let username = normalize_username(&req.username)?;
    validate_password(&req.password)?;
    let role = validate_role(&req.role)?;
    let display_name = req
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(40).collect::<String>())
        .unwrap_or_else(|| username.clone());
    let email = req
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(120).collect::<String>());
    let pw_hash = hash_password_async(&state, req.password).await?;
    let now = now_ms();

    let id: i64 = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query_scalar(
            "INSERT INTO users \
             (username, display_name, email, password_hash, role, status, invited_by, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?) RETURNING id",
        )
        .bind(&username)
        .bind(&display_name)
        .bind(email.as_deref())
        .bind(&pw_hash)
        .bind(role)
        .bind(admin.id)
        .bind(now)
        .bind(now)
        .fetch_one(p)
        .await?,
        DbPool::Postgres(p) => sqlx::query_scalar(
            "INSERT INTO users \
             (username, display_name, email, password_hash, role, status, invited_by, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, 'active', $6, $7, $8) RETURNING id",
        )
        .bind(&username)
        .bind(&display_name)
        .bind(email.as_deref())
        .bind(&pw_hash)
        .bind(role)
        .bind(admin.id)
        .bind(now)
        .bind(now)
        .fetch_one(p)
        .await?,
    };

    fetch_user_profile(&state.pool, id).await.map(Json)
}

#[derive(Deserialize)]
pub struct AdminUpdateUserRequest {
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub role: Option<String>,
    pub status: Option<String>,
}

pub async fn admin_update_user(
    State(state): State<AppState>,
    Extension(admin): Extension<AuthUser>,
    Path(target_id): Path<i64>,
    Json(req): Json<AdminUpdateUserRequest>,
) -> Result<Json<UserProfile>, ApiError> {
    let target = fetch_user_profile(&state.pool, target_id).await?;

    let next_role = match req.role.as_deref() {
        Some(r) => Some(validate_role(r)?),
        None => None,
    };
    let next_status = match req.status.as_deref() {
        Some(s) => Some(validate_user_status(s)?),
        None => None,
    };

    if target_id == admin.id {
        if next_status == Some("disabled") {
            return Err(ApiError::BadRequest("不能禁用当前登录的管理员账号".into()));
        }
        if next_role == Some("user") {
            return Err(ApiError::BadRequest("不能降级当前登录的管理员角色".into()));
        }
    }

    let demoting_admin = target.role == "admin"
        && (next_role == Some("user") || next_status == Some("disabled"));
    if demoting_admin && count_active_admins(&state.pool).await? <= 1 {
        return Err(ApiError::BadRequest(
            "系统必须至少保留 1 个活跃管理员账号".into(),
        ));
    }

    let display_name = req
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(40).collect::<String>());
    let email = req
        .email
        .as_deref()
        .map(str::trim)
        .map(|s| s.chars().take(120).collect::<String>());
    let now = now_ms();

    match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query(
                "UPDATE users SET \
                 display_name = COALESCE(?, display_name), \
                 email = COALESCE(?, email), \
                 role = COALESCE(?, role), \
                 status = COALESCE(?, status), \
                 updated_at = ? WHERE id = ?",
            )
            .bind(display_name.as_deref())
            .bind(email.as_deref())
            .bind(next_role)
            .bind(next_status)
            .bind(now)
            .bind(target_id)
            .execute(p)
            .await?;
        }
        DbPool::Postgres(p) => {
            sqlx::query(
                "UPDATE users SET \
                 display_name = COALESCE($1, display_name), \
                 email = COALESCE($2, email), \
                 role = COALESCE($3, role), \
                 status = COALESCE($4, status), \
                 updated_at = $5 WHERE id = $6",
            )
            .bind(display_name.as_deref())
            .bind(email.as_deref())
            .bind(next_role)
            .bind(next_status)
            .bind(now)
            .bind(target_id)
            .execute(p)
            .await?;
        }
    }

    if next_status == Some("disabled") {
        revoke_all_user_sessions(&state.pool, target_id, now).await?;
        state.notify_user_revoked(target_id);
    } else if next_role.is_some_and(|r| r != target.role) {
        state.notify_user_revoked(target_id);
    }

    fetch_user_profile(&state.pool, target_id).await.map(Json)
}

#[derive(Deserialize)]
pub struct AdminResetPasswordRequest {
    pub new_password: String,
}

pub async fn admin_reset_password(
    State(state): State<AppState>,
    Path(target_id): Path<i64>,
    Json(req): Json<AdminResetPasswordRequest>,
) -> Result<Json<Value>, ApiError> {
    validate_password(&req.new_password)?;
    let _ = fetch_user_profile(&state.pool, target_id).await?;
    let pw_hash = hash_password_async(&state, req.new_password).await?;
    let now = now_ms();

    match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
                .bind(&pw_hash)
                .bind(now)
                .bind(target_id)
                .execute(p)
                .await?;
        }
        DbPool::Postgres(p) => {
            sqlx::query("UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3")
                .bind(&pw_hash)
                .bind(now)
                .bind(target_id)
                .execute(p)
                .await?;
        }
    }
    revoke_all_user_sessions(&state.pool, target_id, now).await?;
    state.notify_user_revoked(target_id);
    Ok(Json(json!({ "id": target_id, "reset": true })))
}

pub async fn admin_delete_user(
    State(state): State<AppState>,
    Extension(admin): Extension<AuthUser>,
    Path(target_id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    if target_id == admin.id {
        return Err(ApiError::BadRequest("不能删除当前登录的管理员账号".into()));
    }
    let target = fetch_user_profile(&state.pool, target_id).await?;
    if target.role == "admin" && target.status == "active" && count_active_admins(&state.pool).await? <= 1 {
        return Err(ApiError::BadRequest(
            "系统必须至少保留 1 个活跃管理员账号".into(),
        ));
    }

    // 停止并停用该用户名下所有正在运行的闲鱼账号 Actor，防止产生孤儿常驻任务
    let owned_accounts = list_owned_account_ids(&state.pool, target_id).await?;
    for aid in owned_accounts {
        let _ = state.supervisor.remove_account(AccountId(aid)).await;
    }
    let now = now_ms();
    match &state.pool {
        DbPool::Sqlite(p) => {
            let _ = sqlx::query(
                "UPDATE accounts SET enabled = FALSE, status = 'disabled', \
                 status_reason = '原所属用户已删除', updated_at = ? WHERE owner_user_id = ?",
            )
            .bind(now)
            .bind(target_id)
            .execute(p)
            .await;
        }
        DbPool::Postgres(p) => {
            let _ = sqlx::query(
                "UPDATE accounts SET enabled = FALSE, status = 'disabled', \
                 status_reason = '原所属用户已删除', updated_at = $1 WHERE owner_user_id = $2",
            )
            .bind(now)
            .bind(target_id)
            .execute(p)
            .await;
        }
    }

    let affected = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(target_id)
            .execute(p)
            .await?
            .rows_affected(),
        DbPool::Postgres(p) => sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(target_id)
            .execute(p)
            .await?
            .rows_affected(),
    };
    if affected == 0 {
        return Err(ApiError::NotFound(format!("用户 {target_id} 不存在")));
    }
    state.notify_user_revoked(target_id);
    Ok(Json(json!({ "id": target_id, "deleted": true })))
}

// =========================================================================
// 管理员专属：邀请码管理系统
// =========================================================================

#[derive(Serialize)]
pub struct InviteRedemptionView {
    pub user_id: i64,
    pub username: String,
    pub used_at: i64,
}

#[derive(Serialize)]
pub struct InviteCodeView {
    pub id: i64,
    pub code: String,
    pub note: Option<String>,
    pub created_by: i64,
    pub created_by_username: String,
    pub max_uses: i64,
    pub used_count: i64,
    pub expires_at: Option<i64>,
    pub revoked: bool,
    pub status: String, // active | exhausted | expired | revoked
    pub created_at: i64,
    pub redemptions: Vec<InviteRedemptionView>,
}

pub async fn list_invites(
    State(state): State<AppState>,
) -> Result<Json<Vec<InviteCodeView>>, ApiError> {
    let now = now_ms();
    let sql = "SELECT ic.id, ic.code, ic.note, ic.created_by, u.username AS created_by_username, \
               ic.max_uses, ic.used_count, ic.expires_at, ic.revoked, ic.created_at \
               FROM invite_codes ic \
               INNER JOIN users u ON u.id = ic.created_by \
               ORDER BY ic.id DESC";

    let redemption_sql = "SELECT r.invite_code_id, r.user_id, u.username, r.used_at \
                          FROM invite_redemptions r \
                          INNER JOIN users u ON u.id = r.user_id \
                          ORDER BY r.used_at DESC";

    let mut redemptions_map: std::collections::HashMap<i64, Vec<InviteRedemptionView>> =
        std::collections::HashMap::new();

    match &state.pool {
        DbPool::Sqlite(p) => {
            for r in sqlx::query(redemption_sql).fetch_all(p).await? {
                let cid: i64 = r.try_get("invite_code_id")?;
                redemptions_map
                    .entry(cid)
                    .or_default()
                    .push(InviteRedemptionView {
                        user_id: r.try_get("user_id")?,
                        username: r.try_get("username")?,
                        used_at: r.try_get("used_at")?,
                    });
            }
        }
        DbPool::Postgres(p) => {
            for r in sqlx::query(redemption_sql).fetch_all(p).await? {
                let cid: i64 = r.try_get("invite_code_id")?;
                redemptions_map
                    .entry(cid)
                    .or_default()
                    .push(InviteRedemptionView {
                        user_id: r.try_get("user_id")?,
                        username: r.try_get("username")?,
                        used_at: r.try_get("used_at")?,
                    });
            }
        }
    }

    macro_rules! map_ic {
        ($r:expr) => {{
            let id: i64 = $r.try_get("id")?;
            let max_uses: i64 = $r.try_get("max_uses")?;
            let used_count: i64 = $r.try_get("used_count")?;
            let expires_at: Option<i64> = $r.try_get("expires_at")?;
            let revoked: bool = $r.try_get("revoked")?;
            let status = if revoked {
                "revoked"
            } else if used_count >= max_uses {
                "exhausted"
            } else if expires_at.is_some_and(|exp| exp <= now) {
                "expired"
            } else {
                "active"
            };
            Ok::<InviteCodeView, sqlx::Error>(InviteCodeView {
                id,
                code: $r.try_get("code")?,
                note: $r.try_get("note")?,
                created_by: $r.try_get("created_by")?,
                created_by_username: $r.try_get("created_by_username")?,
                max_uses,
                used_count,
                expires_at,
                revoked,
                status: status.to_owned(),
                created_at: $r.try_get("created_at")?,
                redemptions: redemptions_map.remove(&id).unwrap_or_default(),
            })
        }};
    }

    let out = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query(sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_ic!(r))
            .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(p) => sqlx::query(sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_ic!(r))
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct CreateInviteRequest {
    pub note: Option<String>,
    #[serde(default = "default_one")]
    pub count: usize,
    #[serde(default = "default_one_i64")]
    pub max_uses: i64,
    /// 可选有效天数（留空表示永不过期）。
    pub expires_in_days: Option<i64>,
}

fn default_one() -> usize {
    1
}
fn default_one_i64() -> i64 {
    1
}

pub async fn create_invites(
    State(state): State<AppState>,
    Extension(admin): Extension<AuthUser>,
    Json(req): Json<CreateInviteRequest>,
) -> Result<Json<Value>, ApiError> {
    if let Some(d) = req.expires_in_days {
        if d <= 0 {
            return Err(ApiError::BadRequest(
                "有效天数必须大于 0（留空表示永不过期）".into(),
            ));
        }
    }
    let count = req.count.clamp(1, 50);
    let max_uses = req.max_uses.clamp(1, 100);
    let now = now_ms();
    let expires_at = req
        .expires_in_days
        .map(|d| now + d.min(3650) * 86_400_000);
    let note = req
        .note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(120).collect::<String>());

    let mut created = Vec::with_capacity(count);
    match &state.pool {
        DbPool::Sqlite(p) => {
            let mut tx = DbPool::begin_sqlite_immediate(p).await?;
            for _ in 0..count {
                let mut inserted = None;
                for _attempt in 0..5 {
                    let code = generate_invite_code();
                    let res = sqlx::query_scalar::<_, i64>(
                        "INSERT INTO invite_codes \
                         (code, note, created_by, max_uses, used_count, expires_at, revoked, created_at, updated_at) \
                         VALUES (?, ?, ?, ?, 0, ?, FALSE, ?, ?) RETURNING id",
                    )
                    .bind(&code)
                    .bind(note.as_deref())
                    .bind(admin.id)
                    .bind(max_uses)
                    .bind(expires_at)
                    .bind(now)
                    .bind(now)
                    .fetch_one(&mut *tx)
                    .await;
                    match res {
                        Ok(id) => {
                            inserted = Some((id, code));
                            break;
                        }
                        Err(ref e) if StorageError::is_sqlx_unique_violation(e) => continue,
                        Err(e) => return Err(ApiError::from(e)),
                    }
                }
                let (id, code) = inserted
                    .ok_or_else(|| ApiError::Internal("failed generating unique invite code".into()))?;
                created.push(json!({
                    "id": id,
                    "code": code,
                    "max_uses": max_uses,
                    "expires_at": expires_at,
                    "note": note,
                }));
            }
            tx.commit().await?;
        }
        DbPool::Postgres(p) => {
            let mut tx = DbPool::begin_postgres(p).await?;
            for _ in 0..count {
                let mut inserted = None;
                for _attempt in 0..5 {
                    let code = generate_invite_code();
                    let res = sqlx::query_scalar::<_, i64>(
                        "INSERT INTO invite_codes \
                         (code, note, created_by, max_uses, used_count, expires_at, revoked, created_at, updated_at) \
                         VALUES ($1, $2, $3, $4, 0, $5, FALSE, $6, $7) \
                         ON CONFLICT (code) DO NOTHING RETURNING id",
                    )
                    .bind(&code)
                    .bind(note.as_deref())
                    .bind(admin.id)
                    .bind(max_uses)
                    .bind(expires_at)
                    .bind(now)
                    .bind(now)
                    .fetch_optional(&mut *tx)
                    .await?;
                    if let Some(id) = res {
                        inserted = Some((id, code));
                        break;
                    }
                }
                let (id, code) = inserted
                    .ok_or_else(|| ApiError::Internal("failed generating unique invite code".into()))?;
                created.push(json!({
                    "id": id,
                    "code": code,
                    "max_uses": max_uses,
                    "expires_at": expires_at,
                    "note": note,
                }));
            }
            tx.commit().await?;
        }
    }

    Ok(Json(json!({ "invites": created })))
}

pub async fn revoke_invite(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let now = now_ms();
    let affected = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query("UPDATE invite_codes SET revoked = TRUE, updated_at = ? WHERE id = ?")
                .bind(now)
                .bind(id)
                .execute(p)
                .await?
                .rows_affected()
        }
        DbPool::Postgres(p) => {
            sqlx::query("UPDATE invite_codes SET revoked = TRUE, updated_at = $1 WHERE id = $2")
                .bind(now)
                .bind(id)
                .execute(p)
                .await?
                .rows_affected()
        }
    };
    if affected == 0 {
        return Err(ApiError::NotFound(format!("邀请码 {id} 不存在")));
    }
    Ok(Json(json!({ "id": id, "revoked": true })))
}

pub async fn delete_invite(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let affected = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query("DELETE FROM invite_codes WHERE id = ?")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
        DbPool::Postgres(p) => sqlx::query("DELETE FROM invite_codes WHERE id = $1")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
    };
    if affected == 0 {
        return Err(ApiError::NotFound(format!("邀请码 {id} 不存在")));
    }
    Ok(Json(json!({ "id": id, "deleted": true })))
}

// =========================================================================
// Internal Helpers
// =========================================================================

fn generate_invite_code() -> String {
    let mut rng = rand::rngs::OsRng;
    let mut part = |len: usize| -> String {
        (0..len)
            .map(|_| INVITE_ALPHABET[rng.gen_range(0..INVITE_ALPHABET.len())] as char)
            .collect()
    };
    format!("XY-{}-{}-{}", part(4), part(4), part(4))
}

fn validate_role(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim() {
        "admin" => Ok("admin"),
        "user" => Ok("user"),
        other => Err(ApiError::BadRequest(format!(
            "无效角色 `{other}`（仅支持 admin / user）"
        ))),
    }
}

fn validate_user_status(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim() {
        "active" => Ok("active"),
        "disabled" => Ok("disabled"),
        other => Err(ApiError::BadRequest(format!(
            "无效状态 `{other}`（仅支持 active / disabled）"
        ))),
    }
}

async fn upsert_desktop_shadow_user(
    pool: &DbPool,
    username: &str,
    display_name: &str,
    email: Option<&str>,
    now: i64,
) -> Result<i64, ApiError> {
    let existing: Option<i64> = match pool {
        DbPool::Sqlite(p) => sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
            .bind(username)
            .fetch_optional(p)
            .await?,
        DbPool::Postgres(p) => sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
            .bind(username)
            .fetch_optional(p)
            .await?,
    };
    if let Some(uid) = existing {
        match pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "UPDATE users SET display_name = ?, email = ?, role = 'user', status = 'active', \
                     last_login_at = ?, updated_at = ? WHERE id = ?",
                )
                .bind(display_name)
                .bind(email)
                .bind(now)
                .bind(now)
                .bind(uid)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "UPDATE users SET display_name = $1, email = $2, role = 'user', status = 'active', \
                     last_login_at = $3, updated_at = $4 WHERE id = $5",
                )
                .bind(display_name)
                .bind(email)
                .bind(now)
                .bind(now)
                .bind(uid)
                .execute(p)
                .await?;
            }
        }
        return Ok(uid);
    }

    let uid: i64 = match pool {
        DbPool::Sqlite(p) => sqlx::query_scalar(
            "INSERT INTO users \
             (username, display_name, email, password_hash, role, status, last_login_at, created_at, updated_at) \
             VALUES (?, ?, ?, 'remote_auth_only', 'user', 'active', ?, ?, ?) RETURNING id",
        )
        .bind(username)
        .bind(display_name)
        .bind(email)
        .bind(now)
        .bind(now)
        .bind(now)
        .fetch_one(p)
        .await?,
        DbPool::Postgres(p) => sqlx::query_scalar(
            "INSERT INTO users \
             (username, display_name, email, password_hash, role, status, last_login_at, created_at, updated_at) \
             VALUES ($1, $2, $3, 'remote_auth_only', 'user', 'active', $4, $5, $6) RETURNING id",
        )
        .bind(username)
        .bind(display_name)
        .bind(email)
        .bind(now)
        .bind(now)
        .bind(now)
        .fetch_one(p)
        .await?,
    };
    Ok(uid)
}

async fn create_user_session(
    state: &AppState,
    user_id: i64,
    user_agent: Option<&str>,
    ip_addr: &str,
    now: i64,
    remote_session_enc: Option<&[u8]>,
    remote_verified_at: Option<i64>,
) -> Result<String, ApiError> {
    let raw_token = generate_session_token();
    let token_hash = hash_session_token(&raw_token);
    let expires_at = now + state.session_ttl_ms;

    match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query(
                "INSERT INTO user_sessions \
                 (token_hash, user_id, user_agent, ip_addr, expires_at, created_at, last_seen_at, remote_session_enc, remote_verified_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&token_hash)
            .bind(user_id)
            .bind(user_agent)
            .bind(ip_addr)
            .bind(expires_at)
            .bind(now)
            .bind(now)
            .bind(remote_session_enc)
            .bind(remote_verified_at)
            .execute(p)
            .await?;
            // 顺带清理过期旧会话
            let _ = sqlx::query("DELETE FROM user_sessions WHERE expires_at < ?")
                .bind(now - 86_400_000)
                .execute(p)
                .await;
        }
        DbPool::Postgres(p) => {
            sqlx::query(
                "INSERT INTO user_sessions \
                 (token_hash, user_id, user_agent, ip_addr, expires_at, created_at, last_seen_at, remote_session_enc, remote_verified_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(&token_hash)
            .bind(user_id)
            .bind(user_agent)
            .bind(ip_addr)
            .bind(expires_at)
            .bind(now)
            .bind(now)
            .bind(remote_session_enc)
            .bind(remote_verified_at)
            .execute(p)
            .await?;
            let _ = sqlx::query("DELETE FROM user_sessions WHERE expires_at < $1")
                .bind(now - 86_400_000)
                .execute(p)
                .await;
        }
    }
    Ok(raw_token)
}

async fn revoke_all_user_sessions(pool: &DbPool, user_id: i64, now: i64) -> Result<(), ApiError> {
    match pool {
        DbPool::Sqlite(p) => {
            sqlx::query(
                "UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(user_id)
            .execute(p)
            .await?;
        }
        DbPool::Postgres(p) => {
            sqlx::query(
                "UPDATE user_sessions SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(user_id)
            .execute(p)
            .await?;
        }
    }
    Ok(())
}

async fn count_active_admins(pool: &DbPool) -> Result<i64, ApiError> {
    let cnt: i64 = match pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'")
                .fetch_one(p)
                .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'")
                .fetch_one(p)
                .await?
        }
    };
    Ok(cnt)
}

async fn fetch_user_profile(pool: &DbPool, user_id: i64) -> Result<UserProfile, ApiError> {
    let sql_sqlite = "SELECT u.id, u.username, u.display_name, u.email, u.role, u.status, \
                      u.invited_by, inv.username AS invited_by_username, u.invite_code_used, \
                      (SELECT COUNT(*) FROM accounts a WHERE a.owner_user_id = u.id) AS account_count, \
                      u.last_login_at, u.created_at \
                      FROM users u LEFT JOIN users inv ON inv.id = u.invited_by WHERE u.id = ?";
    let sql_pg = "SELECT u.id, u.username, u.display_name, u.email, u.role, u.status, \
                  u.invited_by, inv.username AS invited_by_username, u.invite_code_used, \
                  (SELECT COUNT(*) FROM accounts a WHERE a.owner_user_id = u.id) AS account_count, \
                  u.last_login_at, u.created_at \
                  FROM users u LEFT JOIN users inv ON inv.id = u.invited_by WHERE u.id = $1";

    macro_rules! map_u {
        ($r:expr) => {
            Ok::<UserProfile, sqlx::Error>(UserProfile {
                id: $r.try_get("id")?,
                username: $r.try_get("username")?,
                display_name: $r.try_get("display_name")?,
                email: $r.try_get("email")?,
                role: $r.try_get("role")?,
                status: $r.try_get("status")?,
                invited_by: $r.try_get("invited_by")?,
                invited_by_username: $r.try_get("invited_by_username")?,
                invite_code_used: $r.try_get("invite_code_used")?,
                account_count: $r.try_get("account_count")?,
                last_login_at: $r.try_get("last_login_at")?,
                created_at: $r.try_get("created_at")?,
            })
        };
    }

    let opt = match pool {
        DbPool::Sqlite(p) => sqlx::query(sql_sqlite)
            .bind(user_id)
            .fetch_optional(p)
            .await?
            .map(|r| map_u!(r))
            .transpose()?,
        DbPool::Postgres(p) => sqlx::query(sql_pg)
            .bind(user_id)
            .fetch_optional(p)
            .await?
            .map(|r| map_u!(r))
            .transpose()?,
    };
    opt.ok_or_else(|| ApiError::NotFound(format!("用户 {user_id} 不存在")))
}
