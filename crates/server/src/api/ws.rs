//! 管理后台实时事件推送 WebSocket（`/ws/events`）：
//! - 严格校验 `Origin` 头防范跨站 WebSocket 劫持（CSWSH）；
//! - 订阅会话吊销广播 + 30 秒服务端 Ping 心跳与会话复核（用户被禁用/降权/改密/登出后立即断开）；
//! - 按当前登录用户归属严格过滤事件流。

use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Extension, State, WebSocketUpgrade};
use axum::http::header::{COOKIE, HOST, ORIGIN};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use futures::{SinkExt, StreamExt};
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;
use tracing::{debug, warn};
use url::Url;
use xh_supervisor::SupervisorEvent;

use crate::api::auth::{
    ensure_account_access, list_owned_account_ids, verify_active_session_user, AuthUser,
    SESSION_COOKIE_NAME,
};
use crate::api::error::ApiError;
use crate::api::state::AppState;

pub async fn ws_events(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    validate_ws_origin(&headers, &state.cors_origins)?;
    Ok(ws
        .on_upgrade(move |socket| handle_socket(socket, state, user))
        .into_response())
}

fn validate_ws_origin(headers: &HeaderMap, cors_origins: &[String]) -> Result<(), ApiError> {
    let origin_opt = headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let uses_cookie = headers
        .get(COOKIE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|c| c.contains(SESSION_COOKIE_NAME));

    let Some(origin) = origin_opt else {
        if uses_cookie {
            return Err(ApiError::Forbidden(
                "WebSocket 握手缺少合法的 Origin 请求头".into(),
            ));
        }
        return Ok(());
    };

    if cors_origins
        .iter()
        .any(|o| o.trim() == "*" || o.trim().eq_ignore_ascii_case(origin))
    {
        return Ok(());
    }

    let parsed = Url::parse(origin)
        .map_err(|_| ApiError::Forbidden("WebSocket Origin 格式非法".into()))?;
    let origin_host = parsed
        .host_str()
        .ok_or_else(|| ApiError::Forbidden("WebSocket Origin 缺少主机名".into()))?;
    let origin_authority = match parsed.port() {
        Some(p) => format!("{origin_host}:{p}"),
        None => origin_host.to_owned(),
    };

    let req_host = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Forbidden("WebSocket 握手缺少 Host 请求头".into()))?;

    // 允许标准默认端口省略（如 https://yubot.xxbot.org 对 Host: yubot.xxbot.org 或 yubot.xxbot.org:443）
    let matches_host = origin_authority.eq_ignore_ascii_case(req_host)
        || (parsed.port().is_none()
            && ((parsed.scheme() == "https"
                && req_host.eq_ignore_ascii_case(&format!("{origin_host}:443")))
                || (parsed.scheme() == "http"
                    && req_host.eq_ignore_ascii_case(&format!("{origin_host}:80")))));

    if !matches_host {
        warn!(origin, host = req_host, "rejected cross-origin websocket upgrade");
        return Err(ApiError::Forbidden("拒绝跨站 WebSocket 连接".into()));
    }
    Ok(())
}

fn event_account_id(ev: &SupervisorEvent) -> i64 {
    match ev {
        SupervisorEvent::AccountStatusChanged { account_id, .. }
        | SupervisorEvent::ChatReplied { account_id, .. }
        | SupervisorEvent::DeliveryCompleted { account_id, .. }
        | SupervisorEvent::AutoRateCompleted { account_id, .. }
        | SupervisorEvent::RedFlowerSent { account_id, .. } => *account_id,
    }
}

async fn handle_socket(socket: WebSocket, state: AppState, mut user: AuthUser) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.supervisor.subscribe_events();
    let mut revoked_rx = state.session_revoked_tx.subscribe();
    let mut heartbeat = tokio::time::interval(Duration::from_secs(30));
    heartbeat.tick().await;
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // 1. 推送当前用户有权查看的账号初始快照
    let accounts = if user.is_admin() {
        state.supervisor.list_snapshots()
    } else {
        let owned = list_owned_account_ids(&state.pool, user.id)
            .await
            .unwrap_or_default();
        state
            .supervisor
            .list_snapshots()
            .into_iter()
            .filter(|s| owned.contains(&s.account_id))
            .collect()
    };

    let init = json!({
        "type": "snapshot",
        "accounts": accounts,
    });
    if sender.send(Message::Text(init.to_string().into())).await.is_err() {
        return;
    }

    // 2. 持续转发可见事件 + 监听会话失效通知 + 30 秒服务端 Ping 心跳与会话复核
    loop {
        tokio::select! {
            rev = revoked_rx.recv() => {
                let need_check = match rev {
                    Ok(uid) => uid == user.id,
                    Err(RecvError::Lagged(_)) => true,
                    Err(RecvError::Closed) => false,
                };
                if need_check {
                    match verify_active_session_user(&state, &user).await {
                        Ok(Some(fresh)) if fresh.role == user.role => {
                            user = fresh;
                        }
                        _ => {
                            debug!(user_id = user.id, "closing ws due to revoked session or role change");
                            let _ = sender.send(Message::Close(None)).await;
                            break;
                        }
                    }
                }
            }
            _ = heartbeat.tick() => {
                match verify_active_session_user(&state, &user).await {
                    Ok(Some(fresh)) if fresh.role == user.role => {
                        user = fresh;
                    }
                    _ => {
                        debug!(user_id = user.id, "closing ws after periodic session recheck failed");
                        let _ = sender.send(Message::Close(None)).await;
                        break;
                    }
                }
                if sender.send(Message::Ping(b"keepalive".to_vec().into())).await.is_err() {
                    break;
                }
            }
            ev = rx.recv() => {
                match ev {
                    Ok(event) => {
                        if !user.is_admin() {
                            let aid = event_account_id(&event);
                            if ensure_account_access(&state.pool, &user, aid).await.is_err() {
                                continue;
                            }
                        }
                        if let Ok(text) = serde_json::to_string(&event) {
                            if sender.send(Message::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        let warn_msg = json!({ "type": "lagged", "skipped": skipped });
                        let _ = sender.send(Message::Text(warn_msg.to_string().into())).await;
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            inbound = receiver.next() => {
                match inbound {
                    Some(Ok(Message::Ping(p))) => {
                        if sender.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
    debug!(user_id = user.id, "ws client disconnected");
}
