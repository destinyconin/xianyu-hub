//! 管理后台 Bearer Token 鉴权中间件（常量时间比对，同时支持 WebSocket `?token=` 查询参数）。

use axum::extract::{Request, State};
use axum::http::header::AUTHORIZATION;
use axum::middleware::Next;
use axum::response::Response;

use crate::api::error::ApiError;
use crate::api::state::AppState;

pub async fn require_admin_auth(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let Some(expected) = &state.admin_token else {
        return Ok(next.run(req).await);
    };

    // 1. 优先从 Authorization: Bearer <token> 读取
    let header_token = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer ")));

    // 2. 其次兼容 WebSocket 连接的 ?token=<token> 查询参数
    let query_token = req.uri().query().and_then(|q| {
        q.split('&')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == "token")
            .map(|(_, v)| v)
    });

    let provided = header_token.or(query_token).unwrap_or("");
    if constant_time_eq(provided.as_bytes(), expected.expose().as_bytes()) {
        Ok(next.run(req).await)
    } else {
        Err(ApiError::Unauthorized("invalid or missing admin bearer token".into()))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
