//! Axum 管理后台路由装配（REST API + WebSocket + OpenAPI + 鉴权 + CORS + 可选静态 SPA）。

pub mod accounts;
pub mod auth;
pub mod cards;
pub mod error;
pub mod mock;
pub mod openapi;
pub mod orders;
pub mod qr;
pub mod rules;
pub mod state;
pub mod stats;
pub mod ui;
pub mod ws;

use std::path::PathBuf;

use axum::http::{HeaderValue, Method};
use axum::middleware;
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

use crate::api::auth::require_admin_auth;
use crate::api::state::AppState;
use crate::config::ServerConfig;

/// 构建完整的 Axum 应用路由。
pub fn build_router(state: AppState, server_cfg: &ServerConfig) -> Router {
    let protected = Router::new()
        // 统计与告警
        .route("/api/v1/stats/overview", get(stats::overview))
        .route("/api/v1/alerts", get(stats::list_alerts))
        .route("/api/v1/alerts/{id}/ack", post(stats::ack_alert))
        // 闲鱼扫码登录（支持新增账号前扫码 + 已有账号续期扫码）
        .route("/api/v1/qr/capabilities", get(qr::capabilities))
        .route("/api/v1/qr/start", post(qr::start_qr))
        .route("/api/v1/qr/{token}", get(qr::poll_qr))
        .route("/api/v1/mock/qr/{token}/action", post(qr::mock_qr_action))
        // 账号生命周期、扫码与商品档案
        .route(
            "/api/v1/accounts",
            get(accounts::list_accounts).post(accounts::create_account),
        )
        .route(
            "/api/v1/accounts/{id}",
            patch(accounts::update_account).delete(accounts::delete_account),
        )
        .route("/api/v1/accounts/{id}/start", post(accounts::start_account))
        .route("/api/v1/accounts/{id}/pause", post(accounts::pause_account))
        .route(
            "/api/v1/accounts/{id}/messages",
            post(accounts::send_manual_message),
        )
        .route(
            "/api/v1/accounts/{id}/qr/start",
            post(accounts::start_qr_login),
        )
        .route(
            "/api/v1/accounts/{id}/qr/{token}",
            get(accounts::poll_qr_login),
        )
        .route(
            "/api/v1/accounts/{id}/items",
            get(accounts::list_account_items),
        )
        .route(
            "/api/v1/accounts/{id}/items/{item_id}",
            put(accounts::upsert_item),
        )
        // 卡密池与发货绑定
        .route(
            "/api/v1/card-groups",
            get(cards::list_card_groups).post(cards::create_card_group),
        )
        .route(
            "/api/v1/card-groups/{id}",
            delete(cards::delete_card_group),
        )
        .route(
            "/api/v1/card-groups/{id}/import",
            post(cards::import_cards),
        )
        .route("/api/v1/card-groups/{id}/keys", get(cards::list_card_keys))
        .route("/api/v1/card-keys/{id}/void", post(cards::void_card_key))
        .route(
            "/api/v1/bindings",
            get(cards::list_bindings).put(cards::upsert_binding),
        )
        .route("/api/v1/bindings/{id}", delete(cards::delete_binding))
        // 订单流水、手动补发与补偿触发
        .route("/api/v1/orders", get(orders::list_orders))
        .route("/api/v1/orders/{order_id}", get(orders::get_order))
        .route(
            "/api/v1/orders/{order_id}/retry",
            post(orders::manual_retry_order),
        )
        .route("/api/v1/reconcile/run", post(orders::run_reconcile_now))
        // 自动回复规则、RAG 知识与会话托管
        .route(
            "/api/v1/rules",
            get(rules::list_rules).post(rules::create_rule),
        )
        .route(
            "/api/v1/rules/{id}",
            patch(rules::update_rule).delete(rules::delete_rule),
        )
        .route(
            "/api/v1/knowledge",
            get(rules::list_knowledge).post(rules::create_knowledge),
        )
        .route("/api/v1/knowledge/{id}", delete(rules::delete_knowledge))
        .route("/api/v1/conversations", get(rules::list_conversations))
        .route(
            "/api/v1/conversations/{account_id}/{session_id}/auto-reply",
            post(rules::toggle_session_auto_reply),
        )
        // Mock 调试接口
        .route("/api/v1/mock/accounts/{id}/chat", post(mock::inject_chat))
        .route(
            "/api/v1/mock/accounts/{id}/payment",
            post(mock::inject_payment),
        )
        .route(
            "/api/v1/mock/accounts/{id}/refund",
            post(mock::inject_refund),
        )
        .route("/api/v1/mock/accounts/{id}/risk", post(mock::inject_risk))
        .route("/api/v1/mock/accounts/{id}/fault", post(mock::inject_fault))
        .route(
            "/api/v1/mock/accounts/{id}/outbox",
            get(mock::inspect_outbox),
        )
        // 实时事件推送 WebSocket
        .route("/ws/events", get(ws::ws_events))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_admin_auth,
        ));

    let mut router = Router::new()
        .route("/healthz", get(stats::healthz))
        .route("/openapi.json", get(openapi::openapi_json))
        .merge(protected);

    let custom_spa = server_cfg
        .static_dir
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.exists());

    if let Some(root) = custom_spa {
        let spa = ServeDir::new(&root).fallback(ServeFile::new(root.join("index.html")));
        router = router.fallback_service(spa);
    } else {
        router = router
            .route("/", get(ui::index_html))
            .route("/index.html", get(ui::index_html))
            .route("/assets/styles.css", get(ui::styles_css))
            .route("/assets/app.js", get(ui::app_js));
    }

    let cors = build_cors(&server_cfg.cors_origins);

    router
        .layer(TraceLayer::new_for_http())
        .layer(cors)
        .with_state(state)
}

fn build_cors(origins: &[String]) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers(Any);
    if origins.is_empty() {
        return base;
    }
    if origins.iter().any(|o| o.trim() == "*") {
        return base.allow_origin(Any);
    }
    let parsed: Vec<HeaderValue> = origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o.trim()).ok())
        .collect();
    if parsed.is_empty() {
        base
    } else {
        base.allow_origin(parsed)
    }
}
