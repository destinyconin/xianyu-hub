//! Axum 管理后台路由装配（REST API + WebSocket + 用户/邀请码权限系统 + 内嵌可视化控制台）。

pub mod accounts;
pub mod auth;
pub mod cards;
pub mod desktop;
pub mod error;
pub mod openapi;
pub mod orders;
pub mod qr;
pub mod rules;
pub mod state;
pub mod stats;
pub mod ui;
pub mod users;
pub mod ws;

use std::path::PathBuf;

use axum::http::{HeaderValue, Method};
use axum::middleware;
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

use crate::api::auth::{desktop_loopback_guard, require_admin_role, require_user_auth};
use crate::api::state::AppState;
use crate::config::ServerConfig;

/// 构建完整的 Axum 应用路由（生产级：已彻底移除所有 Mock 测试路由）。
pub fn build_router(state: AppState, server_cfg: &ServerConfig) -> Router {
    let state = state.with_cors_origins(server_cfg.cors_origins.clone());

    // 1. 管理员专属路由（先过 require_user_auth，再过 require_admin_role）
    let admin_only = Router::new()
        .route("/openapi.json", get(openapi::openapi_json))
        .route(
            "/api/v1/admin/users",
            get(users::list_users).post(users::admin_create_user),
        )
        .route(
            "/api/v1/admin/users/{id}",
            patch(users::admin_update_user).delete(users::admin_delete_user),
        )
        .route(
            "/api/v1/admin/users/{id}/reset-password",
            post(users::admin_reset_password),
        )
        .route(
            "/api/v1/admin/invites",
            get(users::list_invites).post(users::create_invites),
        )
        .route(
            "/api/v1/admin/invites/{id}/revoke",
            post(users::revoke_invite),
        )
        .route("/api/v1/admin/invites/{id}", delete(users::delete_invite))
        .route_layer(middleware::from_fn(require_admin_role));

    // 2. 已登录用户业务路由（按资源归属隔离，管理员可全局查看与操作）
    let protected = Router::new()
        // 当前用户自助
        .route("/api/v1/auth/me", get(users::me))
        .route("/api/v1/auth/password", post(users::change_password))
        // 统计与告警
        .route("/api/v1/stats/overview", get(stats::overview))
        .route("/api/v1/alerts", get(stats::list_alerts))
        .route("/api/v1/alerts/{id}/ack", post(stats::ack_alert))
        // 真实闲鱼扫码登录（Sidecar）
        .route("/api/v1/qr/capabilities", get(qr::capabilities))
        .route("/api/v1/qr/start", post(qr::start_qr))
        .route("/api/v1/qr/{token}", get(qr::poll_qr))
        // 账号生命周期、扫码续期与商品档案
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
            "/api/v1/accounts/{id}/items/sync",
            post(accounts::sync_account_items),
        )
        .route(
            "/api/v1/accounts/{id}/items/{item_id}",
            put(accounts::upsert_item).patch(accounts::patch_item),
        )
        .route(
            "/api/v1/accounts/{id}/items/{item_id}/detail",
            get(accounts::get_item_detail),
        )
        .route(
            "/api/v1/accounts/{id}/items/{item_id}/polish",
            post(accounts::polish_account_item),
        )
        .route("/api/v1/items", get(accounts::list_all_items))
        // 卡密池与发货绑定
        .route(
            "/api/v1/card-groups",
            get(cards::list_card_groups).post(cards::create_card_group),
        )
        .route(
            "/api/v1/card-groups/{id}",
            patch(cards::update_card_group).delete(cards::delete_card_group),
        )
        .route(
            "/api/v1/card-groups/{id}/import",
            post(cards::import_cards),
        )
        .route("/api/v1/card-groups/{id}/keys", get(cards::list_card_keys))
        .route(
            "/api/v1/card-groups/{id}/keys/cleanup",
            post(cards::cleanup_card_keys),
        )
        .route("/api/v1/card-keys/{id}", delete(cards::delete_card_key))
        .route("/api/v1/card-keys/{id}/reveal", get(cards::reveal_card_key))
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
        .route(
            "/api/v1/orders/{order_id}/rate",
            post(orders::manual_rate_order),
        )
        .route(
            "/api/v1/orders/{order_id}/red-flower",
            post(orders::manual_red_flower_order),
        )
        .route("/api/v1/post-actions", get(orders::list_post_actions))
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
            "/api/v1/conversations/{account_id}/{session_id}/messages",
            get(rules::list_conversation_messages),
        )
        .route(
            "/api/v1/conversations/{account_id}/{session_id}/auto-reply",
            post(rules::toggle_session_auto_reply),
        )
        // 桌面本地版运行环境检测、一键安装与本地数据目录
        .route("/api/v1/desktop/env", get(desktop::get_env))
        .route("/api/v1/desktop/env/install", post(desktop::install_env))
        .route("/api/v1/desktop/env/tasks/{id}", get(desktop::get_install_task))
        .route("/api/v1/desktop/open-data-dir", post(desktop::open_data_dir))
        .route("/api/v1/desktop/shutdown", post(desktop::shutdown_desktop))
        // 实时事件推送 WebSocket
        .route("/ws/events", get(ws::ws_events))
        .merge(admin_only)
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_user_auth,
        ));

    // 3. 公开路由（健康检查、运行模式查询、登录、邀请码注册、登出；OpenAPI 已收口至管理员路由）
    let mut router = Router::new()
        .route("/healthz", get(stats::healthz))
        .route("/api/v1/auth/mode", get(users::auth_mode))
        .route("/api/v1/auth/login", post(users::login))
        .route("/api/v1/auth/register", post(users::register))
        .route("/api/v1/auth/logout", post(users::logout))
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
            .route("/favicon.ico", get(ui::favicon_ico))
            .route("/assets/icon.png", get(ui::icon_png))
            .route("/assets/styles.css", get(ui::styles_css))
            .route("/assets/app.js", get(ui::app_js));
    }

    let cors = build_cors(&server_cfg.cors_origins);

    router
        .layer(middleware::from_fn_with_state(
            state.clone(),
            desktop_loopback_guard,
        ))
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
