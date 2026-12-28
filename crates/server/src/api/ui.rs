//! 二进制内嵌 Web 管理后台静态资源（零外部 CDN 依赖、开箱即用）。
//!
//! 静态文件源文件位于 `crates/server/web/`；若配置了 `server.static_dir` 且目录存在，
//! `api::build_router` 会优先托管外部静态目录，否则默认挂载本内嵌管理台到 `/`。

use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

const INDEX_HTML: &str = include_str!("../../web/index.html");
const STYLES_CSS: &str = include_str!("../../web/styles.css");
const APP_JS: &str = include_str!("../../web/app.js");

fn asset_response(content_type: &'static str, body: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, content_type),
            (CACHE_CONTROL, "no-cache, must-revalidate"),
        ],
        body,
    )
        .into_response()
}

pub async fn index_html() -> Response {
    asset_response("text/html; charset=utf-8", INDEX_HTML)
}

pub async fn styles_css() -> Response {
    asset_response("text/css; charset=utf-8", STYLES_CSS)
}

pub async fn app_js() -> Response {
    asset_response("application/javascript; charset=utf-8", APP_JS)
}
