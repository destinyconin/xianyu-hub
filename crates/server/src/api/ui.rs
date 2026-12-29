//! 二进制内嵌 Web 管理后台静态资源（零外部 CDN 依赖、自动内容哈希防 CDN/浏览器旧缓存）。
//!
//! 静态文件源文件位于 `crates/server/web/`；若配置了 `server.static_dir` 且目录存在，
//! `api::build_router` 会优先托管外部静态目录，否则默认挂载本内嵌管理台到 `/`。

use std::sync::OnceLock;

use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, PRAGMA};
use axum::http::{HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};

const RAW_INDEX_HTML: &str = include_str!("../../web/index.html");
const STYLES_CSS: &str = include_str!("../../web/styles.css");
const APP_JS: &str = include_str!("../../web/app.js");
const ICON_PNG: &[u8] = include_bytes!("../../web/icon.png");
const FAVICON_ICO: &[u8] = include_bytes!("../../web/favicon.ico");

static CDN_CACHE_CONTROL: HeaderName = HeaderName::from_static("cdn-cache-control");
static CF_CDN_CACHE_CONTROL: HeaderName = HeaderName::from_static("cloudflare-cdn-cache-control");
static VERSIONED_INDEX_HTML: OnceLock<String> = OnceLock::new();

fn fnv1a_64_hex(data: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn render_versioned_index_html() -> &'static str {
    VERSIONED_INDEX_HTML
        .get_or_init(|| {
            let css_ver = &fnv1a_64_hex(STYLES_CSS.as_bytes())[..12];
            let js_ver = &fnv1a_64_hex(APP_JS.as_bytes())[..12];
            let icon_ver = &fnv1a_64_hex(ICON_PNG)[..12];
            let fav_ver = &fnv1a_64_hex(FAVICON_ICO)[..12];
            RAW_INDEX_HTML
                .replace(
                    "href=\"/assets/styles.css\"",
                    &format!("href=\"/assets/styles.css?v={css_ver}\""),
                )
                .replace(
                    "src=\"/assets/app.js\"",
                    &format!("src=\"/assets/app.js?v={js_ver}\""),
                )
                .replace(
                    "href=\"/favicon.ico\"",
                    &format!("href=\"/favicon.ico?v={fav_ver}\""),
                )
                .replace(
                    "href=\"/assets/icon.png\"",
                    &format!("href=\"/assets/icon.png?v={icon_ver}\""),
                )
                .replace(
                    "src=\"/assets/icon.png\"",
                    &format!("src=\"/assets/icon.png?v={icon_ver}\""),
                )
        })
        .as_str()
}

fn asset_response(content_type: &'static str, body: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, content_type),
            (CACHE_CONTROL, "no-store, no-cache, must-revalidate, max-age=0"),
            (PRAGMA, "no-cache"),
            (CDN_CACHE_CONTROL.clone(), "no-store"),
            (CF_CDN_CACHE_CONTROL.clone(), "no-store"),
        ],
        body,
    )
        .into_response()
}

fn binary_asset_response(content_type: &'static str, body: &'static [u8]) -> Response {
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, content_type),
            (CACHE_CONTROL, "public, max-age=86400"),
        ],
        body,
    )
        .into_response()
}

pub async fn index_html() -> Response {
    asset_response("text/html; charset=utf-8", render_versioned_index_html())
}

pub async fn styles_css() -> Response {
    asset_response("text/css; charset=utf-8", STYLES_CSS)
}

pub async fn app_js() -> Response {
    asset_response("application/javascript; charset=utf-8", APP_JS)
}

pub async fn favicon_ico() -> Response {
    binary_asset_response("image/x-icon", FAVICON_ICO)
}

pub async fn icon_png() -> Response {
    binary_asset_response("image/png", ICON_PNG)
}
