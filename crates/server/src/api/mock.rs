//! Mock 调试接口：向 `protocol_kind = 'mock'` 账号注入模拟买家消息、付款事件（含重复推送）、
//! 退款、风控挑战，并查看模拟出站回执，便于全链路本地调试与前端联调。

use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use xh_domain::account::RiskKind;
use xh_domain::ids::{AccountId, BuyerId, ItemId, OrderId, SessionId};
use xh_domain::time::now_ms;
use xh_protocol::mock::{MockOp, MockXianyuClient, SentContent};
use xh_protocol::{OrderDetail, ProtocolError, RemoteOrderStatus};

use crate::api::error::ApiError;
use crate::api::state::AppState;

fn require_mock_client(state: &AppState, account_id: i64) -> Result<MockXianyuClient, ApiError> {
    state
        .mock_factory
        .existing(AccountId(account_id))
        .ok_or_else(|| {
            ApiError::BadRequest(format!(
                "账号 {account_id} 不是运行中的 mock 协议账号（请先以 protocol_kind=mock 创建并启动）"
            ))
        })
}

#[derive(Deserialize)]
pub struct MockChatRequest {
    pub session_id: String,
    pub buyer_id: String,
    pub item_id: Option<String>,
    pub text: String,
    #[serde(default)]
    pub is_self: bool,
}

pub async fn inject_chat(
    State(state): State<AppState>,
    Path(account_id): Path<i64>,
    Json(req): Json<MockChatRequest>,
) -> Result<Json<Value>, ApiError> {
    let mock = require_mock_client(&state, account_id)?;
    let delivered = if req.is_self {
        mock.inject_seller_manual_reply(&req.session_id, &req.buyer_id, &req.text)
    } else {
        mock.inject_buyer_text(&req.session_id, &req.buyer_id, req.item_id.as_deref(), &req.text)
    };
    Ok(Json(json!({ "injected": delivered })))
}

#[derive(Deserialize)]
pub struct MockPaymentRequest {
    pub order_id: String,
    pub buyer_id: String,
    pub buyer_nick: Option<String>,
    pub session_id: Option<String>,
    pub item_id: String,
    pub item_title: Option<String>,
    pub sku_name: Option<String>,
    #[serde(default = "default_one_u32")]
    pub quantity: u32,
    /// 推送次数（>1 可模拟闲鱼 WS 重复推送同一笔付款事件）。
    #[serde(default = "default_one_usize")]
    pub pushes: usize,
}

fn default_one_u32() -> u32 {
    1
}
fn default_one_usize() -> usize {
    1
}

pub async fn inject_payment(
    State(state): State<AppState>,
    Path(account_id): Path<i64>,
    Json(req): Json<MockPaymentRequest>,
) -> Result<Json<Value>, ApiError> {
    let mock = require_mock_client(&state, account_id)?;
    let detail = OrderDetail {
        order_id: OrderId::new(req.order_id.clone()),
        buyer_id: BuyerId::new(req.buyer_id.clone()),
        buyer_nick: req
            .buyer_nick
            .or_else(|| Some(format!("buyer_{}", req.buyer_id))),
        item_id: ItemId::new(req.item_id),
        item_title: req.item_title,
        sku_id: None,
        sku_name: req.sku_name,
        quantity: req.quantity.max(1),
        status: RemoteOrderStatus::Paid,
        amount_cents: Some(990),
        session_id: Some(SessionId::new(
            req.session_id
                .unwrap_or_else(|| format!("s-{}", req.buyer_id)),
        )),
        paid_at_ms: Some(now_ms()),
    };
    let pushed = mock.simulate_payment(detail, req.pushes.clamp(1, 50));
    Ok(Json(json!({
        "order_id": req.order_id,
        "pushed_events": pushed,
    })))
}

#[derive(Deserialize)]
pub struct MockRefundRequest {
    pub order_id: String,
    pub reason: Option<String>,
}

pub async fn inject_refund(
    State(state): State<AppState>,
    Path(account_id): Path<i64>,
    Json(req): Json<MockRefundRequest>,
) -> Result<Json<Value>, ApiError> {
    let mock = require_mock_client(&state, account_id)?;
    let delivered = mock.simulate_refund(&OrderId::new(&req.order_id), req.reason.as_deref());
    Ok(Json(json!({ "order_id": req.order_id, "injected": delivered })))
}

#[derive(Deserialize)]
pub struct MockRiskRequest {
    /// 可选：`cookie_expired` / `slider_captcha` / `face_verification` / `account_restricted`。
    pub kind: String,
    #[serde(default = "default_detail")]
    pub detail: String,
}

fn default_detail() -> String {
    "mock injected risk event".into()
}

pub async fn inject_risk(
    State(state): State<AppState>,
    Path(account_id): Path<i64>,
    Json(req): Json<MockRiskRequest>,
) -> Result<Json<Value>, ApiError> {
    let mock = require_mock_client(&state, account_id)?;
    let kind: RiskKind = req.kind.parse()?;
    let delivered = if kind == RiskKind::CookieExpired {
        mock.inject_token_expired(&req.detail)
    } else {
        mock.inject_risk(kind, &req.detail)
    };
    Ok(Json(json!({ "kind": kind.as_str(), "injected": delivered })))
}

#[derive(Deserialize)]
pub struct MockFaultRequest {
    /// 可选：`send_text` / `confirm_shipment` / `fetch_order` / `connect_ws`。
    pub op: String,
    #[serde(default = "default_one_usize")]
    pub times: usize,
    #[serde(default = "default_fault_msg")]
    pub message: String,
}

fn default_fault_msg() -> String {
    "mock injected network fault".into()
}

pub async fn inject_fault(
    State(state): State<AppState>,
    Path(account_id): Path<i64>,
    Json(req): Json<MockFaultRequest>,
) -> Result<Json<Value>, ApiError> {
    let mock = require_mock_client(&state, account_id)?;
    let op = match req.op.as_str() {
        "send_text" => MockOp::SendText,
        "confirm_shipment" => MockOp::ConfirmShipment,
        "fetch_order" => MockOp::FetchOrder,
        "connect_ws" => MockOp::ConnectWs,
        other => {
            return Err(ApiError::BadRequest(format!(
                "不支持的故障操作类型 `{other}`（可选 send_text/confirm_shipment/fetch_order/connect_ws）"
            )))
        }
    };
    let times = req.times.clamp(1, 20);
    mock.fail_times(op, ProtocolError::Network(req.message), times);
    Ok(Json(json!({ "op": req.op, "times": times, "injected": true })))
}

#[derive(Serialize)]
pub struct OutboxMessageView {
    pub session_id: String,
    pub buyer_id: String,
    pub content: String,
    pub message_id: String,
    pub at_ms: i64,
}

pub async fn inspect_outbox(
    State(state): State<AppState>,
    Path(account_id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let mock = require_mock_client(&state, account_id)?;
    let messages: Vec<OutboxMessageView> = mock
        .sent_messages()
        .into_iter()
        .map(|m| OutboxMessageView {
            session_id: m.target.session_id.into_inner(),
            buyer_id: m.target.buyer_id.into_inner(),
            content: match m.content {
                SentContent::Text(t) => t,
                SentContent::Image { size } => format!("[image {size} bytes]"),
            },
            message_id: m.message_id.into_inner(),
            at_ms: m.at_ms,
        })
        .collect();
    let shipments: Vec<String> = mock.shipments().into_iter().map(|o| o.into_inner()).collect();
    let polished: Vec<String> = mock.polished_items().into_iter().map(|i| i.into_inner()).collect();

    Ok(Json(json!({
        "account_id": account_id,
        "connected": mock.is_connected(),
        "connect_count": mock.connect_count(),
        "messages": messages,
        "shipments": shipments,
        "polished_items": polished,
    })))
}
