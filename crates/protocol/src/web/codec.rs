//! 闲鱼（Goofish / DingTalk IMPaaS LWP）WebSocket 报文编解码实现。
//!
//! 覆盖：
//! - 建连注册帧（`/reg`）与同步状态帧（`/r/SyncStatus/ackDiff`）；
//! - 心跳帧（`/!`）；
//! - 入站帧 ACK 自动回写与 `syncPushPackage` Base64 + MessagePack / JSON 解码；
//! - 归一化输出 `ChatMessage`、`OrderPaid`、`OrderRefunded`、`TokenExpired`；
//! - 出站文本 / 图片消息（`/r/MessageSend/sendByReceiverScope`）。

use std::sync::atomic::{AtomicU64, Ordering};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::Rng;
use serde_json::{json, Map, Number, Value};

static MSG_UUID_SEQ: AtomicU64 = AtomicU64::new(1);
use xh_domain::ids::{BuyerId, ItemId, MessageId, OrderId, SessionId};
use xh_domain::time::now_ms;

use crate::error::ProtocolError;
use crate::types::{
    BuyerRatedEvent, ChatMessage, ChatTarget, MessageContent, OrderCompletedEvent,
    OrderPaidEvent, OrderPaymentHintEvent, OrderRefundedEvent, ProtocolEvent,
};
use crate::web::endpoints::DEFAULT_WS_APP_KEY;

const DING_WS_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
    (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36 DingTalk(2.1.5) OS(Windows/10) \
    Browser(Chrome/133.0.0.0) DingWeb/2.1.5 IMPaaS DingWeb/2.1.5";

/// 过滤超过 5 分钟的历史离线同步消息，避免重启后对历史聊天重复回复。
const MAX_CHAT_MESSAGE_AGE_MS: i64 = 5 * 60 * 1_000;

/// 单次 WS 会话的上下文。
#[derive(Debug, Clone, Default)]
pub struct WsSessionContext {
    /// 我方用户 ID（通常从 Cookie `unb` 获得）。
    pub user_id: Option<String>,
    /// 设备 ID（稳定设备指纹）。
    pub device_id: String,
    /// 通过 HTTP 接口换取的 IM accessToken（敏感信息，禁止打印）。
    pub access_token: Option<String>,
}

/// 一帧入站报文的解码结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecodedFrame {
    /// 归一化事件。
    pub events: Vec<ProtocolEvent>,
    /// 需要立即回写给服务端的帧（例如消息 ACK）。
    pub replies: Vec<String>,
}

pub trait WsCodec: Send + Sync + 'static {
    /// 连接建立后依次发送的注册/鉴权帧。
    fn register_frames(&self, ctx: &WsSessionContext) -> Result<Vec<String>, ProtocolError>;

    /// 心跳帧。
    fn heartbeat_frame(&self, ctx: &WsSessionContext) -> Result<String, ProtocolError>;

    /// 解码入站文本帧。无法识别的帧应返回空的 `DecodedFrame` 而不是错误。
    fn decode_frame(&self, ctx: &WsSessionContext, text: &str) -> Result<DecodedFrame, ProtocolError>;

    /// 解码入站二进制帧。默认忽略。
    fn decode_binary(
        &self,
        _ctx: &WsSessionContext,
        _bytes: &[u8],
    ) -> Result<DecodedFrame, ProtocolError> {
        Ok(DecodedFrame::default())
    }

    /// 编码一条文本消息。
    fn encode_text_message(
        &self,
        ctx: &WsSessionContext,
        target: &ChatTarget,
        text: &str,
    ) -> Result<String, ProtocolError>;

    /// 编码一条图片消息（图片需先上传得到 URL）。
    fn encode_image_message(
        &self,
        ctx: &WsSessionContext,
        target: &ChatTarget,
        image_url: &str,
    ) -> Result<String, ProtocolError>;
}

/// 真实闲鱼（Goofish）WebSocket LWP 编解码器。
#[derive(Debug, Clone)]
pub struct GoofishWsCodec {
    app_key: String,
}

impl Default for GoofishWsCodec {
    fn default() -> Self {
        Self {
            app_key: DEFAULT_WS_APP_KEY.to_owned(),
        }
    }
}

impl GoofishWsCodec {
    pub fn new(app_key: impl Into<String>) -> Self {
        let key = app_key.into();
        Self {
            app_key: if key.trim().is_empty() {
                DEFAULT_WS_APP_KEY.to_owned()
            } else {
                key
            },
        }
    }
}

impl WsCodec for GoofishWsCodec {
    fn register_frames(&self, ctx: &WsSessionContext) -> Result<Vec<String>, ProtocolError> {
        let token = ctx
            .access_token
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| ProtocolError::TokenExpired("missing IM accessToken for /reg".into()))?;

        let reg = json!({
            "lwp": "/reg",
            "headers": {
                "cache-header": "app-key token ua wv",
                "app-key": self.app_key,
                "token": token,
                "ua": DING_WS_UA,
                "dt": "j",
                "wv": "im:3,au:3,sy:6",
                "sync": "0,0;0;0;",
                "did": ctx.device_id,
                "mid": generate_mid(),
            }
        });

        let ts = now_ms();
        let ack_diff = json!({
            "lwp": "/r/SyncStatus/ackDiff",
            "headers": {
                "mid": generate_mid(),
            },
            "body": [
                {
                    "pipeline": "sync",
                    "tooLong2Tag": "PNM,1",
                    "channel": "sync",
                    "topic": "sync",
                    "highPts": 0,
                    "pts": ts * 1000,
                    "seq": 0,
                    "timestamp": ts,
                }
            ]
        });

        Ok(vec![reg.to_string(), ack_diff.to_string()])
    }

    fn heartbeat_frame(&self, _ctx: &WsSessionContext) -> Result<String, ProtocolError> {
        Ok(json!({
            "lwp": "/!",
            "headers": {
                "mid": generate_mid(),
            }
        })
        .to_string())
    }

    fn decode_frame(&self, ctx: &WsSessionContext, text: &str) -> Result<DecodedFrame, ProtocolError> {
        let frame: Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => return Ok(DecodedFrame::default()),
        };

        let mut out = DecodedFrame::default();

        // 1. 若服务端下发了鉴权失败 / 踢下线响应，立即上报 TokenExpired 触发熔断
        if let Some(lwp) = frame.get("lwp").and_then(Value::as_str) {
            if lwp == "/s/kick" || lwp.starts_with("/s/kick/") || lwp == "/s/logout" {
                let reason = frame
                    .get("body")
                    .and_then(|b| b.get("reason").or_else(|| b.get("message")))
                    .and_then(Value::as_str)
                    .unwrap_or("account kicked offline by server");
                out.events.push(ProtocolEvent::TokenExpired {
                    detail: format!("WS {lwp}: {reason}"),
                });
                return Ok(out);
            }
        }
        if let Some(code) = frame.get("code").and_then(Value::as_i64) {
            if code == 401 || code == 403 {
                let reason = frame
                    .get("body")
                    .and_then(|b| b.get("reason").or_else(|| b.get("message")))
                    .and_then(Value::as_str)
                    .unwrap_or("websocket authentication rejected");
                out.events.push(ProtocolEvent::TokenExpired {
                    detail: format!("WS code {code}: {reason}"),
                });
                return Ok(out);
            }
        }

        // 2. 服务端推送帧（含 lwp）自动回写 200 ACK，避免消息重推与断连
        if frame.get("lwp").is_some() {
            if let Some(ack) = build_ack_frame(&frame) {
                out.replies.push(ack);
            }
        }

        // 3. 解析 syncPushPackage 中的业务消息列表
        let Some(items) = frame
            .get("body")
            .and_then(|b| b.get("syncPushPackage"))
            .and_then(|s| s.get("data"))
            .and_then(Value::as_array)
        else {
            return Ok(out);
        };

        let my_uid = ctx.user_id.as_deref().unwrap_or("");
        let current_ms = now_ms();

        for item in items {
            let Some(raw_data) = item.get("data").and_then(Value::as_str) else {
                continue;
            };
            let Some(payload) = decode_sync_payload(raw_data) else {
                continue;
            };

            // 跳过「正在输入」状态帧
            if is_typing_status(&payload) {
                continue;
            }

            // 检查订单系统提醒（等待卖家发货 / 交易关闭 / 退款 / 确认收货 / 买家评价）
            if let Some(ev) = extract_order_event(&payload, my_uid, current_ms) {
                out.events.push(ev);
                continue;
            }

            // 检查聊天消息
            if let Some(chat) = extract_chat_message(&payload, my_uid, current_ms) {
                out.events.push(ProtocolEvent::ChatMessage(chat));
            }
        }

        Ok(out)
    }

    fn encode_text_message(
        &self,
        ctx: &WsSessionContext,
        target: &ChatTarget,
        text: &str,
    ) -> Result<String, ProtocolError> {
        let inner = json!({
            "contentType": 1,
            "text": {
                "text": text,
            }
        });
        let data_b64 = STANDARD.encode(inner.to_string().as_bytes());
        Ok(build_send_frame(ctx, target, data_b64))
    }

    fn encode_image_message(
        &self,
        ctx: &WsSessionContext,
        target: &ChatTarget,
        image_url: &str,
    ) -> Result<String, ProtocolError> {
        let inner = json!({
            "contentType": 2,
            "image": {
                "pics": [
                    {
                        "url": image_url,
                        "type": 0,
                    }
                ]
            }
        });
        let data_b64 = STANDARD.encode(inner.to_string().as_bytes());
        Ok(build_send_frame(ctx, target, data_b64))
    }
}

fn build_send_frame(ctx: &WsSessionContext, target: &ChatTarget, data_b64: String) -> String {
    let cid = ensure_goofish_suffix(target.session_id.as_str());
    let mut receivers = vec![ensure_goofish_suffix(target.buyer_id.as_str())];
    if let Some(uid) = ctx.user_id.as_deref().filter(|s| !s.trim().is_empty()) {
        let self_id = ensure_goofish_suffix(uid);
        if !receivers.iter().any(|r| r == &self_id) {
            receivers.push(self_id);
        }
    }

    json!({
        "lwp": "/r/MessageSend/sendByReceiverScope",
        "headers": {
            "mid": generate_mid(),
        },
        "body": [
            {
                "uuid": generate_uuid(),
                "cid": cid,
                "conversationType": 1,
                "content": {
                    "contentType": 101,
                    "custom": {
                        "type": 1,
                        "data": data_b64,
                    }
                },
                "redPointPolicy": 0,
                "extension": {
                    "extJson": "{}"
                },
                "ctx": {
                    "appVersion": "1.0",
                    "platform": "web"
                },
                "mtags": {},
                "msgReadStatusSetting": 1,
            },
            {
                "actualReceivers": receivers,
            }
        ]
    })
    .to_string()
}

fn ensure_goofish_suffix(id: &str) -> String {
    if id.contains('@') {
        id.to_owned()
    } else {
        format!("{id}@goofish")
    }
}

fn strip_goofish_suffix(id: &str) -> &str {
    id.split('@').next().unwrap_or(id)
}

fn build_ack_frame(frame: &Value) -> Option<String> {
    let headers = frame.get("headers")?.as_object()?;
    let mut ack_headers = Map::new();
    let mid = headers
        .get("mid")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(generate_mid);
    ack_headers.insert("mid".into(), Value::String(mid));
    let sid = headers
        .get("sid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    ack_headers.insert("sid".into(), Value::String(sid));
    for key in ["app-key", "ua", "dt"] {
        if let Some(v) = headers.get(key) {
            ack_headers.insert(key.into(), v.clone());
        }
    }
    Some(
        json!({
            "code": 200,
            "headers": Value::Object(ack_headers),
        })
        .to_string(),
    )
}

fn generate_mid() -> String {
    let r: u16 = rand::thread_rng().gen_range(0..1000);
    format!("{r}{} 0", now_ms())
}

fn generate_uuid() -> String {
    let seq = MSG_UUID_SEQ.fetch_add(1, Ordering::Relaxed) % 10_000;
    format!("-{}{seq:04}", now_ms())
}

/// 从出站/入站 LWP JSON 帧中提取 `headers.mid`。
pub fn extract_lwp_mid(frame_text: &str) -> Option<String> {
    let v: Value = serde_json::from_str(frame_text).ok()?;
    v.get("headers")?
        .get("mid")?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// 解析 LWP 服务端对客户端请求的响应帧（含 `code` 与 `headers.mid`，不含 `lwp`）。
/// 返回 `(mid, code, reason, message_id)`。
pub fn parse_lwp_response(
    frame_text: &str,
) -> Option<(String, i64, Option<String>, Option<String>)> {
    let v: Value = serde_json::from_str(frame_text).ok()?;
    if v.get("lwp").is_some() {
        return None;
    }
    let code = v.get("code")?.as_i64()?;
    let mid = v
        .get("headers")?
        .get("mid")?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let body = v.get("body");
    let msg = body
        .and_then(|b| {
            b.get("reason")
                .or_else(|| b.get("message"))
                .or_else(|| b.get("msg"))
        })
        .and_then(Value::as_str)
        .map(str::to_owned);
    let message_id = body.and_then(|b| {
        b.get("messageId")
            .or_else(|| b.get("msgId"))
            .or_else(|| b.get("1"))
            .or_else(|| b.as_array().and_then(|arr| arr.first()).and_then(|x| x.get("messageId").or_else(|| x.get("1"))))
            .and_then(value_as_string)
            .filter(|s| !s.trim().is_empty())
    });
    Some((mid, code, msg, message_id))
}

fn is_typing_status(msg: &Value) -> bool {
    msg.get("1")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|first| first.get("1"))
        .and_then(Value::as_str)
        .is_some_and(|s| s.contains("@goofish"))
}

fn extract_order_event(msg: &Value, my_uid: &str, current_ms: i64) -> Option<ProtocolEvent> {
    let part1 = msg.get("1").and_then(Value::as_object);
    let part10 = part1.and_then(|p1| p1.get("10")).and_then(Value::as_object);

    let red = msg
        .get("3")
        .and_then(|v| v.get("redReminder"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let reminder_title = part10
        .and_then(|p10| p10.get("reminderTitle"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let body_text = part10
        .and_then(|p10| p10.get("reminderContent"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let reminder_url = part10
        .and_then(|p10| p10.get("reminderUrl"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let ext_json = part10
        .and_then(|p10| p10.get("extJson"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let biz_tag = part10
        .and_then(|p10| p10.get("bizTag"))
        .and_then(Value::as_str)
        .unwrap_or("");

    // 提取结构化消息卡片 JSON（dxCard / dynamicOperation / 自定义卡片等）
    let structured_card = part1.and_then(extract_structured_card_json);
    let is_plain_text = structured_card.as_ref().is_some_and(is_plain_text_payload);
    let has_dx_card = structured_card.as_ref().is_some_and(|v| !is_plain_text_payload(v));
    let has_red_reminder = !red.is_empty();

    // 严格防伪造：普通买家聊天文本（contentType == 1）绝不允许伪造付款/退款/确认收货/评价等系统事件，
    // 即使文本内手打了 orderId=... 或 reminderUrl 带了 orderId 也不例外。
    if is_plain_text && !has_red_reminder {
        return None;
    }

    // 提取 orderId（覆盖 reminderUrl / extJson / bizTag，以及仅在非纯文本 dxCard 时的递归字段与 URL 参数）
    let order_id = extract_order_id_from_url(reminder_url)
        .or_else(|| extract_order_id_from_raw(ext_json))
        .or_else(|| extract_order_id_from_raw(biz_tag))
        .or_else(|| {
            structured_card
                .as_ref()
                .filter(|_| has_dx_card)
                .and_then(find_order_id_in_value)
        });

    let is_bracket_system =
        body_text.trim().starts_with('[') && body_text.trim().ends_with(']') && !is_plain_text;

    if !has_red_reminder && order_id.is_none() && !has_dx_card && !is_bracket_system {
        return None;
    }

    let card_summary = structured_card
        .as_ref()
        .filter(|_| has_dx_card)
        .map(collect_card_text_hints)
        .unwrap_or_default();
    let combined = format!("{red} {reminder_title} {body_text} {card_summary}");

    let session_id = part1
        .and_then(|p1| p1.get("2"))
        .and_then(Value::as_str)
        .map(|s| strip_goofish_suffix(s))
        .filter(|s| !s.is_empty())
        .map(SessionId::new);
    let sender_raw = part10
        .and_then(|p10| p10.get("senderUserId"))
        .and_then(value_as_string)
        .or_else(|| {
            part1
                .and_then(|p1| p1.get("1"))
                .and_then(Value::as_str)
                .map(|s| strip_goofish_suffix(s).to_owned())
        });
    let is_self_sender = sender_raw
        .as_deref()
        .is_some_and(|sid| !my_uid.is_empty() && sid == my_uid);
    let buyer_id = sender_raw
        .filter(|s| !s.is_empty() && (my_uid.is_empty() || s != my_uid))
        .map(BuyerId::new);
    let item_id = extract_query_param(reminder_url, "itemId")
        .or_else(|| extract_query_param(reminder_url, "id"))
        .or_else(|| {
            structured_card
                .as_ref()
                .filter(|_| has_dx_card)
                .and_then(|v| find_str_key_recursive(v, &["itemId"], 0))
        })
        .map(ItemId::new);

    // 1. 退款 / 交易关闭
    let is_refund = red.contains("交易关闭")
        || red.contains("退款")
        || reminder_title.contains("交易关闭")
        || reminder_title.contains("退款")
        || body_text.contains("申请退款")
        || body_text.contains("交易已关闭")
        || body_text.contains("退款成功");
    if is_refund {
        let oid = order_id?;
        let reason = if !red.is_empty() {
            Some(red.to_owned())
        } else if !reminder_title.is_empty() {
            Some(reminder_title.to_owned())
        } else {
            Some(body_text.to_owned())
        };
        return Some(ProtocolEvent::OrderRefunded(OrderRefundedEvent {
            order_id: OrderId::new(oid),
            reason,
        }));
    }

    // 2. 买家已付款，等待卖家发货
    let is_paid = red.contains("等待卖家发货")
        || red.contains("等待你发货")
        || red.contains("已付款")
        || reminder_title.contains("等待你发货")
        || reminder_title.contains("等待卖家发货")
        || reminder_title.contains("买家已付款")
        || body_text.contains("我已付款，等待你发货")
        || body_text.contains("我已付款，等待发货")
        || body_text.contains("已付款，等待你发货")
        || body_text.contains("已付款，等待发货")
        || body_text.contains("等待卖家发货")
        || body_text.contains("等待你发货")
        || card_summary.contains("买家已付款")
        || card_summary.contains("等待你发货")
        || card_summary.contains("请尽快发货");
    if is_paid {
        if let Some(oid) = order_id {
            return Some(ProtocolEvent::OrderPaid(OrderPaidEvent {
                order_id: OrderId::new(oid),
                buyer_id,
                session_id,
                item_id,
                paid_at_ms: Some(current_ms),
            }));
        }
        // 系统卡片确实通知了买家已付款但未在报文内附带 orderId：发射实时提示触发即时查单
        return Some(ProtocolEvent::OrderPaymentHint(OrderPaymentHintEvent {
            buyer_id,
            session_id,
            item_id,
            detected_at_ms: current_ms,
        }));
    }

    // 3. 买家已发表评价/评论（排除卖家自己发出的评价通知）
    let is_buyer_rated = !is_self_sender
        && (combined.contains("给了你一个好评")
            || combined.contains("给你评价了")
            || combined.contains("买家已评价")
            || combined.contains("对方已评价")
            || combined.contains("评价了你")
            || combined.contains("评价了宝贝")
            || combined.contains("评价了本次交易")
            || combined.contains("去回评")
            || combined.contains("快来评价")
            || combined.contains("收到评价")
            || body_text.contains("[我已评价"));
    if is_buyer_rated {
        return Some(ProtocolEvent::BuyerRated(BuyerRatedEvent {
            order_id: order_id.map(OrderId::new),
            buyer_id,
            session_id,
            item_id,
            rated_at_ms: current_ms,
        }));
    }

    // 4. 买家确认收货 / 交易成功
    let is_completed = combined.contains("已确认收货")
        || combined.contains("我已确认收货")
        || combined.contains("交易成功")
        || combined.contains("钱款已到账");
    if is_completed {
        return Some(ProtocolEvent::OrderCompleted(OrderCompletedEvent {
            order_id: order_id.map(OrderId::new),
            buyer_id,
            session_id,
            item_id,
            completed_at_ms: current_ms,
        }));
    }

    None
}

fn extract_structured_card_json(part1: &Map<String, Value>) -> Option<Value> {
    let part63 = part1.get("6")?.get("3")?;
    for cand in [
        part63.get("5").and_then(Value::as_str),
        part63.get("1").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(v) = load_content_json(cand) {
            return Some(v);
        }
    }
    None
}

fn is_plain_text_payload(obj: &Value) -> bool {
    let ct = obj.get("contentType").and_then(Value::as_i64);
    let has_text = obj
        .get("text")
        .and_then(|tx| tx.get("text").or(Some(tx)))
        .and_then(Value::as_str)
        .is_some();
    let has_card = obj.get("dxCard").is_some()
        || obj.get("dynamicOperation").is_some()
        || obj.get("cardData").is_some();
    (ct == Some(1) || has_text) && !has_card
}

fn extract_order_id_from_url(url: &str) -> Option<String> {
    for key in ["orderId", "bizOrderId", "tid", "tradeId"] {
        if let Some(v) = extract_query_param(url, key) {
            if v.chars().all(|c| c.is_ascii_digit()) && v.len() >= 8 {
                return Some(v);
            }
        }
    }
    if url.contains("order") {
        if let Some(v) = extract_query_param(url, "id") {
            if v.chars().all(|c| c.is_ascii_digit()) && v.len() >= 8 {
                return Some(v);
            }
        }
    }
    None
}

fn extract_order_id_from_raw(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(v) = load_content_json(trimmed) {
        if let Some(oid) = find_order_id_in_value(&v) {
            return Some(oid);
        }
    }
    extract_order_id_from_text_pattern(trimmed)
}

fn extract_order_id_from_text_pattern(text: &str) -> Option<String> {
    for prefix in [
        "orderId=",
        "bizOrderId=",
        "tradeId=",
        "tid=",
        "orderId%3D",
        "bizOrderId%3D",
        "\"orderId\":\"",
        "\"bizOrderId\":\"",
        "\"tradeId\":\"",
        "\"orderId\":",
        "\"bizOrderId\":",
    ] {
        if let Some(pos) = text.find(prefix) {
            let rest = &text[pos + prefix.len()..];
            let digits: String = rest
                .trim_start_matches('"')
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if digits.len() >= 8 {
                return Some(digits);
            }
        }
    }
    None
}

fn find_order_id_in_value(val: &Value) -> Option<String> {
    find_order_id_recursive(val, 0)
}

fn find_order_id_recursive(val: &Value, depth: usize) -> Option<String> {
    if depth > 12 {
        return None;
    }
    match val {
        Value::Object(map) => {
            for key in ["orderId", "bizOrderId", "tradeId", "tid"] {
                if let Some(v) = map.get(key).and_then(value_as_string) {
                    let t = v.trim();
                    if t.len() >= 8 && t.chars().all(|c| c.is_ascii_digit()) {
                        return Some(t.to_owned());
                    }
                }
            }
            for (_, v) in map {
                if let Some(found) = find_order_id_recursive(v, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(arr) => {
            for item in arr {
                if let Some(found) = find_order_id_recursive(item, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        Value::String(s) => {
            if let Some(oid) = extract_order_id_from_url(s) {
                return Some(oid);
            }
            if let Some(oid) = extract_order_id_from_text_pattern(s) {
                return Some(oid);
            }
            if s.trim_start().starts_with('{') && depth < 6 {
                if let Ok(nested) = serde_json::from_str::<Value>(s) {
                    return find_order_id_recursive(&nested, depth + 1);
                }
            }
            None
        }
        _ => None,
    }
}

fn find_str_key_recursive(val: &Value, keys: &[&str], depth: usize) -> Option<String> {
    if depth > 10 {
        return None;
    }
    match val {
        Value::Object(map) => {
            for k in keys {
                if let Some(s) = map.get(*k).and_then(value_as_string) {
                    let t = s.trim();
                    if !t.is_empty() {
                        return Some(t.to_owned());
                    }
                }
            }
            for (_, v) in map {
                if let Some(found) = find_str_key_recursive(v, keys, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(arr) => arr
            .iter()
            .find_map(|item| find_str_key_recursive(item, keys, depth + 1)),
        _ => None,
    }
}

fn collect_card_text_hints(val: &Value) -> String {
    let mut parts = Vec::new();
    collect_card_text_recursive(val, 0, &mut parts);
    parts.join(" ")
}

fn collect_card_text_recursive(val: &Value, depth: usize, out: &mut Vec<String>) {
    if depth > 10 || out.len() >= 16 {
        return;
    }
    match val {
        Value::Object(map) => {
            for k in ["title", "subTitle", "mainTitle", "desc", "text", "content", "tip", "statusText"] {
                if let Some(s) = map.get(k).and_then(Value::as_str) {
                    let t = s.trim();
                    if !t.is_empty() && t.len() <= 120 {
                        out.push(t.to_owned());
                    }
                }
            }
            for (_, v) in map {
                collect_card_text_recursive(v, depth + 1, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_card_text_recursive(item, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn extract_chat_message(msg: &Value, my_uid: &str, current_ms: i64) -> Option<ChatMessage> {
    let part1 = msg.get("1")?.as_object()?;
    let part10 = part1.get("10")?.as_object()?;

    // 过滤 needPush == "false" 的纯系统通知
    if msg
        .get("3")
        .and_then(|v| v.get("needPush"))
        .and_then(Value::as_str)
        == Some("false")
    {
        return None;
    }

    let content_text = part10.get("reminderContent").and_then(Value::as_str)?.trim();
    if content_text.is_empty() {
        return None;
    }

    let sent_at_ms = part1
        .get("5")
        .and_then(value_as_i64)
        .unwrap_or(current_ms);

    // 丢弃超过 5 分钟的历史同步消息，避免误触发重复自动回复
    if current_ms - sent_at_ms > MAX_CHAT_MESSAGE_AGE_MS {
        return None;
    }

    let raw_cid = part1.get("2").and_then(Value::as_str)?;
    let session_id = strip_goofish_suffix(raw_cid);
    if session_id.is_empty() {
        return None;
    }

    let sender_id = part10
        .get("senderUserId")
        .and_then(value_as_string)
        .unwrap_or_default();
    if sender_id.is_empty() {
        return None;
    }

    let sender_nick = part10
        .get("reminderTitle")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let reminder_url = part10
        .get("reminderUrl")
        .and_then(Value::as_str)
        .unwrap_or("");
    let item_id = extract_query_param(reminder_url, "itemId").map(ItemId::new);

    let message_id = part1
        .get("3")
        .and_then(value_as_string)
        .or_else(|| part10.get("messageId").and_then(value_as_string))
        .unwrap_or_else(|| format!("{session_id}:{sender_id}:{sent_at_ms}"));

    let is_self = !my_uid.is_empty() && sender_id == my_uid;

    // 优先解码结构化消息载荷（part1["6"]["3"]["5"] 明文 JSON 或 part1["6"]["3"]["1"] Base64 JSON）
    // 支持完整长文本、图片消息（contentType == 2）、语音消息（contentType == 3），避免仅靠截断的 reminderContent
    let content = decode_structured_content(part1).unwrap_or_else(|| {
        let is_bracket_sys = content_text.starts_with('[') && content_text.ends_with(']');
        if is_bracket_sys {
            MessageContent::System(content_text.to_owned())
        } else {
            MessageContent::Text(content_text.to_owned())
        }
    });

    // 系统卡片的 reminderTitle 通常是订单状态文案（如"等待你发货"），避免污染买家真实昵称
    let sender_nick = if matches!(content, MessageContent::System(_)) {
        None
    } else {
        sender_nick
    };

    Some(ChatMessage {
        message_id: MessageId::new(message_id),
        session_id: SessionId::new(session_id),
        sender_id: BuyerId::new(sender_id),
        sender_nick,
        item_id,
        content,
        sent_at_ms,
        is_self,
    })
}

fn decode_structured_content(part1: &Map<String, Value>) -> Option<MessageContent> {
    let part63 = part1.get("6")?.get("3")?;
    let candidates = [
        part63.get("5").and_then(Value::as_str),
        part63.get("1").and_then(Value::as_str),
    ];

    for cand in candidates.into_iter().flatten() {
        let Some(obj) = load_content_json(cand) else {
            continue;
        };
        let ct = obj.get("contentType").and_then(Value::as_i64);
        // 1. 图片消息（contentType == 2 或含 image.pics / picUrl）
        if ct == Some(2) || obj.get("image").is_some() || obj.get("picUrl").is_some() {
            if let Some(url) = obj
                .get("image")
                .and_then(|im| im.get("pics"))
                .and_then(Value::as_array)
                .and_then(|pics| pics.first())
                .and_then(|p| p.get("url"))
                .and_then(Value::as_str)
                .or_else(|| obj.get("picUrl").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(MessageContent::Image {
                    url: url.to_owned(),
                });
            }
        }
        // 2. 语音消息（contentType == 3 或含 audio）
        if ct == Some(3) || obj.get("audio").is_some() {
            return Some(MessageContent::Text("[语音消息]".to_owned()));
        }
        // 3. 完整文本消息（contentType == 1 或含 text.text）
        if let Some(t) = obj
            .get("text")
            .and_then(|tx| tx.get("text").or(Some(tx)))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(MessageContent::Text(t.to_owned()));
        }
    }
    None
}

fn load_content_json(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            if v.is_object() {
                return Some(v);
            }
        }
    }
    let bytes = STANDARD.decode(trimmed.as_bytes()).ok()?;
    let s = std::str::from_utf8(&bytes).ok()?;
    let v = serde_json::from_str::<Value>(s).ok()?;
    v.is_object().then_some(v)
}

fn extract_query_param(url: &str, key: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key && !v.trim().is_empty() {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

fn value_as_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn value_as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// 解码 `syncPushPackage.data[i].data`：先 Base64 解码，再优先尝试 JSON 或 MessagePack 解码。
pub(crate) fn decode_sync_payload(raw_b64: &str) -> Option<Value> {
    let mut cleaned: String = raw_b64
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        .collect();
    while cleaned.len() % 4 != 0 {
        cleaned.push('=');
    }
    let bytes = STANDARD.decode(cleaned.as_bytes()).ok()?;

    // 优先尝试纯 UTF-8 JSON
    if let Ok(s) = std::str::from_utf8(&bytes) {
        if let Ok(v) = serde_json::from_str::<Value>(s) {
            if v.is_object() {
                return Some(v);
            }
        }
    }

    // 否则按 MessagePack 解码为 JSON Value
    let mut dec = MsgPackDecoder::new(&bytes);
    dec.decode_value().ok()
}

/// 轻量纯 Rust MessagePack 解码器（直接输出 `serde_json::Value`，数字键自动转为字符串键）。
struct MsgPackDecoder<'a> {
    buf: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> MsgPackDecoder<'a> {
    const MAX_DEPTH: usize = 32;

    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            depth: 0,
        }
    }

    fn read_u8(&mut self) -> Result<u8, ()> {
        let b = *self.buf.get(self.pos).ok_or(())?;
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, n: usize) -> Result<&'a [u8], ()> {
        let end = self.pos.checked_add(n).ok_or(())?;
        let s = self.buf.get(self.pos..end).ok_or(())?;
        self.pos = end;
        Ok(s)
    }

    fn read_u16(&mut self) -> Result<u16, ()> {
        let b = self.read_slice(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, ()> {
        let b = self.read_slice(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, ()> {
        let b = self.read_slice(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn decode_value(&mut self) -> Result<Value, ()> {
        if self.depth >= Self::MAX_DEPTH {
            return Err(());
        }
        let b = self.read_u8()?;
        match b {
            0x00..=0x7f => Ok(Value::Number(Number::from(b))),
            0x80..=0x8f => self.decode_map((b & 0x0f) as usize),
            0x90..=0x9f => self.decode_array((b & 0x0f) as usize),
            0xa0..=0xbf => self.decode_str((b & 0x1f) as usize),
            0xc0 => Ok(Value::Null),
            0xc2 => Ok(Value::Bool(false)),
            0xc3 => Ok(Value::Bool(true)),
            0xc4 => {
                let len = self.read_u8()? as usize;
                self.decode_bin(len)
            }
            0xc5 => {
                let len = self.read_u16()? as usize;
                self.decode_bin(len)
            }
            0xc6 => {
                let len = self.read_u32()? as usize;
                self.decode_bin(len)
            }
            0xca => {
                let raw = self.read_slice(4)?;
                let f = f32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as f64;
                Ok(Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null))
            }
            0xcb => {
                let raw = self.read_slice(8)?;
                let f = f64::from_be_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ]);
                Ok(Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null))
            }
            0xcc => Ok(Value::Number(Number::from(self.read_u8()?))),
            0xcd => Ok(Value::Number(Number::from(self.read_u16()?))),
            0xce => Ok(Value::Number(Number::from(self.read_u32()?))),
            0xcf => Ok(Value::Number(Number::from(self.read_u64()?))),
            0xd0 => Ok(Value::Number(Number::from(self.read_u8()? as i8))),
            0xd1 => Ok(Value::Number(Number::from(self.read_u16()? as i16))),
            0xd2 => Ok(Value::Number(Number::from(self.read_u32()? as i32))),
            0xd3 => Ok(Value::Number(Number::from(self.read_u64()? as i64))),
            0xd4 => {
                let _ = self.read_slice(2)?;
                Ok(Value::Null)
            }
            0xd5 => {
                let _ = self.read_slice(3)?;
                Ok(Value::Null)
            }
            0xd6 => {
                let _ = self.read_slice(5)?;
                Ok(Value::Null)
            }
            0xd7 => {
                let _ = self.read_slice(9)?;
                Ok(Value::Null)
            }
            0xd8 => {
                let _ = self.read_slice(17)?;
                Ok(Value::Null)
            }
            0xd9 => {
                let len = self.read_u8()? as usize;
                self.decode_str(len)
            }
            0xda => {
                let len = self.read_u16()? as usize;
                self.decode_str(len)
            }
            0xdb => {
                let len = self.read_u32()? as usize;
                self.decode_str(len)
            }
            0xdc => {
                let len = self.read_u16()? as usize;
                self.decode_array(len)
            }
            0xdd => {
                let len = self.read_u32()? as usize;
                self.decode_array(len)
            }
            0xde => {
                let len = self.read_u16()? as usize;
                self.decode_map(len)
            }
            0xdf => {
                let len = self.read_u32()? as usize;
                self.decode_map(len)
            }
            0xe0..=0xff => Ok(Value::Number(Number::from(b as i8))),
            0xc7 => {
                let len = self.read_u8()? as usize;
                let _ = self.read_slice(len.saturating_add(1))?;
                Ok(Value::Null)
            }
            0xc8 => {
                let len = self.read_u16()? as usize;
                let _ = self.read_slice(len.saturating_add(1))?;
                Ok(Value::Null)
            }
            0xc9 => {
                let len = self.read_u32()? as usize;
                let _ = self.read_slice(len.saturating_add(1))?;
                Ok(Value::Null)
            }
            0xc1 => Err(()),
        }
    }

    fn decode_str(&mut self, len: usize) -> Result<Value, ()> {
        let bytes = self.read_slice(len)?;
        match std::str::from_utf8(bytes) {
            Ok(s) => Ok(Value::String(s.to_owned())),
            Err(_) => Ok(Value::String(STANDARD.encode(bytes))),
        }
    }

    fn decode_bin(&mut self, len: usize) -> Result<Value, ()> {
        let bytes = self.read_slice(len)?;
        match std::str::from_utf8(bytes) {
            Ok(s) => Ok(Value::String(s.to_owned())),
            Err(_) => Ok(Value::String(STANDARD.encode(bytes))),
        }
    }

    fn decode_array(&mut self, len: usize) -> Result<Value, ()> {
        if len > self.buf.len().saturating_sub(self.pos) {
            return Err(());
        }
        self.depth += 1;
        let mut out = Vec::with_capacity(len.min(1024));
        for _ in 0..len {
            out.push(self.decode_value()?);
        }
        self.depth -= 1;
        Ok(Value::Array(out))
    }

    fn decode_map(&mut self, len: usize) -> Result<Value, ()> {
        if len > self.buf.len().saturating_sub(self.pos) {
            return Err(());
        }
        self.depth += 1;
        let mut map = Map::new();
        for _ in 0..len {
            let k = self.decode_value()?;
            let v = self.decode_value()?;
            let key_str = match k {
                Value::String(s) => s,
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                other => other.to_string(),
            };
            map.insert(key_str, v);
        }
        self.depth -= 1;
        Ok(Value::Object(map))
    }
}

/// 占位编解码器（仅供单元测试使用）。
#[derive(Debug, Default, Clone, Copy)]
pub struct UnimplementedWsCodec;

impl WsCodec for UnimplementedWsCodec {
    fn register_frames(&self, _ctx: &WsSessionContext) -> Result<Vec<String>, ProtocolError> {
        Err(ProtocolError::NotImplemented("WsCodec::register_frames"))
    }

    fn heartbeat_frame(&self, _ctx: &WsSessionContext) -> Result<String, ProtocolError> {
        Err(ProtocolError::NotImplemented("WsCodec::heartbeat_frame"))
    }

    fn decode_frame(&self, _ctx: &WsSessionContext, _text: &str) -> Result<DecodedFrame, ProtocolError> {
        Err(ProtocolError::NotImplemented("WsCodec::decode_frame"))
    }

    fn encode_text_message(
        &self,
        _ctx: &WsSessionContext,
        _target: &ChatTarget,
        _text: &str,
    ) -> Result<String, ProtocolError> {
        Err(ProtocolError::NotImplemented("WsCodec::encode_text_message"))
    }

    fn encode_image_message(
        &self,
        _ctx: &WsSessionContext,
        _target: &ChatTarget,
        _image_url: &str,
    ) -> Result<String, ProtocolError> {
        Err(ProtocolError::NotImplemented("WsCodec::encode_image_message"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_heartbeat_and_send_frames() {
        let codec = GoofishWsCodec::default();
        let ctx = WsSessionContext {
            user_id: Some("2200123".into()),
            device_id: "dev-uuid-2200123".into(),
            access_token: Some("tok_abc".into()),
        };

        let regs = codec.register_frames(&ctx).unwrap();
        assert_eq!(regs.len(), 2);
        let reg0: Value = serde_json::from_str(&regs[0]).unwrap();
        assert_eq!(reg0["lwp"], "/reg");
        assert_eq!(reg0["headers"]["token"], "tok_abc");
        let reg1: Value = serde_json::from_str(&regs[1]).unwrap();
        assert_eq!(reg1["lwp"], "/r/SyncStatus/ackDiff");

        let hb: Value = serde_json::from_str(&codec.heartbeat_frame(&ctx).unwrap()).unwrap();
        assert_eq!(hb["lwp"], "/!");

        let sent: Value = serde_json::from_str(
            &codec
                .encode_text_message(&ctx, &ChatTarget::new("sess1", "buyer9"), "您好")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sent["lwp"], "/r/MessageSend/sendByReceiverScope");
        assert_eq!(sent["body"][0]["cid"], "sess1@goofish");
        assert_eq!(sent["body"][1]["actualReceivers"][0], "buyer9@goofish");
        assert_eq!(sent["body"][1]["actualReceivers"][1], "2200123@goofish");
    }

    #[test]
    fn decode_chat_message_and_ack() {
        let codec = GoofishWsCodec::default();
        let ctx = WsSessionContext {
            user_id: Some("999".into()),
            device_id: "d".into(),
            access_token: Some("t".into()),
        };
        let payload = json!({
            "1": {
                "2": "chat888@goofish",
                "3": "msg-1001",
                "5": now_ms(),
                "10": {
                    "senderUserId": "buyer42",
                    "reminderTitle": "测试买家",
                    "reminderContent": "请问秒发吗",
                    "reminderUrl": "https://www.goofish.com/item?itemId=778899&from=im"
                }
            }
        });
        let b64 = STANDARD.encode(payload.to_string().as_bytes());
        let frame = json!({
            "lwp": "/s/sync",
            "headers": { "mid": "123 0", "sid": "s1" },
            "body": { "syncPushPackage": { "data": [ { "data": b64 } ] } }
        });

        let decoded = codec.decode_frame(&ctx, &frame.to_string()).unwrap();
        assert_eq!(decoded.replies.len(), 1);
        assert_eq!(decoded.events.len(), 1);
        match &decoded.events[0] {
            ProtocolEvent::ChatMessage(m) => {
                assert_eq!(m.session_id.as_str(), "chat888");
                assert_eq!(m.sender_id.as_str(), "buyer42");
                assert_eq!(m.item_id.as_ref().unwrap().as_str(), "778899");
                assert_eq!(m.content.as_text(), Some("请问秒发吗"));
                assert!(!m.is_self);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn msgpack_decoder_handles_nested_map() {
        // {1: "hi", "ok": true}
        let mp: &[u8] = &[
            0x82, // fixmap(2)
            0x01, // key = 1
            0xa2, b'h', b'i', // "hi"
            0xa2, b'o', b'k', // "ok"
            0xc3, // true
        ];
        let b64 = STANDARD.encode(mp);
        let v = decode_sync_payload(&b64).unwrap();
        assert_eq!(v["1"], "hi");
        assert_eq!(v["ok"], true);
    }

    #[test]
    fn decode_image_message_and_lwp_ack_message_id() {
        let codec = GoofishWsCodec::default();
        let ctx = WsSessionContext {
            user_id: Some("999".into()),
            device_id: "d".into(),
            access_token: Some("t".into()),
        };
        let img_json = json!({
            "contentType": 2,
            "image": {
                "pics": [{ "url": "https://img.alicdn.com/test.jpg" }]
            }
        })
        .to_string();
        let payload = json!({
            "1": {
                "2": "chat888@goofish",
                "3": "msg-img-1",
                "5": now_ms(),
                "6": { "3": { "5": img_json } },
                "10": {
                    "senderUserId": "buyer42",
                    "reminderContent": "[图片]"
                }
            }
        });
        let b64 = STANDARD.encode(payload.to_string().as_bytes());
        let frame = json!({
            "lwp": "/s/sync",
            "headers": { "mid": "124 0", "sid": "s1" },
            "body": { "syncPushPackage": { "data": [ { "data": b64 } ] } }
        });
        let decoded = codec.decode_frame(&ctx, &frame.to_string()).unwrap();
        assert_eq!(decoded.events.len(), 1);
        match &decoded.events[0] {
            ProtocolEvent::ChatMessage(m) => {
                assert_eq!(
                    m.content,
                    MessageContent::Image {
                        url: "https://img.alicdn.com/test.jpg".into()
                    }
                );
            }
            other => panic!("unexpected {other:?}"),
        }

        let ack = json!({
            "code": 200,
            "headers": { "mid": "999 0" },
            "body": { "messageId": "srv_msg_888" }
        })
        .to_string();
        let parsed = parse_lwp_response(&ack).unwrap();
        assert_eq!(parsed.0, "999 0");
        assert_eq!(parsed.1, 200);
        assert_eq!(parsed.3.as_deref(), Some("srv_msg_888"));
    }

    #[test]
    fn decode_order_paid_dxcard_payment_hint_buyer_rated_and_anti_spoof() {
        let codec = GoofishWsCodec::default();
        let ctx = WsSessionContext {
            user_id: Some("2223544443489".into()),
            device_id: "d".into(),
            access_token: Some("t".into()),
        };

        // 1. 真实 dxCard 付款通知：orderId 藏在 part1["6"]["3"]["5"] 的 targetUrl 中
        let dx_card = json!({
            "dxCard": {
                "item": {
                    "main": {
                        "exContent": {
                            "title": "买家已付款，请尽快发货",
                            "button": {
                                "targetUrl": "fleamarket://order_detail?orderId=3316631630233001160&itemId=1110082267102"
                            }
                        }
                    }
                }
            }
        })
        .to_string();
        let paid_payload = json!({
            "1": {
                "2": "71111394163@goofish",
                "3": "4474543251477.PNM",
                "5": now_ms(),
                "6": { "3": { "5": dx_card } },
                "10": {
                    "senderUserId": "2216893145275",
                    "reminderTitle": "等待你发货",
                    "reminderContent": "[我已付款，等待你发货]",
                    "reminderUrl": "fleamarket://message_chat?itemId=1110082267102&peerUserId=2216893145275"
                }
            }
        });
        let frame1 = json!({
            "lwp": "/s/sync",
            "headers": { "mid": "1 0", "sid": "s1" },
            "body": { "syncPushPackage": { "data": [ { "data": STANDARD.encode(paid_payload.to_string()) } ] } }
        });
        let d1 = codec.decode_frame(&ctx, &frame1.to_string()).unwrap();
        assert_eq!(d1.events.len(), 1);
        match &d1.events[0] {
            ProtocolEvent::OrderPaid(p) => {
                assert_eq!(p.order_id.as_str(), "3316631630233001160");
                assert_eq!(p.session_id.as_ref().unwrap().as_str(), "71111394163");
                assert_eq!(p.buyer_id.as_ref().unwrap().as_str(), "2216893145275");
                assert_eq!(p.item_id.as_ref().unwrap().as_str(), "1110082267102");
            }
            other => panic!("expected OrderPaid, got {other:?}"),
        }

        // 2. 付款系统卡片未携带 orderId 时应发射 OrderPaymentHint 触发即时查单
        let hint_payload = json!({
            "1": {
                "2": "71111394163@goofish",
                "3": "4474543251478.PNM",
                "5": now_ms(),
                "10": {
                    "senderUserId": "2216893145275",
                    "reminderTitle": "等待你发货",
                    "reminderContent": "[我已付款，等待你发货]",
                    "reminderUrl": "fleamarket://message_chat?itemId=1110082267102"
                }
            }
        });
        let frame2 = json!({
            "lwp": "/s/sync",
            "headers": { "mid": "2 0", "sid": "s1" },
            "body": { "syncPushPackage": { "data": [ { "data": STANDARD.encode(hint_payload.to_string()) } ] } }
        });
        let d2 = codec.decode_frame(&ctx, &frame2.to_string()).unwrap();
        assert!(matches!(d2.events.as_slice(), [ProtocolEvent::OrderPaymentHint(_)]));

        // 3. 普通买家手打文本 "[我已付款，等待你发货]"（contentType=1）绝不能伪造付款事件
        let spoof_payload = json!({
            "1": {
                "2": "71111394163@goofish",
                "3": "4474543251479.PNM",
                "5": now_ms(),
                "6": { "3": { "5": json!({"contentType": 1, "text": {"text": "[我已付款，等待你发货]"}}).to_string() } },
                "10": {
                    "senderUserId": "2216893145275",
                    "reminderTitle": "普通买家",
                    "reminderContent": "[我已付款，等待你发货]"
                }
            }
        });
        let frame3 = json!({
            "lwp": "/s/sync",
            "headers": { "mid": "3 0", "sid": "s1" },
            "body": { "syncPushPackage": { "data": [ { "data": STANDARD.encode(spoof_payload.to_string()) } ] } }
        });
        let d3 = codec.decode_frame(&ctx, &frame3.to_string()).unwrap();
        assert!(matches!(d3.events.as_slice(), [ProtocolEvent::ChatMessage(_)]));

        // 3b. 普通买家手打文本夹带 orderId 或 reminderUrl 伪造退款/评价/确认收货，必须被拦截为普通 ChatMessage
        for spoof_text in [
            "申请退款 orderId=3316631630233001160",
            "买家已评价 orderId=3316631630233001160",
            "已确认收货 orderId=3316631630233001160",
        ] {
            let spoof_with_oid = json!({
                "1": {
                    "2": "71111394163@goofish",
                    "3": format!("4474543251481-{}.PNM", spoof_text.len()),
                    "5": now_ms(),
                    "6": { "3": { "5": json!({"contentType": 1, "text": {"text": spoof_text}}).to_string() } },
                    "10": {
                        "senderUserId": "2216893145275",
                        "reminderTitle": "普通买家",
                        "reminderContent": spoof_text,
                        "reminderUrl": "fleamarket://message_chat?orderId=3316631630233001160"
                    }
                }
            });
            let frame_spoof = json!({
                "lwp": "/s/sync",
                "headers": { "mid": "3b 0", "sid": "s1" },
                "body": { "syncPushPackage": { "data": [ { "data": STANDARD.encode(spoof_with_oid.to_string()) } ] } }
            });
            let ds = codec.decode_frame(&ctx, &frame_spoof.to_string()).unwrap();
            assert!(
                matches!(ds.events.as_slice(), [ProtocolEvent::ChatMessage(_)]),
                "plain text must not spoof order event for `{spoof_text}`: got {:?}",
                ds.events
            );
        }

        // 4. 买家已评价事件 -> BuyerRated
        let rated_payload = json!({
            "1": {
                "2": "71111394163@goofish",
                "3": "4474543251480.PNM",
                "5": now_ms(),
                "6": { "3": { "5": json!({"dxCard": {"targetUrl": "fleamarket://rate?orderId=3316631630233001160"}}).to_string() } },
                "10": {
                    "senderUserId": "2216893145275",
                    "reminderTitle": "买家已评价",
                    "reminderContent": "[对方给了你一个好评，快去回评吧]"
                }
            }
        });
        let frame4 = json!({
            "lwp": "/s/sync",
            "headers": { "mid": "4 0", "sid": "s1" },
            "body": { "syncPushPackage": { "data": [ { "data": STANDARD.encode(rated_payload.to_string()) } ] } }
        });
        let d4 = codec.decode_frame(&ctx, &frame4.to_string()).unwrap();
        assert!(matches!(
            d4.events.as_slice(),
            [ProtocolEvent::BuyerRated(ev)] if ev.order_id.as_ref().map(|o| o.as_str()) == Some("3316631630233001160")
        ));
    }
}
