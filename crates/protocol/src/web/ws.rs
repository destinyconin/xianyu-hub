//! WebSocket 长连接会话循环：注册帧、心跳保活、读超时检测、出站消息发送、ACK 自动回写与优雅断开。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};
use xh_domain::ids::AccountId;

use crate::error::ProtocolError;
use crate::traits::EventStream;
use crate::types::ProtocolEvent;
use crate::web::codec::{extract_lwp_mid, parse_lwp_response, DecodedFrame, WsCodec, WsSessionContext};
use crate::web::transport::WsStream;

/// WebSocket 会话运行参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WsConfig {
    /// 建连与握手超时。
    pub connect_timeout_ms: u64,
    /// 发送心跳帧间隔。
    pub heartbeat_interval_ms: u64,
    /// 超过该时长未收到服务端任何帧即判定为半开连接并断开。
    pub read_timeout_ms: u64,
    /// 出站发送缓冲队列容量。
    pub outbound_buffer: usize,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            connect_timeout_ms: 15_000,
            heartbeat_interval_ms: 15_000,
            read_timeout_ms: 45_000,
            outbound_buffer: 64,
        }
    }
}

impl WsConfig {
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.connect_timeout_ms.max(100))
    }

    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_millis(self.heartbeat_interval_ms.max(50))
    }

    pub fn read_timeout(&self) -> Duration {
        Duration::from_millis(self.read_timeout_ms.max(100))
    }
}

struct OutboundFrame {
    text: String,
    wait_ack_mid: Option<String>,
    reply: oneshot::Sender<Result<Option<String>, ProtocolError>>,
}

/// 已建立 WS 会话的控制句柄。
#[derive(Clone)]
pub struct WsHandle {
    outbound_tx: mpsc::Sender<OutboundFrame>,
    cancel: CancellationToken,
    session_ctx: WsSessionContext,
}

impl WsHandle {
    pub fn session_ctx(&self) -> &WsSessionContext {
        &self.session_ctx
    }

    /// 发送一帧文本报文并等待写入底层 socket 完成。
    pub async fn send_text(&self, text: String) -> Result<(), ProtocolError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.outbound_tx
            .send(OutboundFrame {
                text,
                wait_ack_mid: None,
                reply: reply_tx,
            })
            .await
            .map_err(|_| ProtocolError::NotConnected)?;
        reply_rx.await.map_err(|_| ProtocolError::NotConnected)?.map(|_| ())
    }

    /// 发送一帧 LWP 文本报文，并等待服务端返回对应 `mid` 的 200 ACK 确认（返回服务端消息 ID）。
    pub async fn send_text_and_wait_ack(
        &self,
        mid: String,
        text: String,
        timeout: Duration,
    ) -> Result<Option<String>, ProtocolError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.outbound_tx
            .send(OutboundFrame {
                text,
                wait_ack_mid: Some(mid),
                reply: reply_tx,
            })
            .await
            .map_err(|_| ProtocolError::NotConnected)?;
        match tokio::time::timeout(timeout, reply_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(ProtocolError::NotConnected),
            Err(_) => Err(ProtocolError::Timeout("ws send ACK timeout".into())),
        }
    }

    /// 主动断开连接。
    pub fn disconnect(&self) {
        self.cancel.cancel();
    }

    pub fn is_closed(&self) -> bool {
        self.cancel.is_cancelled() || self.outbound_tx.is_closed()
    }
}

/// 启动单个账号的 WS 会话任务。
///
/// 建连后立即发送 `register_frames`；若注册帧发送失败直接返回错误，不泄漏后台任务。
pub async fn spawn_ws_session(
    account_id: AccountId,
    mut ws: WsStream,
    codec: Arc<dyn WsCodec>,
    session_ctx: WsSessionContext,
    register_frames: Vec<String>,
    cfg: WsConfig,
) -> Result<(WsHandle, EventStream), ProtocolError> {
    let mut reg_mid: Option<String> = None;
    for (idx, frame) in register_frames.into_iter().enumerate() {
        if idx == 0 {
            reg_mid = extract_lwp_mid(&frame);
        } else {
            // 对齐闲鱼官方 IM 建连节奏：等待 /reg 落盘后再发 /r/SyncStatus/ackDiff
            tokio::time::sleep(Duration::from_millis(1_000)).await;
        }
        ws.send(Message::Text(frame.into())).await?;
    }

    let (outbound_tx, mut outbound_rx) = mpsc::channel::<OutboundFrame>(cfg.outbound_buffer.max(1));
    let (event_tx, event_rx) = mpsc::unbounded_channel::<ProtocolEvent>();
    let cancel = CancellationToken::new();

    let handle = WsHandle {
        outbound_tx,
        cancel: cancel.clone(),
        session_ctx: session_ctx.clone(),
    };

    tokio::spawn(async move {
        let (mut sink, mut stream) = ws.split();
        let mut heartbeat = tokio::time::interval(cfg.heartbeat_interval());
        // 跳过 0ms 首次立即触发，首次心跳在 1 个 interval 后发送。
        heartbeat.tick().await;
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let read_timeout = cfg.read_timeout();
        let mut last_rx = Instant::now();
        let mut pending_acks: HashMap<String, oneshot::Sender<Result<Option<String>, ProtocolError>>> =
            HashMap::new();

        let disconnect_reason: String = loop {
            tokio::select! {
                biased;

                _ = cancel.cancelled() => {
                    let _ = sink.send(Message::Close(None)).await;
                    break "disconnected by client".to_owned();
                }

                maybe_out = outbound_rx.recv() => {
                    let Some(frame) = maybe_out else {
                        let _ = sink.send(Message::Close(None)).await;
                        break "outbound handle dropped".to_owned();
                    };
                    match sink.send(Message::Text(frame.text.into())).await {
                        Ok(()) => {
                            if let Some(mid) = frame.wait_ack_mid {
                                // 清理可能已经超时的旧等待者，防内存堆积
                                pending_acks.retain(|_, tx| !tx.is_closed());
                                pending_acks.insert(mid, frame.reply);
                            } else {
                                let _ = frame.reply.send(Ok(None));
                            }
                        }
                        Err(e) => {
                            let msg = format!("send failed: {e}");
                            let _ = frame.reply.send(Err(ProtocolError::Network(msg.clone())));
                            break msg;
                        }
                    }
                }

                _ = heartbeat.tick() => {
                    if last_rx.elapsed() > read_timeout {
                        warn!(%account_id, elapsed_ms = last_rx.elapsed().as_millis() as u64, "ws read timeout");
                        let _ = sink.send(Message::Close(None)).await;
                        break "heartbeat read timeout".to_owned();
                    }
                    match codec.heartbeat_frame(&session_ctx) {
                        Ok(hb) => {
                            trace!(%account_id, "sending ws heartbeat");
                            if let Err(e) = sink.send(Message::Text(hb.into())).await {
                                break format!("heartbeat send failed: {e}");
                            }
                        }
                        Err(ProtocolError::NotImplemented(_)) => {
                            if let Err(e) = sink.send(Message::Ping(Vec::new().into())).await {
                                break format!("ws ping failed: {e}");
                            }
                        }
                        Err(e) => {
                            break format!("heartbeat encode failed: {e}");
                        }
                    }
                }

                maybe_in = stream.next() => {
                    let Some(msg_res) = maybe_in else {
                        break "connection closed by peer".to_owned();
                    };
                    last_rx = Instant::now();
                    match msg_res {
                        Ok(Message::Text(text)) => {
                            // 优先匹配出站消息 ACK 与 /reg 注册结果
                            if let Some((mid, code, reason, ack_message_id)) =
                                parse_lwp_response(text.as_str())
                            {
                                if let Some(waiter) = pending_acks.remove(&mid) {
                                    let res = if code == 200 {
                                        Ok(ack_message_id)
                                    } else if code == 401 || code == 403 {
                                        Err(ProtocolError::TokenExpired(
                                            reason.clone().unwrap_or_else(|| format!("ws send code {code}")),
                                        ))
                                    } else if code == 429 {
                                        Err(ProtocolError::RateLimited(
                                            reason.clone().unwrap_or_else(|| "ws rate limited".into()),
                                        ))
                                    } else {
                                        Err(ProtocolError::Rejected {
                                            code: code.to_string(),
                                            message: reason.clone().unwrap_or_else(|| format!("ws send failed (code {code})")),
                                        })
                                    };
                                    let _ = waiter.send(res);
                                } else if reg_mid.as_deref() == Some(mid.as_str()) && code != 200 {
                                    let detail = format!(
                                        "WS /reg rejected (code {code}): {}",
                                        reason.unwrap_or_else(|| "registration failed".into())
                                    );
                                    let _ = event_tx.send(ProtocolEvent::TokenExpired { detail });
                                    let _ = sink.send(Message::Close(None)).await;
                                    break format!("ws /reg rejected with code {code}");
                                }
                            }
                            match codec.decode_frame(&session_ctx, text.as_str()) {
                                Ok(decoded) => {
                                    if let Some(reason) = handle_decoded(account_id, decoded, &mut sink, &event_tx).await {
                                        break reason;
                                    }
                                }
                                Err(e) => {
                                    warn!(%account_id, error = %e, "failed to decode ws text frame");
                                }
                            }
                        }
                        Ok(Message::Binary(bytes)) => {
                            match codec.decode_binary(&session_ctx, &bytes) {
                                Ok(decoded) => {
                                    if let Some(reason) = handle_decoded(account_id, decoded, &mut sink, &event_tx).await {
                                        break reason;
                                    }
                                }
                                Err(e) => {
                                    warn!(%account_id, error = %e, "failed to decode ws binary frame");
                                }
                            }
                        }
                        Ok(Message::Ping(payload)) => {
                            if let Err(e) = sink.send(Message::Pong(payload)).await {
                                break format!("pong send failed: {e}");
                            }
                        }
                        Ok(Message::Pong(_)) => {
                            trace!(%account_id, "received ws pong");
                        }
                        Ok(Message::Close(frame)) => {
                            let reason = frame
                                .map(|f| format!("peer close ({}): {}", f.code, f.reason))
                                .unwrap_or_else(|| "peer closed connection".to_owned());
                            break reason;
                        }
                        Ok(Message::Frame(_)) => {}
                        Err(e) => {
                            break format!("ws read error: {e}");
                        }
                    }
                }
            }
        };

        for (_, waiter) in pending_acks.drain() {
            let _ = waiter.send(Err(ProtocolError::NotConnected));
        }
        debug!(%account_id, reason = %disconnect_reason, "ws session ended");
        let _ = event_tx.send(ProtocolEvent::Disconnected {
            reason: disconnect_reason,
        });
    });

    let event_stream = futures::stream::unfold(event_rx, |mut rx| async move {
        rx.recv().await.map(|ev| (ev, rx))
    });
    Ok((handle, Box::pin(event_stream)))
}

async fn handle_decoded<S>(
    account_id: AccountId,
    decoded: DecodedFrame,
    sink: &mut S,
    event_tx: &mpsc::UnboundedSender<ProtocolEvent>,
) -> Option<String>
where
    S: futures::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    for reply in decoded.replies {
        if let Err(e) = sink.send(Message::Text(reply.into())).await {
            return Some(format!("ack send failed: {e}"));
        }
    }
    for event in decoded.events {
        let fatal = event.is_session_fatal();
        if event_tx.send(event).is_err() {
            return Some("event consumer dropped".to_owned());
        }
        if fatal {
            warn!(%account_id, "fatal protocol event received; closing ws");
            let _ = sink.send(Message::Close(None)).await;
            return Some("fatal session/risk event".to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;
    use xh_domain::account::{ProxyConfig, RiskKind};
    use xh_domain::ids::{BuyerId, MessageId, SessionId};
    use xh_domain::time::now_ms;

    use super::*;
    use crate::types::{ChatMessage, ChatTarget, MessageContent, RiskChallengeEvent};
    use crate::web::transport;

    struct EchoTestCodec;

    impl WsCodec for EchoTestCodec {
        fn register_frames(&self, ctx: &WsSessionContext) -> Result<Vec<String>, ProtocolError> {
            Ok(vec![format!("REG:{}", ctx.device_id)])
        }

        fn heartbeat_frame(&self, _ctx: &WsSessionContext) -> Result<String, ProtocolError> {
            Ok("HB".to_owned())
        }

        fn decode_frame(
            &self,
            _ctx: &WsSessionContext,
            text: &str,
        ) -> Result<DecodedFrame, ProtocolError> {
            if let Some(body) = text.strip_prefix("MSG:") {
                return Ok(DecodedFrame {
                    events: vec![ProtocolEvent::ChatMessage(ChatMessage {
                        message_id: MessageId::new("m1"),
                        session_id: SessionId::new("s1"),
                        sender_id: BuyerId::new("b1"),
                        sender_nick: None,
                        item_id: None,
                        content: MessageContent::Text(body.to_owned()),
                        sent_at_ms: now_ms(),
                        is_self: false,
                    })],
                    replies: vec![format!("ACK:{body}")],
                });
            }
            if text == "RISK" {
                return Ok(DecodedFrame {
                    events: vec![ProtocolEvent::RiskChallenge(RiskChallengeEvent {
                        kind: RiskKind::SliderCaptcha,
                        detail: "slider".into(),
                        verify_url: None,
                    })],
                    replies: vec![],
                });
            }
            Ok(DecodedFrame::default())
        }

        fn encode_text_message(
            &self,
            _ctx: &WsSessionContext,
            target: &ChatTarget,
            text: &str,
        ) -> Result<String, ProtocolError> {
            Ok(format!("SEND:{}:{text}", target.session_id))
        }

        fn encode_image_message(
            &self,
            _ctx: &WsSessionContext,
            target: &ChatTarget,
            image_url: &str,
        ) -> Result<String, ProtocolError> {
            Ok(format!("IMG:{}:{image_url}", target.session_id))
        }
    }

    #[tokio::test]
    async fn ws_session_register_ack_send_heartbeat_and_fatal_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();

            // 1. 收到注册帧
            let reg = ws.next().await.unwrap().unwrap().into_text().unwrap();
            assert_eq!(reg, "REG:dev-1");

            // 2. 下推一条业务消息并期待自动 ACK
            ws.send(Message::Text("MSG:hello".into())).await.unwrap();
            let ack = ws.next().await.unwrap().unwrap().into_text().unwrap();
            assert_eq!(ack, "ACK:hello");

            // 3. 等待客户端出站消息 + 至少一次心跳
            let mut got_send = false;
            let mut got_hb = false;
            for _ in 0..5 {
                let txt = ws.next().await.unwrap().unwrap().into_text().unwrap();
                if txt == "OUT:hi" {
                    got_send = true;
                } else if txt == "HB" {
                    got_hb = true;
                }
                if got_send && got_hb {
                    break;
                }
            }
            assert!(got_send && got_hb, "got_send={got_send}, got_hb={got_hb}");

            // 4. 下推风控事件，客户端应主动关闭连接
            ws.send(Message::Text("RISK".into())).await.unwrap();
            while let Some(Ok(frame)) = ws.next().await {
                if matches!(frame, Message::Close(_)) {
                    break;
                }
            }
        });

        let ws = transport::connect_ws(
            &ProxyConfig::direct(),
            &format!("ws://{addr}/"),
            &[],
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        let ctx = WsSessionContext {
            user_id: Some("u1".into()),
            device_id: "dev-1".into(),
            access_token: None,
        };
        let codec: Arc<dyn WsCodec> = Arc::new(EchoTestCodec);
        let reg = codec.register_frames(&ctx).unwrap();
        let cfg = WsConfig {
            connect_timeout_ms: 5_000,
            heartbeat_interval_ms: 60,
            read_timeout_ms: 2_000,
            outbound_buffer: 16,
        };

        let (handle, mut events) =
            spawn_ws_session(AccountId(1), ws, codec, ctx, reg, cfg).await.unwrap();

        match events.next().await.unwrap() {
            ProtocolEvent::ChatMessage(m) => assert_eq!(m.content.as_text(), Some("hello")),
            other => panic!("unexpected {other:?}"),
        }

        handle.send_text("OUT:hi".into()).await.unwrap();

        assert!(matches!(
            events.next().await.unwrap(),
            ProtocolEvent::RiskChallenge(r) if r.kind == RiskKind::SliderCaptcha
        ));
        assert!(matches!(
            events.next().await.unwrap(),
            ProtocolEvent::Disconnected { .. }
        ));
        assert!(events.next().await.is_none());

        server.await.unwrap();
    }

    #[tokio::test]
    async fn ws_session_graceful_disconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            let _ = ws.next().await; // REG
            while let Some(Ok(msg)) = ws.next().await {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
            }
        });

        let ws = transport::connect_ws(
            &ProxyConfig::direct(),
            &format!("ws://{addr}/"),
            &[],
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let codec: Arc<dyn WsCodec> = Arc::new(EchoTestCodec);
        let ctx = WsSessionContext {
            device_id: "d2".into(),
            ..Default::default()
        };
        let reg = codec.register_frames(&ctx).unwrap();
        let (handle, mut events) =
            spawn_ws_session(AccountId(2), ws, codec, ctx, reg, WsConfig::default())
                .await
                .unwrap();

        handle.disconnect();
        assert!(matches!(
            events.next().await.unwrap(),
            ProtocolEvent::Disconnected { reason } if reason.contains("client")
        ));
        assert!(events.next().await.is_none());
        assert!(handle.send_text("late".into()).await.is_err());

        server.await.unwrap();
    }
}
