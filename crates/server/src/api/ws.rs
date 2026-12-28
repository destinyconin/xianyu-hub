//! 管理后台实时事件推送 WebSocket（`/ws/events`）。
//!
//! 建连后立刻推送当前所有账号运行快照（`snapshot`），随后实时转发 `SupervisorEvent`。

use axum::extract::ws::{Message, WebSocket};
use axum::extract::{State, WebSocketUpgrade};
use axum::response::IntoResponse;
use futures::{SinkExt, StreamExt};
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;
use tracing::debug;

use crate::api::state::AppState;

pub async fn ws_events(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: AppState) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.supervisor.subscribe_events();

    // 1. 推送初始账号快照
    let init = json!({
        "type": "snapshot",
        "accounts": state.supervisor.list_snapshots(),
    });
    if sender.send(Message::Text(init.to_string().into())).await.is_err() {
        return;
    }

    // 2. 持续转发监管器广播事件，同时响应客户端 Ping/Close
    loop {
        tokio::select! {
            ev = rx.recv() => {
                match ev {
                    Ok(event) => {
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
    debug!("admin ws client disconnected");
}
