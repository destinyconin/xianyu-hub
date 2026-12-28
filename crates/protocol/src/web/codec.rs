//! WebSocket 报文编解码插件点。
//!
//! 连接管理（代理、TLS、心跳、重连、出站队列）由 [`super::ws`] 负责，
//! 报文格式（注册帧、心跳帧、ACK、消息解包）全部委托给 [`WsCodec`]。

use crate::error::ProtocolError;
use crate::types::{ChatTarget, ProtocolEvent};

/// 单次 WS 会话的上下文。
#[derive(Debug, Clone, Default)]
pub struct WsSessionContext {
    /// 我方用户 ID（通常从 Cookie 中的用户标识获得）。
    pub user_id: Option<String>,
    /// 设备 ID（建议按账号持久化，保持稳定的设备指纹）。
    pub device_id: String,
    /// 通过 HTTP 接口换取的 IM accessToken（如需要）。敏感信息，禁止打印。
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

    /// 解码入站二进制帧（部分协议会推送压缩/msgpack 二进制帧）。默认忽略。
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

/// 默认实现：尚未对接。
#[derive(Debug, Default, Clone, Copy)]
pub struct UnimplementedWsCodec;

impl WsCodec for UnimplementedWsCodec {
    fn register_frames(&self, _ctx: &WsSessionContext) -> Result<Vec<String>, ProtocolError> {
        // TODO: 对接抓包/参考开源协议实现（注册帧 / 同步帧）
        Err(ProtocolError::NotImplemented("WsCodec::register_frames"))
    }

    fn heartbeat_frame(&self, _ctx: &WsSessionContext) -> Result<String, ProtocolError> {
        // TODO: 对接抓包/参考开源协议实现
        Err(ProtocolError::NotImplemented("WsCodec::heartbeat_frame"))
    }

    fn decode_frame(&self, _ctx: &WsSessionContext, _text: &str) -> Result<DecodedFrame, ProtocolError> {
        // TODO: 对接抓包/参考开源协议实现（消息解密 / 解包 / ACK）
        Err(ProtocolError::NotImplemented("WsCodec::decode_frame"))
    }

    fn encode_text_message(
        &self,
        _ctx: &WsSessionContext,
        _target: &ChatTarget,
        _text: &str,
    ) -> Result<String, ProtocolError> {
        // TODO: 对接抓包/参考开源协议实现
        Err(ProtocolError::NotImplemented("WsCodec::encode_text_message"))
    }

    fn encode_image_message(
        &self,
        _ctx: &WsSessionContext,
        _target: &ChatTarget,
        _image_url: &str,
    ) -> Result<String, ProtocolError> {
        // TODO: 对接抓包/参考开源协议实现
        Err(ProtocolError::NotImplemented("WsCodec::encode_image_message"))
    }
}
