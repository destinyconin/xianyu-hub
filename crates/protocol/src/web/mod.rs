//! 闲鱼 Web 协议客户端、真实 Goofish 签名器与 WS 编解码器。

pub mod client;
pub mod codec;
pub mod endpoints;
pub mod parse;
pub mod sign;
pub mod transport;
pub mod ws;

pub use client::{WebClientConfig, WebProtocolFactory, WebXianyuClient};
pub use codec::{DecodedFrame, GoofishWsCodec, UnimplementedWsCodec, WsCodec, WsSessionContext};
pub use endpoints::{MtopApi, WebEndpoints};
pub use sign::{
    GoofishMtopSignProvider, SignContext, SignProvider, SignedParams, UnimplementedSignProvider,
};
pub use ws::{WsConfig, WsHandle};
