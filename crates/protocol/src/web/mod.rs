//! 闲鱼 Web 协议客户端与插件点。

pub mod client;
pub mod codec;
pub mod endpoints;
pub mod parse;
pub mod sign;
pub mod transport;
pub mod ws;

pub use client::{WebClientConfig, WebProtocolFactory, WebXianyuClient};
pub use codec::{DecodedFrame, UnimplementedWsCodec, WsCodec, WsSessionContext};
pub use endpoints::{MtopApi, WebEndpoints};
pub use sign::{SignContext, SignProvider, SignedParams, UnimplementedSignProvider};
pub use ws::{WsConfig, WsHandle};
