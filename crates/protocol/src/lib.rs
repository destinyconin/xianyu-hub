//! # xh-protocol
//!
//! 协议层与业务层的隔离边界。业务模块（supervisor / delivery / responder）**只依赖**
//! [`XianyuProtocol`] Trait 与标准化的 [`ProtocolEvent`]，不感知任何 URL、签名、报文格式。
//!
//! - [`mock::MockXianyuClient`]：内存实现，支持注入买家消息、付款事件、重复推送、故障与风控，
//!   用于端到端与并发测试；
//! - [`web::WebXianyuClient`]：真实 Web 协议客户端骨架（代理隔离、Cookie Jar、WS 心跳/重连），
//!   具体接口、签名（[`web::SignProvider`]）与报文编解码（[`web::WsCodec`]）均为可替换的插件点。

pub mod error;
pub mod mock;
pub mod traits;
pub mod types;
pub mod web;

pub use error::ProtocolError;
pub use traits::{AccountContext, EventStream, ProtocolFactory, RouterProtocolFactory, XianyuProtocol};
pub use types::*;
