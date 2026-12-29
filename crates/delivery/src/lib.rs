//! # xh-delivery
//!
//! 生产级自动卡密发货引擎与强幂等保障：
//!
//! - [`engine::DeliveryEngine`]：编排付款事件、确认语句拦截、三种发货源（卡密池 / 固定内容 /
//!   外部 Webhook API）、退款处理与人工手动补发；
//! - [`repo::DeliveryRepo`]：SQLite WAL（`BEGIN IMMEDIATE`）与 PostgreSQL（`FOR UPDATE SKIP LOCKED`）
//!   双引擎 ACID 事务仓储；
//! - [`reconciler::DeliveryReconciler`]：后台定时兜底拉单 + 失败/卡单幂等补偿轮询器；
//! - [`external::ExternalCardClient`]：带超时与 HMAC-SHA256 双向签名校验的外部取卡客户端。

pub mod engine;
pub mod error;
pub mod external;
pub mod reconciler;
pub mod repo;
pub mod template;
pub mod types;

pub use engine::DeliveryEngine;
pub use error::DeliveryError;
pub use external::{
    fetch_public_image_bytes, is_forbidden_ip, validate_public_host_port, validate_public_url,
    ExternalCardClient, ExternalFetchRequest,
};
pub use reconciler::DeliveryReconciler;
pub use repo::{AllocationResult, ClaimOutcome, DeliveryAttempt, DeliveryRepo};
pub use template::{matches_confirmation_keywords, render_delivery_message, TemplateContext};
pub use types::*;
