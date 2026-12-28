//! # xh-domain
//!
//! 闲鱼多账号管理工具的核心领域层，不依赖任何 IO / 运行时：
//!
//! - [`ids`]：强类型 ID（订单号、商品号、会话号……），杜绝参数错位；
//! - [`delivery`]：订单发货状态机（含进度守卫）；
//! - [`card`]：卡密状态机（已分配卡密永不回到可用池）；
//! - [`account`]：账号状态、代理配置、风控类型；
//! - [`crypto`]：AES-256-GCM 信封加密 + HMAC 盲索引；
//! - [`secret`] / [`redact`]：敏感数据包装与日志脱敏；
//! - [`time`] / [`backoff`]：可注入时钟与指数退避策略。

#[macro_use]
mod macros;

pub mod account;
pub mod alert;
pub mod backoff;
pub mod card;
pub mod chat;
pub mod crypto;
pub mod delivery;
pub mod error;
pub mod ids;
pub mod redact;
pub mod reply;
pub mod secret;
pub mod time;

pub use error::{DomainError, InvalidTransition, ParseEnumError};

#[doc(hidden)]
pub mod __private {
    pub use serde;
}
