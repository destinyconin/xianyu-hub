//! # xh-supervisor
//!
//! 多账号 Actor 调度中心与风控隔离层：
//! - 每账号独立 `tokio::spawn` Actor、独立代理、独立 `governor` 令牌桶限流与拟人化随机延时；
//! - 指数退避自动重连；
//! - 遇 Cookie 失效 / 滑块 / 人脸 / 连续报错达阈值立即熔断至 `RiskPaused`，断连 WS 并通过 `xh-notifier` 告警；
//! - 实现 `xh_delivery::AccountProtocolResolver`，无缝对接后台补偿轮询器。

pub mod actor;
pub mod error;
pub mod repo;
pub mod supervisor;
pub mod types;

pub use actor::{AccountCommand, RateLimitedProtocol};
pub use error::SupervisorError;
pub use repo::AccountRepo;
pub use supervisor::AccountSupervisor;
pub use types::{
    AccountRuntimeConfig, AccountRuntimeSnapshot, SupervisorConfig, SupervisorEvent,
};
