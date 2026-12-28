//! # xh-notifier
//!
//! 统一告警通知模块：支持 Bark / 飞书 / 钉钉 / 企业微信 / 通用 Webhook，
//! 提供去重冷却抑制、`alert_logs` 审计落库，并直接实现 `xh_delivery::DeliveryAlertSink`。

pub mod channels;
pub mod hub;

pub use channels::{
    BarkChannel, DingtalkChannel, FeishuChannel, GenericWebhookChannel, Notification,
    NotifyChannel, NotifyError, RecordingChannel, WecomChannel,
};
pub use hub::{NotifierHub, NotifierHubConfig, NotifyReport};
