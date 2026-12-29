use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use xh_domain::alert::{AlertCategory, AlertLevel};
use xh_domain::backoff::BackoffPolicy;
use xh_domain::delivery::{DeliveryProgress, DeliverySourceType, DeliveryStatus};
use xh_domain::ids::{AccountId, OrderId};
use xh_domain::time::TimestampMs;
use xh_protocol::XianyuProtocol;

/// 发货引擎运行参数。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DeliveryEngineConfig {
    /// 订单处理租约时长（毫秒），防并发与崩溃卡死。
    pub lease_ttl_ms: i64,
    /// 默认最大自动重试次数，超限转 `ManualInterventionRequired`。
    pub default_max_retries: i64,
    /// 重试退避策略。
    pub retry_backoff: BackoffPolicy,
    /// 同一卡密分组低库存告警的冷却窗口（毫秒），防刷屏。
    pub low_stock_alert_cooldown_ms: i64,
    /// 外部取卡默认超时（毫秒）。
    pub external_default_timeout_ms: u64,
    /// 是否允许外部取卡访问内网/回环地址（生产环境严格为 false，仅单元测试允许开启）。
    pub allow_private_external_api: bool,
    /// 默认发货确认提示语（商品未自定义时使用）。
    pub default_confirmation_prompt: String,
}

impl Default for DeliveryEngineConfig {
    fn default() -> Self {
        Self {
            lease_ttl_ms: 60_000,
            default_max_retries: 5,
            retry_backoff: BackoffPolicy {
                base_ms: 5_000,
                max_ms: 300_000,
                factor: 2.0,
                jitter: true,
                max_attempts: None,
            },
            low_stock_alert_cooldown_ms: 30 * 60 * 1_000,
            external_default_timeout_ms: 8_000,
            allow_private_external_api: false,
            default_confirmation_prompt: "您好！虚拟商品一经发出不支持退换，请回复【确认收货】系统将自动为您发送卡密。".to_owned(),
        }
    }
}

/// 后台补偿任务参数。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ReconcilerConfig {
    /// 扫描待重试/卡死订单的间隔（毫秒）。
    pub reconcile_interval_ms: u64,
    /// 主动向平台拉取「待发货」订单以防 WS 漏推的间隔（毫秒）。
    pub pending_poll_interval_ms: u64,
    /// 每轮最多扫描的异常订单数。
    pub batch_size: i64,
}

impl Default for ReconcilerConfig {
    fn default() -> Self {
        Self {
            reconcile_interval_ms: 15_000,
            pending_poll_interval_ms: 60_000,
            batch_size: 50,
        }
    }
}

/// 发货流水持久化视图。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub id: i64,
    pub account_id: i64,
    pub order_id: String,
    pub item_id: Option<String>,
    pub sku_name: Option<String>,
    pub quantity: i64,
    pub buyer_id: Option<String>,
    pub buyer_nick: Option<String>,
    pub session_id: Option<String>,
    pub binding_id: Option<i64>,
    pub source_type: Option<DeliverySourceType>,
    pub status: DeliveryStatus,
    pub key_count: i64,
    pub has_content_snapshot: bool,
    pub retry_count: i64,
    pub max_retries: i64,
    pub next_retry_at: Option<TimestampMs>,
    pub last_error: Option<String>,
    pub confirmation_requested_at: Option<TimestampMs>,
    pub keys_allocated_at: Option<TimestampMs>,
    pub message_sent_at: Option<TimestampMs>,
    pub shipment_confirmed_at: Option<TimestampMs>,
    pub completed_at: Option<TimestampMs>,
    pub buyer_rated_at: Option<TimestampMs>,
    pub seller_rated_at: Option<TimestampMs>,
    pub red_flower_sent_at: Option<TimestampMs>,
    pub lock_owner: Option<String>,
    pub lock_expires_at: Option<TimestampMs>,
    pub version: i64,
    pub created_at: TimestampMs,
    pub updated_at: TimestampMs,
}

impl DeliveryRecord {
    pub fn progress(&self) -> DeliveryProgress {
        DeliveryProgress {
            content_bound: self.key_count > 0
                || self.has_content_snapshot
                || self.keys_allocated_at.is_some(),
            message_sent: self.message_sent_at.is_some(),
            shipment_confirmed: self.shipment_confirmed_at.is_some(),
        }
    }
}

/// 商品发货策略（来自 `items` 表）。
#[derive(Debug, Clone)]
pub struct ItemDeliveryPolicy {
    pub title: String,
    pub auto_delivery_enabled: bool,
    pub require_confirmation: bool,
    pub confirmation_prompt: Option<String>,
    pub confirmation_keywords: Vec<String>,
}

/// 商品/SKU 发货绑定。
#[derive(Debug, Clone)]
pub struct DeliveryBinding {
    pub id: i64,
    pub account_id: i64,
    pub item_id: String,
    pub sku_key: String,
    pub source_type: DeliverySourceType,
    pub card_group_id: Option<i64>,
    pub keys_per_unit: i64,
    pub fixed_content_enc: Option<Vec<u8>>,
    pub fixed_image_url: Option<String>,
    pub external_api_url: Option<String>,
    pub external_api_secret_enc: Option<Vec<u8>>,
    pub external_timeout_ms: i64,
    pub message_template: String,
    pub enabled: bool,
}

/// 创建/更新发货绑定入参（敏感字段传明文，仓储层自动 AES-256-GCM 加密）。
#[derive(Debug, Clone)]
pub struct UpsertBindingInput {
    pub account_id: i64,
    pub item_id: String,
    pub sku_key: String,
    pub source_type: DeliverySourceType,
    pub card_group_id: Option<i64>,
    pub keys_per_unit: i64,
    pub fixed_content: Option<String>,
    pub fixed_image_url: Option<String>,
    pub external_api_url: Option<String>,
    pub external_api_secret: Option<String>,
    pub external_timeout_ms: Option<i64>,
    pub message_template: String,
    pub enabled: bool,
}

/// 卡密分组信息。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CardGroup {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub low_stock_threshold: i64,
    pub last_low_stock_alert_at: Option<TimestampMs>,
    pub created_at: TimestampMs,
    pub updated_at: TimestampMs,
}

/// 卡密分组库存统计。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StockSummary {
    pub group_id: i64,
    pub available: i64,
    pub allocated: i64,
    pub delivered: i64,
    pub voided: i64,
    pub low_stock_threshold: i64,
}

/// 批量导入卡密统计。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSummary {
    pub total_lines: usize,
    pub imported: usize,
    pub duplicates: usize,
    pub empty_skipped: usize,
}

/// 单次发货流程结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome {
    /// 完整发货并确认完成。
    Completed {
        order_id: OrderId,
        key_count: usize,
    },
    /// 已发送确认提示语，等待买家回复确认关键词。
    AwaitingConfirmation { order_id: OrderId },
    /// 幂等命中：该订单正在处理中或已处于终态/等待确认，本次跳过。
    SkippedDuplicate {
        order_id: OrderId,
        reason: &'static str,
    },
    /// 账号或商品关闭了自动发货。
    AutoDeliveryDisabled { order_id: OrderId },
    /// 订单状态非待发货（如未支付、已外部发货、已取消）。
    OrderNotShippable {
        order_id: OrderId,
        remote_status: String,
    },
    /// 本次执行失败，已安排自动重试。
    ScheduledRetry {
        order_id: OrderId,
        retry_count: i64,
        next_retry_at: TimestampMs,
    },
    /// 超过重试上限或遇到不可自愈错误，已转人工介入。
    EscalatedManual { order_id: OrderId, reason: String },
}

/// 补偿轮询单次执行报告（便于可观测性与集成测试断言）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub polled_accounts: usize,
    pub discovered_pending_orders: usize,
    pub retried_records: usize,
    pub completed: usize,
    pub failed: usize,
    pub escalated: usize,
}

/// 发货引擎发出的告警事件（由 Phase 3 的 `xh-notifier` 承接）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryAlert {
    pub account_id: Option<AccountId>,
    pub level: AlertLevel,
    pub category: AlertCategory,
    pub title: String,
    pub content: String,
    pub dedup_key: Option<String>,
}

#[async_trait]
pub trait DeliveryAlertSink: Send + Sync + 'static {
    async fn emit(&self, alert: DeliveryAlert);
}

/// 默认空告警接收器（未配置通知渠道时使用）。
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAlertSink;

#[async_trait]
impl DeliveryAlertSink for NoopAlertSink {
    async fn emit(&self, _alert: DeliveryAlert) {}
}

/// 内存记录告警接收器（用于测试断言）。
#[derive(Debug, Default, Clone)]
pub struct RecordingAlertSink {
    alerts: Arc<Mutex<Vec<DeliveryAlert>>>,
}

impl RecordingAlertSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn alerts(&self) -> Vec<DeliveryAlert> {
        self.alerts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[async_trait]
impl DeliveryAlertSink for RecordingAlertSink {
    async fn emit(&self, alert: DeliveryAlert) {
        self.alerts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(alert);
    }
}

/// 补偿任务查询在线账号协议实例与上报事件/风控熔断的抽象（Phase 3 由 `supervisor` 实现）。
#[async_trait]
pub trait AccountProtocolResolver: Send + Sync + 'static {
    /// 返回当前在线的 `(AccountId, Protocol)` 列表。
    async fn active_accounts(&self) -> Vec<(AccountId, Arc<dyn XianyuProtocol>)>;
    /// 返回已开启自动好评的在线账号 `(AccountId, Protocol, delay_secs, content)`。
    async fn auto_rate_accounts(&self) -> Vec<(AccountId, Arc<dyn XianyuProtocol>, i64, String)> {
        Vec::new()
    }
    /// 按账号查找协议实例。
    async fn get_protocol(&self, account_id: AccountId) -> Option<Arc<dyn XianyuProtocol>>;
    /// 补偿任务完成一笔漏单/卡单发货时通知监管中心广播实时事件（默认空实现）。
    async fn notify_delivery_completed(
        &self,
        _account_id: AccountId,
        _order_id: &str,
        _key_count: usize,
    ) {
    }
    /// 补偿任务完成一笔自动好评时通知监管中心广播实时事件。
    async fn notify_auto_rated(&self, _account_id: AccountId, _order_id: &str) {}
    /// 补偿任务在轮询或补发期间捕获会话级致命错误（Cookie 过期 / 滑块 / 人脸风控）时通知监管中心触发熔断。
    async fn notify_fatal_error(
        &self,
        _account_id: AccountId,
        _kind: xh_domain::account::RiskKind,
        _detail: String,
    ) {
    }
}
