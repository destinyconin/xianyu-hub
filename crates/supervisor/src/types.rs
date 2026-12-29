use serde::{Deserialize, Serialize};
use xh_domain::account::{AccountStatus, DelayRange, ProtocolKind, ProxyConfig};
use xh_domain::backoff::BackoffPolicy;
use xh_domain::ids::{AccountId, XianyuUserId};
use xh_domain::reply::ReplySource;
use xh_domain::secret::SecretString;
use xh_domain::time::TimestampMs;
use xh_protocol::AccountContext;

/// 监管器全局策略配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SupervisorConfig {
    /// 连续非致命协议/建连错误达到该阈值后立即触发风控熔断（`RiskPaused`）。
    pub max_consecutive_errors: u32,
    /// WS 断线指数退避重连策略。
    pub reconnect_backoff: BackoffPolicy,
    /// 单账号控制指令通道容量。
    pub command_channel_size: usize,
    /// 优雅停机等待在途发货事务完成的超时（毫秒）。
    pub shutdown_grace_ms: u64,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            max_consecutive_errors: 5,
            reconnect_backoff: BackoffPolicy::default(),
            command_channel_size: 64,
            shutdown_grace_ms: 30_000,
        }
    }
}

/// 单个账号的完整运行期配置（已解密 Cookie 与代理 URL）。
#[derive(Debug, Clone)]
pub struct AccountRuntimeConfig {
    pub account_id: AccountId,
    pub name: String,
    pub protocol_kind: ProtocolKind,
    pub xianyu_user_id: Option<XianyuUserId>,
    pub cookie: SecretString,
    pub proxy: ProxyConfig,
    pub user_agent: Option<String>,
    pub enabled: bool,
    pub auto_reply_enabled: bool,
    pub auto_delivery_enabled: bool,
    pub ai_enabled: bool,
    pub auto_rate_enabled: bool,
    pub auto_rate_delay_secs: i64,
    pub auto_rate_content: String,
    pub auto_red_flower_enabled: bool,
    pub auto_red_flower_delay_secs: i64,
    pub auto_red_flower_trigger: String,
    pub reply_delay: DelayRange,
    pub delivery_delay: DelayRange,
    pub rate_limit_per_min: u32,
    pub manual_takeover_minutes: i64,
}

impl AccountRuntimeConfig {
    pub fn to_protocol_context(&self) -> AccountContext {
        AccountContext {
            account_id: self.account_id,
            account_name: self.name.clone(),
            protocol_kind: self.protocol_kind,
            xianyu_user_id: self.xianyu_user_id.clone(),
            cookie: self.cookie.clone(),
            proxy: self.proxy.clone(),
            user_agent: self.user_agent.clone(),
        }
    }
}

/// 账号实时运行快照（供后台状态查询与 WebSocket 推送）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRuntimeSnapshot {
    pub account_id: i64,
    pub name: String,
    pub protocol_kind: ProtocolKind,
    pub proxy: String,
    pub status: AccountStatus,
    pub status_reason: Option<String>,
    pub enabled: bool,
    pub auto_reply_enabled: bool,
    pub auto_delivery_enabled: bool,
    pub ai_enabled: bool,
    pub auto_rate_enabled: bool,
    pub auto_rate_delay_secs: i64,
    pub auto_rate_content: String,
    pub auto_red_flower_enabled: bool,
    pub auto_red_flower_delay_secs: i64,
    pub auto_red_flower_trigger: String,
    pub rate_limit_per_min: u32,
    pub consecutive_errors: u32,
    pub reconnect_attempts: u32,
    pub last_online_at: Option<TimestampMs>,
    pub last_error_at: Option<TimestampMs>,
}

/// 监管器对外广播的实时事件（供 Phase 4 管理后台 WebSocket 订阅）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SupervisorEvent {
    AccountStatusChanged {
        account_id: i64,
        account_name: String,
        status: AccountStatus,
        reason: Option<String>,
        timestamp_ms: TimestampMs,
    },
    ChatReplied {
        account_id: i64,
        session_id: String,
        source: ReplySource,
        timestamp_ms: TimestampMs,
    },
    DeliveryCompleted {
        account_id: i64,
        order_id: String,
        key_count: usize,
        timestamp_ms: TimestampMs,
    },
    AutoRateCompleted {
        account_id: i64,
        order_id: String,
        timestamp_ms: TimestampMs,
    },
    RedFlowerSent {
        account_id: i64,
        order_id: String,
        timestamp_ms: TimestampMs,
    },
}
