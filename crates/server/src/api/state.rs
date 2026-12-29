//! 应用全局共享状态（注入 Axum Router）。

use std::sync::atomic::AtomicU32;
use std::sync::Arc;
use std::time::Duration;

use moka::future::Cache;
use tokio::sync::{broadcast, Semaphore};
use xh_delivery::{DeliveryEngine, DeliveryReconciler};
use xh_domain::crypto::Crypto;
use xh_domain::secret::SecretString;
use xh_domain::time::{now_ms, TimestampMs};
use xh_notifier::NotifierHub;
use xh_responder::ResponderEngine;
use xh_session_keeper::{RefreshOutcome, SessionRefresher};
use xh_storage::DbPool;
use xh_supervisor::AccountSupervisor;

use crate::desktop::{DesktopEnvManager, DynamicSessionRefresher, RemoteAuthClient};

/// 扫码成功后暂存于服务端内存的一次性登录票据（绑定发起用户，防止跨用户冒领）。
#[derive(Debug, Clone)]
pub struct QrTicketEntry {
    pub owner_user_id: i64,
    pub outcome: RefreshOutcome,
}

/// 进行中的 Sidecar 扫码会话归属信息（同时绑定发起用户与目标账号 ID）。
#[derive(Debug, Clone)]
pub struct QrSessionOwner {
    pub owner_user_id: i64,
    pub account_id: Option<i64>,
}

/// 桌面模式远程会话复核缓存状态（区分已验证与短暂断网退避窗口）。
#[derive(Debug, Clone, Copy)]
pub enum RemoteCacheEntry {
    Verified,
    TransientGraceUntil(i64),
}

#[derive(Clone)]
pub struct AppState {
    pub pool: DbPool,
    pub crypto: Crypto,
    pub delivery: DeliveryEngine,
    pub responder: ResponderEngine,
    pub notifier: NotifierHub,
    pub supervisor: AccountSupervisor,
    pub reconciler: DeliveryReconciler,
    pub session_refresher: Arc<DynamicSessionRefresher>,
    /// 桌面本地版中心认证代理（仅桌面模式下启用，VPS 模式为 None）。
    pub desktop_auth: Option<Arc<RemoteAuthClient>>,
    /// 桌面本地版环境检测与一键安装管理器（仅桌面模式下启用）。
    pub desktop_env: Option<Arc<DesktopEnvManager>>,
    /// 桌面模式远程会话复核缓存（TTL 5 分钟，含断网 45 秒短退避防止阻塞本地 UI）。
    pub remote_auth_cache: Cache<String, RemoteCacheEntry>,
    /// 扫码成功后暂存于服务端内存的一次性登录票据（10 分钟过期）。
    pub qr_tickets: Cache<String, QrTicketEntry>,
    /// 进行中的 Sidecar 扫码 token -> 发起用户与目标账号 ID（Fail-Closed 防劫持）。
    pub qr_session_owners: Cache<String, QrSessionOwner>,
    /// 有界登录 / 注册频率限制器（容量 8192，60 秒自动过期，O(1) 并发原子计数）。
    pub auth_rate_limits: Cache<String, Arc<AtomicU32>>,
    /// 按用户维度的扫码频率限制器（容量 4096，60 秒窗口，防止恶意刷爆 Sidecar Chromium）。
    pub qr_rate_limits: Cache<i64, Arc<AtomicU32>>,
    /// 限制并发 PBKDF2 阻塞计算数量，防止登录风暴占满 Tokio 线程池。
    pub password_hash_sem: Arc<Semaphore>,
    /// 会话/权限失效广播通道（用户被禁用、降权、删除、改密或登出时即时踢出活跃 WS）。
    pub session_revoked_tx: broadcast::Sender<i64>,
    /// 允许的跨域 Origin 列表（供 WS Origin 同源校验使用）。
    pub cors_origins: Vec<String>,
    /// 可选运维自动化 Bearer Token（等价管理员身份；桌面模式禁用）。
    pub admin_token: Option<SecretString>,
    pub cookie_secure: bool,
    pub session_ttl_ms: i64,
    pub started_at_ms: TimestampMs,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pool: DbPool,
        crypto: Crypto,
        delivery: DeliveryEngine,
        responder: ResponderEngine,
        notifier: NotifierHub,
        supervisor: AccountSupervisor,
        reconciler: DeliveryReconciler,
        session_refresher: Arc<dyn SessionRefresher>,
        sidecar_enabled: bool,
        admin_token: Option<SecretString>,
        cookie_secure: bool,
        session_ttl_hours: u64,
    ) -> Self {
        let dynamic = Arc::new(DynamicSessionRefresher::new(
            session_refresher,
            sidecar_enabled,
        ));
        Self::new_with_dynamic_refresher(
            pool,
            crypto,
            delivery,
            responder,
            notifier,
            supervisor,
            reconciler,
            dynamic,
            admin_token,
            cookie_secure,
            session_ttl_hours,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_dynamic_refresher(
        pool: DbPool,
        crypto: Crypto,
        delivery: DeliveryEngine,
        responder: ResponderEngine,
        notifier: NotifierHub,
        supervisor: AccountSupervisor,
        reconciler: DeliveryReconciler,
        session_refresher: Arc<DynamicSessionRefresher>,
        admin_token: Option<SecretString>,
        cookie_secure: bool,
        session_ttl_hours: u64,
    ) -> Self {
        let remote_auth_cache = Cache::builder()
            .max_capacity(256)
            .time_to_live(Duration::from_secs(300))
            .build();
        let qr_tickets = Cache::builder()
            .max_capacity(512)
            .time_to_live(Duration::from_secs(600))
            .build();
        let qr_session_owners = Cache::builder()
            .max_capacity(512)
            .time_to_live(Duration::from_secs(600))
            .build();
        let auth_rate_limits = Cache::builder()
            .max_capacity(8192)
            .time_to_live(Duration::from_secs(60))
            .build();
        let qr_rate_limits = Cache::builder()
            .max_capacity(4096)
            .time_to_live(Duration::from_secs(60))
            .build();
        let (session_revoked_tx, _) = broadcast::channel(256);
        let ttl_hours = session_ttl_hours.clamp(1, 24 * 90) as i64;
        Self {
            pool,
            crypto,
            delivery,
            responder,
            notifier,
            supervisor,
            reconciler,
            session_refresher,
            desktop_auth: None,
            desktop_env: None,
            remote_auth_cache,
            qr_tickets,
            qr_session_owners,
            auth_rate_limits,
            qr_rate_limits,
            password_hash_sem: Arc::new(Semaphore::new(4)),
            session_revoked_tx,
            cors_origins: Vec::new(),
            admin_token,
            cookie_secure,
            session_ttl_ms: ttl_hours * 3_600_000,
            started_at_ms: now_ms(),
        }
    }

    pub fn with_cors_origins(mut self, origins: Vec<String>) -> Self {
        self.cors_origins = origins;
        self
    }

    pub fn with_desktop(
        mut self,
        auth: Arc<RemoteAuthClient>,
        env: Option<Arc<DesktopEnvManager>>,
    ) -> Self {
        self.desktop_auth = Some(auth);
        self.desktop_env = env;
        self.admin_token = None;
        self
    }

    pub fn is_sidecar_enabled(&self) -> bool {
        self.session_refresher.is_enabled()
    }

    pub fn is_desktop_mode(&self) -> bool {
        self.desktop_auth.is_some()
    }

    /// 广播指定用户的会话/权限失效通知（令在线 WS 立即重验并断开）。
    pub fn notify_user_revoked(&self, user_id: i64) {
        let _ = self.session_revoked_tx.send(user_id);
    }
}
