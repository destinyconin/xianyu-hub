//! 应用全局共享状态（注入 Axum Router）。

use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use moka::future::Cache;
use xh_delivery::{DeliveryEngine, DeliveryReconciler};
use xh_domain::crypto::Crypto;
use xh_domain::secret::SecretString;
use xh_domain::time::{now_ms, TimestampMs};
use xh_notifier::NotifierHub;
use xh_protocol::mock::MockProtocolFactory;
use xh_responder::ResponderEngine;
use xh_session_keeper::{RefreshOutcome, SessionRefresher};
use xh_storage::DbPool;
use xh_supervisor::AccountSupervisor;

/// 内存态 Mock 扫码登录会话（用于本地闭环调试，无需安装浏览器 Sidecar）。
#[derive(Debug, Clone)]
pub struct MockQrSession {
    pub account_id: Option<i64>,
    pub state: MockQrState,
    pub expires_at_ms: TimestampMs,
}

#[derive(Debug, Clone)]
pub enum MockQrState {
    Pending,
    Scanned,
    Confirmed(RefreshOutcome),
    Expired,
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
    pub mock_factory: MockProtocolFactory,
    pub session_refresher: Arc<dyn SessionRefresher>,
    pub sidecar_enabled: bool,
    /// 扫码成功后暂存于服务端内存的一次性登录票据（10 分钟过期），
    /// 避免将原始 Cookie 明文回传给浏览器 DOM。
    pub qr_tickets: Cache<String, RefreshOutcome>,
    /// Mock 扫码演示会话表。
    pub mock_qr_sessions: Arc<DashMap<String, MockQrSession>>,
    pub admin_token: Option<SecretString>,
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
        mock_factory: MockProtocolFactory,
        session_refresher: Arc<dyn SessionRefresher>,
        sidecar_enabled: bool,
        admin_token: Option<SecretString>,
    ) -> Self {
        let qr_tickets = Cache::builder()
            .max_capacity(512)
            .time_to_live(Duration::from_secs(600))
            .build();
        Self {
            pool,
            crypto,
            delivery,
            responder,
            notifier,
            supervisor,
            reconciler,
            mock_factory,
            session_refresher,
            sidecar_enabled,
            qr_tickets,
            mock_qr_sessions: Arc::new(DashMap::new()),
            admin_token,
            started_at_ms: now_ms(),
        }
    }
}
