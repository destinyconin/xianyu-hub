use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use xh_delivery::{
    AccountProtocolResolver, DeliveryEngine, DeliveryEngineConfig, DeliveryReconciler,
    DeliveryRepo, ReconcilerConfig, UpsertBindingInput,
};
use xh_domain::account::{AccountStatus, RiskKind};
use xh_domain::alert::{AlertCategory, AlertLevel};
use xh_domain::backoff::BackoffPolicy;
use xh_domain::crypto::{aad, Crypto};
use xh_domain::delivery::{DeliverySourceType, DeliveryStatus};
use xh_domain::ids::{AccountId, OrderId};
use xh_domain::reply::{MatchType, ReplyLayer};
use xh_domain::time::now_ms;
use xh_notifier::{NotifierHub, NotifierHubConfig, RecordingChannel};
use xh_protocol::mock::{sample_order, MockOp, MockProtocolFactory};
use xh_protocol::{ChatTarget, ProtocolError};
use xh_responder::{CreateRuleInput, ResponderConfig, ResponderEngine, ResponderRepo};
use xh_storage::{DatabaseConfig, DbPool};
use xh_supervisor::{AccountRepo, AccountSupervisor, SupervisorConfig};

struct Harness {
    _dir: TempDir,
    pool: DbPool,
    crypto: Crypto,
    factory: MockProtocolFactory,
    alerts: RecordingChannel,
    delivery: DeliveryEngine,
    responder: ResponderEngine,
    supervisor: AccountSupervisor,
}

impl Harness {
    async fn new(max_consecutive_errors: u32) -> Self {
        let dir = TempDir::new().unwrap();
        let pool = DbPool::connect(&DatabaseConfig::sqlite_file(&dir.path().join("sup.db")))
            .await
            .unwrap();
        let crypto = Crypto::from_master_key(&[11u8; 32]);
        let factory = MockProtocolFactory::new();
        let alerts = RecordingChannel::new();
        let notifier = NotifierHub::new(
            vec![Arc::new(alerts.clone())],
            NotifierHubConfig {
                dedup_window_ms: 0,
                timeout_ms: 2_000,
            },
        )
        .with_db(pool.clone());

        let delivery = DeliveryEngine::new(
            DeliveryRepo::new(pool.clone(), crypto.clone()),
            DeliveryEngineConfig::default(),
        )
        .with_alert_sink(Arc::new(notifier.clone()));

        let responder = ResponderEngine::new(
            ResponderRepo::new(pool.clone()),
            ResponderConfig::default(),
        )
        .with_delivery(delivery.clone());

        let sup_cfg = SupervisorConfig {
            max_consecutive_errors,
            reconnect_backoff: BackoffPolicy {
                base_ms: 15,
                max_ms: 40,
                factor: 2.0,
                jitter: false,
                max_attempts: None,
            },
            command_channel_size: 32,
            shutdown_grace_ms: 5_000,
        };

        let supervisor = AccountSupervisor::new(
            sup_cfg,
            Arc::new(factory.clone()),
            AccountRepo::new(pool.clone(), crypto.clone()),
            delivery.clone(),
            responder.clone(),
            notifier,
        );

        Self {
            _dir: dir,
            pool,
            crypto,
            factory,
            alerts,
            delivery,
            responder,
            supervisor,
        }
    }

    async fn insert_account(
        &self,
        name: &str,
        proxy_url: Option<&str>,
        reply_delay_ms: (i64, i64),
        delivery_delay_ms: (i64, i64),
        rate_limit_per_min: i64,
    ) -> AccountId {
        let ts = now_ms();
        let cookie_enc = self
            .crypto
            .encrypt_str("cookie2=test; unb=100", aad::ACCOUNT_COOKIE)
            .unwrap();
        let proxy_enc = proxy_url
            .map(|u| self.crypto.encrypt_str(u, aad::ACCOUNT_PROXY_URL).unwrap());
        let proxy_kind = match proxy_url {
            Some(u) if u.starts_with("socks5") => "socks5",
            Some(u) if u.starts_with("http") => "http",
            _ => "direct",
        };
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO accounts \
             (name, protocol_kind, cookie_enc, proxy_kind, proxy_url_enc, enabled, \
              auto_reply_enabled, auto_delivery_enabled, reply_delay_min_ms, reply_delay_max_ms, \
              delivery_delay_min_ms, delivery_delay_max_ms, rate_limit_per_min, created_at, updated_at) \
             VALUES (?, 'mock', ?, ?, ?, TRUE, TRUE, TRUE, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(name)
        .bind(&cookie_enc)
        .bind(proxy_kind)
        .bind(&proxy_enc)
        .bind(reply_delay_ms.0)
        .bind(reply_delay_ms.1)
        .bind(delivery_delay_ms.0)
        .bind(delivery_delay_ms.1)
        .bind(rate_limit_per_min)
        .bind(ts)
        .bind(ts)
        .fetch_one(self.pool.as_sqlite().unwrap())
        .await
        .unwrap();
        AccountId(id)
    }

    async fn wait_status(&self, account_id: AccountId, expected: AccountStatus) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if self
                .supervisor
                .snapshot(account_id)
                .is_some_and(|s| s.status == expected)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "timed out waiting for account {account_id} to reach {expected:?}, got {:?}",
            self.supervisor.snapshot(account_id)
        );
    }
}

/// 验证多账号隔离与风控熔断：
/// 账号 1 触发滑块风控 -> 立即断连 WS、置为 RiskPaused、持久化数据库并告警（含账号名/原因/建议动作）；
/// 账号 2 完全不受影响，继续在线自动回复与自动发卡；人工恢复后账号 1 正常重新上线。
#[tokio::test]
async fn multi_account_isolation_and_risk_circuit_breaker() {
    let h = Harness::new(5).await;
    let acc1 = h
        .insert_account("主店A", Some("socks5://user:pass@10.0.0.1:1080"), (0, 0), (0, 0), 60)
        .await;
    let acc2 = h
        .insert_account("分店B", None, (0, 0), (0, 0), 60)
        .await;

    // 给分店 B 配一条自动回复规则与卡密绑定
    h.responder
        .repo()
        .create_rule(
            &CreateRuleInput {
                account_id: Some(acc2.0),
                item_id: None,
                layer: ReplyLayer::Keyword,
                match_type: MatchType::Contains,
                pattern: "在吗".into(),
                reply_content: "分店B随时为您服务".into(),
                reply_image_url: None,
                priority: 10,
                enabled: true,
            },
            now_ms(),
        )
        .await
        .unwrap();
    let grp = h.delivery.create_card_group("b-pool", None, 1).await.unwrap();
    h.delivery
        .import_cards(grp.id, &["SHOPB-KEY-1".into()], None)
        .await
        .unwrap();
    h.delivery
        .upsert_binding(&UpsertBindingInput {
            account_id: acc2.0,
            item_id: "item-b".into(),
            sku_key: String::new(),
            source_type: DeliverySourceType::CardPool,
            card_group_id: Some(grp.id),
            keys_per_unit: 1,
            fixed_content: None,
            fixed_image_url: None,
            external_api_url: None,
            external_api_secret: None,
            external_timeout_ms: None,
            message_template: "发货：{card_keys}".into(),
            enabled: true,
        })
        .await
        .unwrap();

    let started = h.supervisor.load_and_start_all().await.unwrap();
    assert_eq!(started, 2);
    h.wait_status(acc1, AccountStatus::Online).await;
    h.wait_status(acc2, AccountStatus::Online).await;

    // 校验快照中代理凭据已脱敏
    let snap1 = h.supervisor.snapshot(acc1).unwrap();
    assert!(!snap1.proxy.contains("pass"), "{}", snap1.proxy);
    assert!(snap1.proxy.contains("socks5://user:***@10.0.0.1:1080"), "{}", snap1.proxy);

    let mock1 = h.factory.existing(acc1).unwrap();
    let mock2 = h.factory.existing(acc2).unwrap();

    // 1. 账号 1 触发滑块验证风控
    assert!(mock1.inject_risk(RiskKind::SliderCaptcha, "RGV587_ERROR"));
    h.wait_status(acc1, AccountStatus::RiskPaused).await;

    // 断言：立即断连、不自动重连、数据库持久化、告警含账号名与建议处理动作
    assert!(!mock1.is_connected(), "WS must be disconnected immediately on RiskPaused");
    let connects_after_risk = mock1.connect_count();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        mock1.connect_count(),
        connects_after_risk,
        "RiskPaused account must NEVER auto-reconnect"
    );

    let db_status: String =
        sqlx::query_scalar("SELECT status FROM accounts WHERE id = ?")
            .bind(acc1.0)
            .fetch_one(h.pool.as_sqlite().unwrap())
            .await
            .unwrap();
    assert_eq!(db_status, "risk_paused");

    let risk_alerts: Vec<_> = h
        .alerts
        .messages()
        .into_iter()
        .filter(|a| a.category == AlertCategory::Risk && a.level == AlertLevel::Critical)
        .collect();
    assert_eq!(risk_alerts.len(), 1);
    assert!(risk_alerts[0].title.contains("主店A"));
    assert!(risk_alerts[0].content.contains("滑块验证"));
    assert!(risk_alerts[0].content.contains("建议处理动作"));

    // AccountProtocolResolver 仅暴露在线账号（排除 RiskPaused 的账号 1）
    let active = h.supervisor.active_accounts().await;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].0, acc2);

    // 2. 分店 B 完全隔离不受影响：自动回复 + 自动发货均正常执行
    assert!(mock2.is_connected());
    assert!(mock2.inject_buyer_text("s-b1", "b1", None, "请问在吗"));
    assert_eq!(mock2.simulate_payment(sample_order("ORD-B-1", "b2", "item-b", 1), 1), 1);

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !mock2.sent_texts_to("s-b1").is_empty() && !mock2.shipments().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mock2.sent_texts_to("s-b1"), vec!["分店B随时为您服务".to_owned()]);
    assert_eq!(mock2.sent_texts_to("s-b2"), vec!["发货：SHOPB-KEY-1".to_owned()]);
    assert_eq!(mock2.shipments(), vec![OrderId::new("ORD-B-1")]);

    // 3. 人工处理完滑块后，点击恢复 -> 账号 1 重新上线
    h.supervisor.start_account(acc1).await.unwrap();
    h.wait_status(acc1, AccountStatus::Online).await;
    assert!(mock1.is_connected());

    h.supervisor.shutdown_all().await;
}

/// 连续非致命建连/接口报错达到阈值 -> 自动触发风控熔断（RiskKind::ConsecutiveErrors）。
#[tokio::test]
async fn consecutive_errors_trip_circuit_breaker() {
    let h = Harness::new(3).await;
    let acc = h.insert_account("故障号", None, (0, 0), (0, 0), 30).await;
    let mock = h.factory.client(acc);
    mock.fail_times(MockOp::ConnectWs, ProtocolError::Network("ECONNRESET".into()), 3);

    h.supervisor.load_and_start_all().await.unwrap();
    h.wait_status(acc, AccountStatus::RiskPaused).await;

    let snap = h.supervisor.snapshot(acc).unwrap();
    assert_eq!(snap.consecutive_errors, 3);
    assert!(h
        .alerts
        .messages()
        .iter()
        .any(|a| a.category == AlertCategory::Risk && a.title.contains("接口连续报错")));

    h.supervisor.shutdown_all().await;
}

/// 端到端链路验证：拟人化回复延时、后台人工代发触发接管冷却、优雅停机等待在途发货完成、以及 Reconciler 协同。
#[tokio::test]
async fn end_to_end_delay_manual_takeover_reconciler_and_graceful_shutdown() {
    let h = Harness::new(5).await;
    let acc = h
        .insert_account("旗舰店", None, (30, 50), (40, 60), 120)
        .await;

    h.responder
        .repo()
        .create_rule(
            &CreateRuleInput {
                account_id: Some(acc.0),
                item_id: None,
                layer: ReplyLayer::Keyword,
                match_type: MatchType::Contains,
                pattern: "发货".into(),
                reply_content: "拍下自动发卡哦".into(),
                reply_image_url: None,
                priority: 1,
                enabled: true,
            },
            now_ms(),
        )
        .await
        .unwrap();

    let grp = h.delivery.create_card_group("flagship", None, 1).await.unwrap();
    h.delivery
        .import_cards(grp.id, &["FLG-1".into(), "FLG-2".into()], None)
        .await
        .unwrap();
    h.delivery
        .upsert_binding(&UpsertBindingInput {
            account_id: acc.0,
            item_id: "item-f".into(),
            sku_key: String::new(),
            source_type: DeliverySourceType::CardPool,
            card_group_id: Some(grp.id),
            keys_per_unit: 1,
            fixed_content: None,
            fixed_image_url: None,
            external_api_url: None,
            external_api_secret: None,
            external_timeout_ms: None,
            message_template: "{card_keys}".into(),
            enabled: true,
        })
        .await
        .unwrap();

    h.supervisor.load_and_start_all().await.unwrap();
    h.wait_status(acc, AccountStatus::Online).await;
    let mock = h.factory.existing(acc).unwrap();

    // 1. 验证拟人化回复延时（>= 30ms）
    let t0 = Instant::now();
    assert!(mock.inject_buyer_text("s1", "b1", None, "请问多久发货"));
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && mock.sent_texts_to("s1").is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(t0.elapsed() >= Duration::from_millis(25), "humanized reply delay must take effect");
    assert_eq!(mock.sent_texts_to("s1"), vec!["拍下自动发卡哦".to_owned()]);

    // 2. 后台调用 send_manual_message -> 同步激活人工接管冷却，买家再问不再自动回复
    h.supervisor
        .send_manual_message(acc, ChatTarget::new("s1", "b1"), "老板亲自来回复你".into())
        .await
        .unwrap();
    assert!(mock.inject_buyer_text("s1", "b1", None, "多久发货？"));
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        mock.sent_texts_to("s1"),
        vec!["拍下自动发卡哦".to_owned(), "老板亲自来回复你".to_owned()],
        "auto-reply must stay silent during manual takeover cooldown"
    );

    // 3. Reconciler 直接以 AccountSupervisor 作为 AccountProtocolResolver 补漏订单
    mock.upsert_order(sample_order("ORD-POLL", "b-poll", "item-f", 1));
    let reconciler = DeliveryReconciler::new(
        h.delivery.clone(),
        Arc::new(h.supervisor.clone()),
        ReconcilerConfig::default(),
    );
    let rep = reconciler.run_once().await.unwrap();
    assert_eq!(rep.discovered_pending_orders, 1);
    assert_eq!(rep.completed, 1);

    // 4. 在途发货 + 立即优雅停机：shutdown_all 必须等待在途发货完整落库后再退出
    mock.set_latency(Duration::from_millis(40));
    assert_eq!(mock.simulate_payment(sample_order("ORD-SHUTDOWN", "b-sd", "item-f", 1), 1), 1);
    // 短暂让 Actor 收到事件并进入 delivery_tracker
    tokio::time::sleep(Duration::from_millis(15)).await;
    h.supervisor.shutdown_all().await;

    let rec = h
        .delivery
        .repo()
        .get_record_by_order("ORD-SHUTDOWN")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        rec.status,
        DeliveryStatus::Completed,
        "graceful shutdown must wait for in-flight delivery to finish"
    );
    assert!(!mock.is_connected());
    let db_status: String =
        sqlx::query_scalar("SELECT status FROM accounts WHERE id = ?")
            .bind(acc.0)
            .fetch_one(h.pool.as_sqlite().unwrap())
            .await
            .unwrap();
    assert_eq!(db_status, "offline");
}
