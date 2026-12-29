use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use xh_delivery::{
    AccountProtocolResolver, DeliveryEngine, DeliveryEngineConfig, DeliveryOutcome,
    DeliveryReconciler, DeliveryRepo, ExternalCardClient, ReconcilerConfig, RecordingAlertSink,
    UpsertBindingInput,
};
use xh_domain::alert::{AlertCategory, AlertLevel};
use xh_domain::backoff::BackoffPolicy;
use xh_domain::crypto::Crypto;
use xh_domain::delivery::{DeliverySourceType, DeliveryStatus};
use xh_domain::ids::{AccountId, BuyerId, OrderId, SessionId};
use xh_domain::time::{Clock, ManualClock};
use xh_protocol::mock::{sample_order, MockOp, MockXianyuClient};
use xh_protocol::{OrderPaidEvent, ProtocolError, XianyuProtocol};
use xh_storage::{DatabaseConfig, DbPool};

struct TestEnv {
    _dir: TempDir,
    pool: DbPool,
    engine: DeliveryEngine,
    alerts: RecordingAlertSink,
    clock: Arc<ManualClock>,
    account_id: AccountId,
}

struct MapResolver {
    accounts: HashMap<AccountId, Arc<dyn XianyuProtocol>>,
}

impl MapResolver {
    fn single(account_id: AccountId, proto: Arc<dyn XianyuProtocol>) -> Arc<Self> {
        let mut accounts = HashMap::new();
        accounts.insert(account_id, proto);
        Arc::new(Self { accounts })
    }
}

#[async_trait]
impl AccountProtocolResolver for MapResolver {
    async fn active_accounts(&self) -> Vec<(AccountId, Arc<dyn XianyuProtocol>)> {
        self.accounts
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    async fn get_protocol(&self, account_id: AccountId) -> Option<Arc<dyn XianyuProtocol>> {
        self.accounts.get(&account_id).cloned()
    }
}

impl TestEnv {
    async fn new(max_retries: i64) -> Self {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("delivery_test.db");
        let mut db_cfg = DatabaseConfig::sqlite_file(&db_path);
        db_cfg.max_connections = 8;
        db_cfg.busy_timeout_ms = 15_000;
        let pool = DbPool::connect(&db_cfg).await.unwrap();

        let crypto = Crypto::from_master_key(&[9u8; 32]);
        let repo = DeliveryRepo::new(pool.clone(), crypto);
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let alerts = RecordingAlertSink::new();

        let cfg = DeliveryEngineConfig {
            lease_ttl_ms: 30_000,
            default_max_retries: max_retries,
            retry_backoff: BackoffPolicy {
                base_ms: 1_000,
                max_ms: 10_000,
                factor: 2.0,
                jitter: false,
                max_attempts: None,
            },
            low_stock_alert_cooldown_ms: 60_000,
            allow_private_external_api: true,
            ..Default::default()
        };

        let engine = DeliveryEngine::new(repo, cfg)
            .with_clock(clock.clone())
            .with_alert_sink(Arc::new(alerts.clone()));

        let ts = clock.now_ms();
        let sqlite = pool.as_sqlite().unwrap();
        let acc_id: i64 = sqlx::query_scalar(
            "INSERT INTO accounts (name, protocol_kind, auto_delivery_enabled, created_at, updated_at) \
             VALUES ('test-shop', 'mock', TRUE, ?, ?) RETURNING id",
        )
        .bind(ts)
        .bind(ts)
        .fetch_one(sqlite)
        .await
        .unwrap();

        Self {
            _dir: dir,
            pool,
            engine,
            alerts,
            clock,
            account_id: AccountId(acc_id),
        }
    }

    async fn seed_item(
        &self,
        item_id: &str,
        title: &str,
        require_confirmation: bool,
        confirmation_prompt: Option<&str>,
        confirmation_keywords: &[&str],
    ) {
        let ts = self.clock.now_ms();
        let kw_json = serde_json::to_string(confirmation_keywords).unwrap();
        sqlx::query(
            "INSERT INTO items \
             (account_id, item_id, title, auto_delivery_enabled, require_confirmation, \
              confirmation_prompt, confirmation_keywords, created_at, updated_at) \
             VALUES (?, ?, ?, TRUE, ?, ?, ?, ?, ?)",
        )
        .bind(self.account_id.0)
        .bind(item_id)
        .bind(title)
        .bind(require_confirmation)
        .bind(confirmation_prompt)
        .bind(kw_json)
        .bind(ts)
        .bind(ts)
        .execute(self.pool.as_sqlite().unwrap())
        .await
        .unwrap();
    }

    async fn seed_card_pool(
        &self,
        group_name: &str,
        low_stock_threshold: i64,
        keys: &[&str],
    ) -> i64 {
        let group = self
            .engine
            .create_card_group(group_name, None, low_stock_threshold)
            .await
            .unwrap();
        let lines: Vec<String> = keys.iter().map(|s| (*s).to_owned()).collect();
        self.engine
            .import_cards(group.id, &lines, Some("batch-init"))
            .await
            .unwrap();
        group.id
    }

    async fn bind_card_pool(
        &self,
        item_id: &str,
        sku_key: &str,
        group_id: i64,
        keys_per_unit: i64,
        template: &str,
    ) {
        self.engine
            .upsert_binding(&UpsertBindingInput {
                account_id: self.account_id.0,
                item_id: item_id.to_owned(),
                sku_key: sku_key.to_owned(),
                source_type: DeliverySourceType::CardPool,
                card_group_id: Some(group_id),
                keys_per_unit,
                fixed_content: None,
                fixed_image_url: None,
                external_api_url: None,
                external_api_secret: None,
                external_timeout_ms: None,
                message_template: template.to_owned(),
                enabled: true,
            })
            .await
            .unwrap();
    }
}

fn paid_event(order_id: &str, buyer_id: &str, item_id: &str) -> OrderPaidEvent {
    OrderPaidEvent {
        order_id: OrderId::new(order_id),
        buyer_id: Some(BuyerId::new(buyer_id)),
        session_id: Some(SessionId::new(format!("s-{buyer_id}"))),
        item_id: Some(item_id.into()),
        paid_at_ms: None,
    }
}

/// Phase 2 核心并发压测：
/// 模拟同一 order_id 在 10 毫秒内被 20 个并发任务同时触发付款事件，
/// 断言最终只扣减 1 张卡密、只发送 1 次消息、只确认 1 次发货、且数据库无脏状态、无明文卡密泄露到聊天表。
#[tokio::test]
async fn concurrent_20_duplicate_order_paid_events_deliver_exactly_once() {
    let env = TestEnv::new(5).await;
    let group_id = env
        .seed_card_pool(
            "vip-pool",
            2,
            &["VIP-KEY-001", "VIP-KEY-002", "VIP-KEY-003", "VIP-KEY-004", "VIP-KEY-005"],
        )
        .await;
    env.seed_item("item-vip", "VIP月卡", false, None, &[]).await;
    env.bind_card_pool(
        "item-vip",
        "",
        group_id,
        1,
        "感谢购买{item_title}，您的卡密：\n{card_keys}",
    )
    .await;

    let mock = Arc::new(MockXianyuClient::new(env.account_id));
    // 加入 5ms 人为延迟放大并发竞争窗口
    mock.set_latency(Duration::from_millis(5));
    let mut order = sample_order("ORD-CONCURRENT-1", "buyer-1", "item-vip", 1);
    order.item_title = Some("VIP月卡".into());
    mock.upsert_order(order);

    let barrier = Arc::new(Barrier::new(20));
    let mut handles = Vec::with_capacity(20);
    let start = Instant::now();

    for _ in 0..20 {
        let eng = env.engine.clone();
        let proto = mock.clone();
        let bar = barrier.clone();
        let acc = env.account_id;
        handles.push(tokio::spawn(async move {
            bar.wait().await;
            let ev = paid_event("ORD-CONCURRENT-1", "buyer-1", "item-vip");
            eng.handle_order_paid(acc, proto.as_ref(), &ev).await
        }));
    }

    let mut completed = 0usize;
    let mut skipped = 0usize;
    for h in handles {
        match h.await.unwrap().unwrap() {
            DeliveryOutcome::Completed { key_count, .. } => {
                assert_eq!(key_count, 1);
                completed += 1;
            }
            DeliveryOutcome::SkippedDuplicate { .. } => skipped += 1,
            other => panic!("unexpected outcome under 20-way race: {other:?}"),
        }
    }
    let elapsed = start.elapsed();

    assert_eq!(completed, 1, "exactly 1 task must complete delivery (elapsed={elapsed:?})");
    assert_eq!(skipped, 19, "other 19 concurrent tasks must be deduplicated");

    // 断言外部协议侧：只发 1 次消息、只确认 1 次发货、且消息内含精准卡密
    let sent = mock.sent_messages();
    assert_eq!(sent.len(), 1, "buyer must receive exactly 1 message");
    assert_eq!(mock.shipments().len(), 1, "platform shipment must confirm exactly once");
    assert_eq!(
        mock.sent_texts_to("s-buyer-1"),
        vec!["感谢购买VIP月卡，您的卡密：\nVIP-KEY-001".to_owned()]
    );

    // 断言数据库状态干净无脏数据
    let stock = env.engine.stock_summary(group_id).await.unwrap();
    assert_eq!(stock.available, 4);
    assert_eq!(stock.allocated, 0);
    assert_eq!(stock.delivered, 1);
    assert_eq!(stock.voided, 0);

    let rec = env
        .engine
        .repo()
        .get_record_by_order("ORD-CONCURRENT-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.status, DeliveryStatus::Completed);
    assert_eq!(rec.key_count, 1);
    assert!(rec.lock_owner.is_none(), "lease must be released on completion");
    assert!(rec.completed_at.is_some());

    // 断言聊天表仅存脱敏占位，无卡密明文泄露
    let chat_rows: Vec<String> = sqlx::query_scalar(
        "SELECT content FROM chat_messages WHERE account_id = ? AND reply_source = 'delivery'",
    )
    .bind(env.account_id.0)
    .fetch_all(env.pool.as_sqlite().unwrap())
    .await
    .unwrap();
    assert_eq!(chat_rows.len(), 1);
    assert!(!chat_rows[0].contains("VIP-KEY-001"), "plaintext card must never be stored in chat_messages");
}

/// 20 个不同订单同时抢 5 张卡密：只能成功 5 单且 5 张卡密互不重复，其余 15 单报库存不足并触发告警。
#[tokio::test]
async fn concurrent_20_distinct_orders_competing_for_5_cards_never_double_allocate() {
    let env = TestEnv::new(3).await;
    let group_id = env
        .seed_card_pool("scarce", 2, &["K1", "K2", "K3", "K4", "K5"])
        .await;
    env.bind_card_pool("item-s", "", group_id, 1, "{card_keys}").await;

    let mock = Arc::new(MockXianyuClient::new(env.account_id));
    for i in 0..20 {
        mock.upsert_order(sample_order(
            &format!("ORD-RACE-{i}"),
            &format!("buyer-{i}"),
            "item-s",
            1,
        ));
    }

    let barrier = Arc::new(Barrier::new(20));
    let mut handles = Vec::new();
    for i in 0..20 {
        let eng = env.engine.clone();
        let proto = mock.clone();
        let bar = barrier.clone();
        let acc = env.account_id;
        handles.push(tokio::spawn(async move {
            bar.wait().await;
            let ev = paid_event(&format!("ORD-RACE-{i}"), &format!("buyer-{i}"), "item-s");
            eng.handle_order_paid(acc, proto.as_ref(), &ev).await
        }));
    }

    let mut ok = 0usize;
    let mut retry = 0usize;
    for h in handles {
        match h.await.unwrap().unwrap() {
            DeliveryOutcome::Completed { .. } => ok += 1,
            DeliveryOutcome::ScheduledRetry { .. } => retry += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    assert_eq!(ok, 5);
    assert_eq!(retry, 15);

    let stock = env.engine.stock_summary(group_id).await.unwrap();
    assert_eq!(stock.available, 0);
    assert_eq!(stock.delivered, 5);

    // 确认发出的 5 张卡密两两互不相同
    let sent_texts: HashSet<String> = mock
        .sent_messages()
        .into_iter()
        .map(|m| match m.content {
            xh_protocol::mock::SentContent::Text(t) => t,
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(sent_texts.len(), 5, "every winning order must get a unique card");

    assert!(env
        .alerts
        .alerts()
        .iter()
        .any(|a| a.category == AlertCategory::LowStock && a.level == AlertLevel::Critical));
}

/// 一单多码（quantity * keys_per_unit）库存不足时整体回滚不部分扣卡；补货去重后重试成功。
#[tokio::test]
async fn multi_quantity_atomic_rollback_and_dedup_import_then_retry() {
    let env = TestEnv::new(5).await;
    let group_id = env
        .seed_card_pool("multi-pool", 1, &["M1", "M2", "M3"])
        .await;
    env.bind_card_pool("item-m", "", group_id, 2, "{card_keys}").await;

    let mock = Arc::new(MockXianyuClient::new(env.account_id));
    // 买 2 份 * 每份 2 码 = 需 4 码，但当前仅 3 码
    mock.upsert_order(sample_order("ORD-MULTI", "b1", "item-m", 2));

    let out = env
        .engine
        .handle_order_paid(env.account_id, mock.as_ref(), &paid_event("ORD-MULTI", "b1", "item-m"))
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::ScheduledRetry { .. }));

    // 关键断言：0 部分扣减，全部 3 张保持 available
    let stock = env.engine.stock_summary(group_id).await.unwrap();
    assert_eq!(stock.available, 3);
    assert_eq!(stock.allocated, 0);

    // 批量导入（含空行、库内重复 M2、批内重复 M4、以及新增 M4/M5）
    let summary = env
        .engine
        .import_cards(
            group_id,
            &[
                "   ".into(),
                "M2".into(),
                " M4 ".into(),
                "M4".into(),
                "M5".into(),
            ],
            Some("restock-1"),
        )
        .await
        .unwrap();
    assert_eq!(summary.total_lines, 5);
    assert_eq!(summary.empty_skipped, 1);
    assert_eq!(summary.duplicates, 2);
    assert_eq!(summary.imported, 2);

    // 推进时钟触发补偿重发
    env.clock.advance_ms(10_000);
    let reconciler = DeliveryReconciler::new(
        env.engine.clone(),
        MapResolver::single(env.account_id, mock.clone()),
        ReconcilerConfig::default(),
    );
    let rep = reconciler.run_once().await.unwrap();
    assert_eq!(rep.completed, 1);

    let stock_after = env.engine.stock_summary(group_id).await.unwrap();
    assert_eq!(stock_after.available, 1);
    assert_eq!(stock_after.delivered, 4);
    assert_eq!(mock.sent_texts_to("s-b1"), vec!["M1\nM2\nM3\nM4".to_owned()]);
}

/// 发消息失败绝不重分配新卡密，补偿任务重发已绑定的同一张卡密。
#[tokio::test]
async fn send_failure_never_reallocates_and_reconciler_resends_same_card() {
    let env = TestEnv::new(5).await;
    let group_id = env
        .seed_card_pool("retry-pool", 1, &["CARD-FIRST", "CARD-SECOND"])
        .await;
    env.bind_card_pool("item-r", "", group_id, 1, "{card_keys}").await;

    let mock = Arc::new(MockXianyuClient::new(env.account_id));
    mock.upsert_order(sample_order("ORD-RETRY", "b1", "item-r", 1));
    mock.fail_times(MockOp::SendText, ProtocolError::Network("reset".into()), 2);

    let out1 = env
        .engine
        .handle_order_paid(env.account_id, mock.as_ref(), &paid_event("ORD-RETRY", "b1", "item-r"))
        .await
        .unwrap();
    assert!(matches!(out1, DeliveryOutcome::ScheduledRetry { retry_count: 1, .. }));

    // 已锁定 1 张，绝不消耗第 2 张
    let s1 = env.engine.stock_summary(group_id).await.unwrap();
    assert_eq!(s1.allocated, 1);
    assert_eq!(s1.available, 1);

    let reconciler = DeliveryReconciler::new(
        env.engine.clone(),
        MapResolver::single(env.account_id, mock.clone()),
        ReconcilerConfig::default(),
    );

    // 第 2 次尝试依然失败，卡密仍只锁 1 张
    env.clock.advance_ms(5_000);
    let rep2 = reconciler.run_once().await.unwrap();
    assert_eq!(rep2.failed, 1);
    let s2 = env.engine.stock_summary(group_id).await.unwrap();
    assert_eq!(s2.allocated, 1);
    assert_eq!(s2.available, 1);

    // 第 3 次尝试成功：买家收到的是最初绑定的 CARD-FIRST，CARD-SECOND 毫发无损
    env.clock.advance_ms(10_000);
    let rep3 = reconciler.run_once().await.unwrap();
    assert_eq!(rep3.completed, 1);

    let s3 = env.engine.stock_summary(group_id).await.unwrap();
    assert_eq!(s3.delivered, 1);
    assert_eq!(s3.available, 1);
    assert_eq!(mock.sent_texts_to("s-b1"), vec!["CARD-FIRST".to_owned()]);
}

/// 发消息成功后若「确认发货」失败，重试阶段直接跳过发消息，只补调确认发货。
#[tokio::test]
async fn shipment_confirm_failure_never_resends_message() {
    let env = TestEnv::new(5).await;
    let group_id = env.seed_card_pool("ship-pool", 1, &["ONLY-KEY"]).await;
    env.bind_card_pool("item-ship", "", group_id, 1, "{card_keys}").await;

    let mock = Arc::new(MockXianyuClient::new(env.account_id));
    mock.upsert_order(sample_order("ORD-SHIP", "b1", "item-ship", 1));
    mock.fail_next(MockOp::ConfirmShipment, ProtocolError::Timeout("slow".into()));

    let out = env
        .engine
        .handle_order_paid(env.account_id, mock.as_ref(), &paid_event("ORD-SHIP", "b1", "item-ship"))
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::ScheduledRetry { .. }));
    assert_eq!(mock.sent_messages().len(), 1);
    assert!(mock.shipments().is_empty());

    let reconciler = DeliveryReconciler::new(
        env.engine.clone(),
        MapResolver::single(env.account_id, mock.clone()),
        ReconcilerConfig::default(),
    );
    env.clock.advance_ms(5_000);
    let rep = reconciler.run_once().await.unwrap();
    assert_eq!(rep.completed, 1);

    // 关键断言：买家总计仍只收到 1 条消息，且发货已确认
    assert_eq!(mock.sent_messages().len(), 1);
    assert_eq!(mock.shipments().len(), 1);
}

/// 超过最大重试次数转 ManualInterventionRequired 并告警；后台点击手动补发重发同一张卡密。
#[tokio::test]
async fn exhausted_retries_escalate_and_manual_retry_completes() {
    let env = TestEnv::new(2).await;
    let group_id = env.seed_card_pool("esc-pool", 0, &["ESC-1", "ESC-2"]).await;
    env.bind_card_pool("item-esc", "", group_id, 1, "{card_keys}").await;

    let mock = Arc::new(MockXianyuClient::new(env.account_id));
    mock.upsert_order(sample_order("ORD-ESC", "b1", "item-esc", 1));
    mock.fail_times(MockOp::SendText, ProtocolError::Network("down".into()), 2);

    env.engine
        .handle_order_paid(env.account_id, mock.as_ref(), &paid_event("ORD-ESC", "b1", "item-esc"))
        .await
        .unwrap();

    let reconciler = DeliveryReconciler::new(
        env.engine.clone(),
        MapResolver::single(env.account_id, mock.clone()),
        ReconcilerConfig::default(),
    );
    env.clock.advance_ms(5_000);
    let rep = reconciler.run_once().await.unwrap();
    assert_eq!(rep.escalated, 1);

    let rec = env.engine.repo().get_record_by_order("ORD-ESC").await.unwrap().unwrap();
    assert_eq!(rec.status, DeliveryStatus::ManualInterventionRequired);
    assert!(env
        .alerts
        .alerts()
        .iter()
        .any(|a| a.category == AlertCategory::ManualIntervention && a.level == AlertLevel::Critical));

    // 手动补发：发送同一张 ESC-1，不碰 ESC-2
    let manual_out = env
        .engine
        .manual_retry(&OrderId::new("ORD-ESC"), mock.as_ref(), true)
        .await
        .unwrap();
    assert!(matches!(manual_out, DeliveryOutcome::Completed { key_count: 1, .. }));
    assert_eq!(mock.sent_texts_to("s-b1"), vec!["ESC-1".to_owned()]);
    assert_eq!(env.engine.stock_summary(group_id).await.unwrap().available, 1);
}

/// 发货确认语句防刷：付款后停留在 AwaitingConfirmation（0 扣卡），并发回复确认词后仅发货 1 次。
#[tokio::test]
async fn confirmation_keyword_flow_and_concurrent_confirmation_dedup() {
    let env = TestEnv::new(5).await;
    let group_id = env.seed_card_pool("cfm-pool", 1, &["CFM-1", "CFM-2"]).await;
    env.seed_item(
        "item-cfm",
        "防刷卡密",
        true,
        Some("请回复【确认收货】提取卡密"),
        &["确认收货", "已确认"],
    )
    .await;
    env.bind_card_pool("item-cfm", "", group_id, 1, "卡密：{card_keys}").await;

    let mock = Arc::new(MockXianyuClient::new(env.account_id));
    mock.set_latency(Duration::from_millis(5));
    mock.upsert_order(sample_order("ORD-CFM", "b1", "item-cfm", 1));

    let out = env
        .engine
        .handle_order_paid(env.account_id, mock.as_ref(), &paid_event("ORD-CFM", "b1", "item-cfm"))
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::AwaitingConfirmation { .. }));
    assert_eq!(mock.sent_texts_to("s-b1"), vec!["请回复【确认收货】提取卡密".to_owned()]);
    assert_eq!(env.engine.stock_summary(group_id).await.unwrap().available, 2);

    // 买家发无关消息，不触发发货
    let ignored = env
        .engine
        .handle_confirmation_reply(
            env.account_id,
            mock.as_ref(),
            &BuyerId::new("b1"),
            &SessionId::new("s-b1"),
            "在吗请问怎么用",
        )
        .await
        .unwrap();
    assert!(ignored.is_empty());
    assert_eq!(env.engine.stock_summary(group_id).await.unwrap().available, 2);

    // 模拟买家 10 次并发狂发确认词：仅 1 次成功扣卡发货
    let barrier = Arc::new(Barrier::new(10));
    let mut handles = Vec::new();
    for _ in 0..10 {
        let eng = env.engine.clone();
        let proto = mock.clone();
        let bar = barrier.clone();
        let acc = env.account_id;
        handles.push(tokio::spawn(async move {
            bar.wait().await;
            eng.handle_confirmation_reply(
                acc,
                proto.as_ref(),
                &BuyerId::new("b1"),
                &SessionId::new("s-b1"),
                "我已确认，快发货",
            )
            .await
        }));
    }

    let mut delivered = 0usize;
    for h in handles {
        for o in h.await.unwrap().unwrap() {
            if matches!(o, DeliveryOutcome::Completed { .. }) {
                delivered += 1;
            }
        }
    }
    assert_eq!(delivered, 1);
    assert_eq!(env.engine.stock_summary(group_id).await.unwrap().delivered, 1);
    assert_eq!(env.engine.stock_summary(group_id).await.unwrap().available, 1);
    assert_eq!(
        mock.sent_texts_to("s-b1"),
        vec![
            "请回复【确认收货】提取卡密".to_owned(),
            "卡密：CFM-1".to_owned()
        ]
    );
}

/// 固定内容复用 + 精确 SKU 与空 SKU 兜底绑定。
#[tokio::test]
async fn fixed_content_and_sku_exact_vs_fallback() {
    let env = TestEnv::new(5).await;

    env.engine
        .upsert_binding(&UpsertBindingInput {
            account_id: env.account_id.0,
            item_id: "item-doc".into(),
            sku_key: "旗舰版".into(),
            source_type: DeliverySourceType::Fixed,
            card_group_id: None,
            keys_per_unit: 1,
            fixed_content: Some("https://pan.example.com/pro".into()),
            fixed_image_url: None,
            external_api_url: None,
            external_api_secret: None,
            external_timeout_ms: None,
            message_template: "资料链接：{card_keys}".into(),
            enabled: true,
        })
        .await
        .unwrap();

    env.engine
        .upsert_binding(&UpsertBindingInput {
            account_id: env.account_id.0,
            item_id: "item-doc".into(),
            sku_key: String::new(),
            source_type: DeliverySourceType::Fixed,
            card_group_id: None,
            keys_per_unit: 1,
            fixed_content: Some("https://pan.example.com/base".into()),
            fixed_image_url: None,
            external_api_url: None,
            external_api_secret: None,
            external_timeout_ms: None,
            message_template: "基础资料：{card_keys}".into(),
            enabled: true,
        })
        .await
        .unwrap();

    let mock = Arc::new(MockXianyuClient::new(env.account_id));

    let mut o1 = sample_order("ORD-PRO-1", "b1", "item-doc", 1);
    o1.sku_name = Some("旗舰版".into());
    mock.upsert_order(o1);

    let mut o2 = sample_order("ORD-BASE-1", "b2", "item-doc", 1);
    o2.sku_name = Some("标准版".into());
    mock.upsert_order(o2);

    let mut o3 = sample_order("ORD-PRO-2", "b3", "item-doc", 1);
    o3.sku_name = Some("旗舰版".into());
    mock.upsert_order(o3);

    for (oid, bid) in [("ORD-PRO-1", "b1"), ("ORD-BASE-1", "b2"), ("ORD-PRO-2", "b3")] {
        let out = env
            .engine
            .handle_order_paid(env.account_id, mock.as_ref(), &paid_event(oid, bid, "item-doc"))
            .await
            .unwrap();
        assert!(matches!(out, DeliveryOutcome::Completed { key_count: 1, .. }));
    }

    assert_eq!(mock.sent_texts_to("s-b1"), vec!["资料链接：https://pan.example.com/pro".to_owned()]);
    assert_eq!(mock.sent_texts_to("s-b2"), vec!["基础资料：https://pan.example.com/base".to_owned()]);
    assert_eq!(mock.sent_texts_to("s-b3"), vec!["资料链接：https://pan.example.com/pro".to_owned()]);
}

/// 外部 Webhook/API 动态取卡：双向 HMAC 签名校验 + 快照重试绝不二次调用 ERP + 坏签名拦截 + 超时控制。
#[tokio::test]
async fn external_api_signing_snapshot_retry_bad_sig_and_timeout() {
    let env = TestEnv::new(5).await;
    let secret = "erp-shared-secret-2026";
    let hits = Arc::new(AtomicUsize::new(0));

    // 启动本地模拟 ERP HTTP 服务：校验请求签名并返回签名响应
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits_srv = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let hits_c = hits_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]);
                let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let path = head.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");

                if path == "/slow" {
                    tokio::time::sleep(Duration::from_millis(800)).await;
                }

                // 校验请求头中的 HMAC-SHA256 签名
                let mut req_sig = None;
                let mut req_ts = None;
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("x-signature") {
                            req_sig = Some(v.trim().to_owned());
                        } else if k.eq_ignore_ascii_case("x-timestamp") {
                            req_ts = Some(v.trim().to_owned());
                        }
                    }
                }
                ExternalCardClient::verify_signature(
                    secret,
                    req_ts.as_deref(),
                    body.as_bytes(),
                    req_sig.as_deref().expect("missing request X-Signature"),
                )
                .expect("request signature must be valid");

                hits_c.fetch_add(1, Ordering::SeqCst);

                let resp_body = r#"{"cards":["ERP-LIVE-999"]}"#;
                let resp_ts = "1700000009999";
                let resp_sig = if path == "/bad-sig" {
                    "sha256=0000000000000000000000000000000000000000000000000000000000000000".to_owned()
                } else {
                    ExternalCardClient::compute_signature(secret, Some(resp_ts), resp_body.as_bytes())
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Timestamp: {resp_ts}\r\nX-Signature: {resp_sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 场景 A：取卡成功后发送消息失败 1 次 -> 重试走快照，ERP 总计只被调 1 次！
    env.engine
        .upsert_binding(&UpsertBindingInput {
            account_id: env.account_id.0,
            item_id: "item-erp".into(),
            sku_key: String::new(),
            source_type: DeliverySourceType::ExternalApi,
            card_group_id: None,
            keys_per_unit: 1,
            fixed_content: None,
            fixed_image_url: None,
            external_api_url: Some(format!("http://{addr}/ok")),
            external_api_secret: Some(secret.into()),
            external_timeout_ms: Some(3_000),
            message_template: "ERP卡密：{card_keys}".into(),
            enabled: true,
        })
        .await
        .unwrap();

    let mock = Arc::new(MockXianyuClient::new(env.account_id));
    mock.upsert_order(sample_order("ORD-ERP-1", "b1", "item-erp", 1));
    mock.fail_next(MockOp::SendText, ProtocolError::Network("blip".into()));

    let out = env
        .engine
        .handle_order_paid(env.account_id, mock.as_ref(), &paid_event("ORD-ERP-1", "b1", "item-erp"))
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::ScheduledRetry { .. }));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let reconciler = DeliveryReconciler::new(
        env.engine.clone(),
        MapResolver::single(env.account_id, mock.clone()),
        ReconcilerConfig::default(),
    );
    env.clock.advance_ms(5_000);
    let rep = reconciler.run_once().await.unwrap();
    assert_eq!(rep.completed, 1);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "retry must resend DB snapshot, never call external ERP twice");
    assert_eq!(mock.sent_texts_to("s-b1"), vec!["ERP卡密：ERP-LIVE-999".to_owned()]);

    // 场景 B：响应签名被篡改 -> 立即转人工介入（不可重试安全异常）
    env.engine
        .upsert_binding(&UpsertBindingInput {
            account_id: env.account_id.0,
            item_id: "item-badsig".into(),
            sku_key: String::new(),
            source_type: DeliverySourceType::ExternalApi,
            card_group_id: None,
            keys_per_unit: 1,
            fixed_content: None,
            fixed_image_url: None,
            external_api_url: Some(format!("http://{addr}/bad-sig")),
            external_api_secret: Some(secret.into()),
            external_timeout_ms: Some(3_000),
            message_template: "{card_keys}".into(),
            enabled: true,
        })
        .await
        .unwrap();
    mock.upsert_order(sample_order("ORD-BADSIG", "b2", "item-badsig", 1));
    let bad_out = env
        .engine
        .handle_order_paid(env.account_id, mock.as_ref(), &paid_event("ORD-BADSIG", "b2", "item-badsig"))
        .await
        .unwrap();
    assert!(matches!(bad_out, DeliveryOutcome::EscalatedManual { .. }));

    // 场景 C：外部接口超时 -> 记录超时错误并进入重试队列
    env.engine
        .upsert_binding(&UpsertBindingInput {
            account_id: env.account_id.0,
            item_id: "item-slow".into(),
            sku_key: String::new(),
            source_type: DeliverySourceType::ExternalApi,
            card_group_id: None,
            keys_per_unit: 1,
            fixed_content: None,
            fixed_image_url: None,
            external_api_url: Some(format!("http://{addr}/slow")),
            external_api_secret: Some(secret.into()),
            external_timeout_ms: Some(500),
            message_template: "{card_keys}".into(),
            enabled: true,
        })
        .await
        .unwrap();
    mock.upsert_order(sample_order("ORD-SLOW", "b3", "item-slow", 1));
    let slow_out = env
        .engine
        .handle_order_paid(env.account_id, mock.as_ref(), &paid_event("ORD-SLOW", "b3", "item-slow"))
        .await
        .unwrap();
    assert!(matches!(slow_out, DeliveryOutcome::ScheduledRetry { .. }));
}

/// 补偿轮询器补漏 WS 丢失的付款订单 + 退款正确分流（未绑定 -> Cancelled，已绑定 -> Refunded 且卡密作废永不回池）。
#[tokio::test]
async fn reconciler_discovers_missed_ws_orders_and_refund_never_returns_allocated_card() {
    let env = TestEnv::new(5).await;
    let group_id = env
        .seed_card_pool("rec-pool", 1, &["REC-1", "REC-2", "REC-3"])
        .await;
    env.seed_item("item-rec", "常规卡", false, None, &[]).await;
    env.seed_item("item-cfm2", "确认卡", true, Some("请确认"), &["确认"]).await;
    env.bind_card_pool("item-rec", "", group_id, 1, "{card_keys}").await;
    env.bind_card_pool("item-cfm2", "", group_id, 1, "{card_keys}").await;

    let mock = Arc::new(MockXianyuClient::new(env.account_id));

    // 1. 仅写入 Mock 订单列表而不触发 WS 付款事件，模拟 WS 漏推
    mock.upsert_order(sample_order("ORD-MISSED", "b1", "item-rec", 1));
    let reconciler = DeliveryReconciler::new(
        env.engine.clone(),
        MapResolver::single(env.account_id, mock.clone()),
        ReconcilerConfig::default(),
    );
    let rep = reconciler.run_once().await.unwrap();
    assert_eq!(rep.discovered_pending_orders, 1);
    assert_eq!(rep.completed, 1);
    assert_eq!(mock.sent_texts_to("s-b1"), vec!["REC-1".to_owned()]);

    // 2. 等待确认（未绑定卡密）的订单退款 -> Cancelled，不扣/不作废任何卡密
    mock.upsert_order(sample_order("ORD-REF-UNBOUND", "b2", "item-cfm2", 1));
    env.engine
        .handle_order_paid(
            env.account_id,
            mock.as_ref(),
            &paid_event("ORD-REF-UNBOUND", "b2", "item-cfm2"),
        )
        .await
        .unwrap();
    let cancelled = env
        .engine
        .handle_order_refunded(env.account_id, &OrderId::new("ORD-REF-UNBOUND"), Some("买家取消"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cancelled.status, DeliveryStatus::Cancelled);
    assert_eq!(env.engine.stock_summary(group_id).await.unwrap().available, 2);

    // 3. 已分配卡密但发送失败的订单：在途锁定的卡密禁止手动作废或删除；退款后自动作废（voided）绝不回流 available
    mock.upsert_order(sample_order("ORD-REF-BOUND", "b3", "item-rec", 1));
    mock.fail_next(MockOp::SendText, ProtocolError::Network("err".into()));
    env.engine
        .handle_order_paid(
            env.account_id,
            mock.as_ref(),
            &paid_event("ORD-REF-BOUND", "b3", "item-rec"),
        )
        .await
        .unwrap();
    let bound_key_id: i64 = sqlx::query_scalar(
        "SELECT id FROM card_keys WHERE bound_order_id = 'ORD-REF-BOUND'",
    )
    .fetch_one(env.pool.as_sqlite().unwrap())
    .await
    .unwrap();
    assert!(
        env.engine.repo().void_card_key(bound_key_id, 999_000).await.is_err(),
        "in-flight allocated key must reject manual void"
    );
    assert!(
        env.engine.delete_card_key(bound_key_id).await.is_err(),
        "in-flight allocated key must reject deletion"
    );

    let refunded = env
        .engine
        .handle_order_refunded(env.account_id, &OrderId::new("ORD-REF-BOUND"), Some("买家退款"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refunded.status, DeliveryStatus::Refunded);

    let final_stock = env.engine.stock_summary(group_id).await.unwrap();
    assert_eq!(final_stock.delivered, 1); // REC-1
    assert_eq!(final_stock.voided, 1);    // REC-2 作废，不回池
    assert_eq!(final_stock.available, 1); // 仅剩 REC-3
    assert_eq!(final_stock.allocated, 0);

    // 4. 已发出（且订单已终态）与已作废卡密均可安全删除，不影响剩余可用卡密与订单流水
    let cleaned = env.engine.cleanup_card_keys(group_id, true, true).await.unwrap();
    assert_eq!(cleaned, 2);
    let after_clean = env.engine.stock_summary(group_id).await.unwrap();
    assert_eq!(after_clean.delivered, 0);
    assert_eq!(after_clean.voided, 0);
    assert_eq!(after_clean.available, 1);

    // 5. 重复导入模式可写入 10 条相同卡密且逐条独立发卡
    let rep_sum = env
        .engine
        .import_cards_with_options(group_id, &["SAME-CODE".to_owned()], Some("dup-batch"), true, 10)
        .await
        .unwrap();
    assert_eq!(rep_sum.imported, 10);
    let after_rep = env.engine.stock_summary(group_id).await.unwrap();
    assert_eq!(after_rep.available, 11);
}
