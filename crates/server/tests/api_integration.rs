use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;
use xh_delivery::{
    DeliveryEngine, DeliveryEngineConfig, DeliveryReconciler, DeliveryRepo, ReconcilerConfig,
};
use xh_domain::crypto::Crypto;
use xh_domain::secret::SecretString;
use xh_notifier::{NotifierHub, NotifierHubConfig, RecordingChannel};
use xh_protocol::mock::MockProtocolFactory;
use xh_protocol::web::{WebClientConfig, WebProtocolFactory};
use xh_protocol::RouterProtocolFactory;
use xh_responder::{ResponderConfig, ResponderEngine, ResponderRepo};
use xh_session_keeper::manual::ManualCookieRefresher;
use xh_storage::{DatabaseConfig, DbPool};
use xh_supervisor::{AccountRepo, AccountSupervisor, SupervisorConfig};
use xianyu_hub::api;
use xianyu_hub::api::state::AppState;
use xianyu_hub::config::ServerConfig;

const ADMIN_TOKEN: &str = "test-super-secret-admin-token";

struct ApiHarness {
    _dir: TempDir,
    app: Router,
    state: AppState,
}

impl ApiHarness {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let pool = DbPool::connect(&DatabaseConfig::sqlite_file(&dir.path().join("api.db")))
            .await
            .unwrap();
        let crypto = Crypto::from_master_key(&[21u8; 32]);
        let alerts = RecordingChannel::new();
        let notifier = NotifierHub::new(
            vec![Arc::new(alerts)],
            NotifierHubConfig {
                dedup_window_ms: 0,
                timeout_ms: 2_000,
            },
        )
        .with_db(pool.clone());

        let delivery = DeliveryEngine::new(
            DeliveryRepo::new(pool.clone(), crypto.clone()),
            DeliveryEngineConfig {
                default_max_retries: 1, // 1 次失败即转人工，方便测试手动补发接口
                ..Default::default()
            },
        )
        .with_alert_sink(Arc::new(notifier.clone()));

        let responder = ResponderEngine::new(
            ResponderRepo::new(pool.clone()),
            ResponderConfig::default(),
        )
        .with_delivery(delivery.clone());

        let mock_factory = MockProtocolFactory::new();
        let web_factory = WebProtocolFactory::skeleton(WebClientConfig::default());
        let router_factory = Arc::new(RouterProtocolFactory::new(
            Arc::new(web_factory),
            Arc::new(mock_factory.clone()),
        ));

        let supervisor = AccountSupervisor::new(
            SupervisorConfig::default(),
            router_factory,
            AccountRepo::new(pool.clone(), crypto.clone()),
            delivery.clone(),
            responder.clone(),
            notifier.clone(),
        );

        let reconciler = DeliveryReconciler::new(
            delivery.clone(),
            Arc::new(supervisor.clone()),
            ReconcilerConfig::default(),
        );

        let state = AppState::new(
            pool,
            crypto,
            delivery,
            responder,
            notifier,
            supervisor,
            reconciler,
            mock_factory,
            Arc::new(ManualCookieRefresher),
            false,
            Some(SecretString::new(ADMIN_TOKEN)),
        );
        let app = api::build_router(state.clone(), &ServerConfig::default());
        Self {
            _dir: dir,
            app,
            state,
        }
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        auth: bool,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if auth {
            builder = builder.header("Authorization", format!("Bearer {ADMIN_TOKEN}"));
        }
        let req = match body {
            Some(v) => builder
                .header("Content-Type", "application/json")
                .body(Body::from(v.to_string()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }
}

/// 端到端管理 API 集成测试：
/// 鉴权 -> OpenAPI -> 账号 CRUD/启停 -> 卡密导入/脱敏查询/绑定 -> 规则管理 ->
/// Mock 聊天自动回复 -> Mock 5 次重复付款幂等发卡 -> 异常单手动补发 -> 风控熔断与告警确认 -> 统计总览。
#[tokio::test]
async fn end_to_end_admin_api_flow() {
    let h = ApiHarness::new().await;

    // 1. 内嵌 Web 管理台静态资源、/healthz 与 /openapi.json 免鉴权；业务接口未带 Token 返回 401
    for (path, expected_ct, marker) in [
        ("/", "text/html", "xianyu-hub"),
        ("/assets/styles.css", "text/css", ".app-shell"),
        ("/assets/app.js", "application/javascript", "xianyu_admin_token"),
    ] {
        let resp = h
            .app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path {path}");
        let ct = resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(ct.contains(expected_ct), "{path} content-type={ct}");
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(text.contains(marker), "{path} missing marker {marker}");
    }

    let (st, health) = h.call(Method::GET, "/healthz", false, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["status"], "ok");

    let (st, spec) = h.call(Method::GET, "/openapi.json", false, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(spec["openapi"], "3.0.3");

    let (st, _) = h.call(Method::GET, "/api/v1/stats/overview", false, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. 创建 Mock 账号（Cookie + 带密码的代理，延时设为 0 便于快速断言）
    let (st, acc) = h
        .call(
            Method::POST,
            "/api/v1/accounts",
            true,
            Some(json!({
                "name": "API测试店",
                "protocol_kind": "mock",
                "cookie": "cookie2=secret_val; unb=888001",
                "proxy_url": "socks5://proxyuser:proxypass@10.1.1.1:1080",
                "reply_delay_min_ms": 0,
                "reply_delay_max_ms": 0,
                "delivery_delay_min_ms": 0,
                "delivery_delay_max_ms": 0,
                "rate_limit_per_min": 120,
                "auto_start": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{acc}");
    let acc_id = acc["id"].as_i64().unwrap();
    assert_eq!(acc["has_cookie"], true);
    assert_eq!(acc["xianyu_user_id"], "888001");
    assert!(!acc["proxy_safe"].as_str().unwrap().contains("proxypass"));
    assert!(acc["proxy_safe"].as_str().unwrap().contains("***"));

    // 等待账号上线
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let (_, list) = h.call(Method::GET, "/api/v1/accounts", true, None).await;
        if list[0]["status"] == "online" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 3. 新建卡密分组、批量导入去重、校验打码查询、绑定商品
    let (st, grp) = h
        .call(
            Method::POST,
            "/api/v1/card-groups",
            true,
            Some(json!({ "name": "api-vip", "low_stock_threshold": 2 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let grp_id = grp["id"].as_i64().unwrap();

    let (st, imp) = h
        .call(
            Method::POST,
            &format!("/api/v1/card-groups/{grp_id}/import"),
            true,
            Some(json!({
                "text": "API-KEY-1001\n\nAPI-KEY-1001\nAPI-KEY-1002\nAPI-KEY-1003",
                "import_batch": "b1"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(imp["imported"], 3);
    assert_eq!(imp["duplicates"], 1);
    assert_eq!(imp["empty_skipped"], 1);

    let (st, keys) = h
        .call(Method::GET, &format!("/api/v1/card-groups/{grp_id}/keys"), true, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(keys.as_array().unwrap().len(), 3);
    for k in keys.as_array().unwrap() {
        let masked = k["secret_masked"].as_str().unwrap();
        assert!(masked.contains("***"), "keys endpoint must mask secrets: {masked}");
        assert!(!masked.contains("KEY-100"));
    }

    let (st, _) = h
        .call(
            Method::PUT,
            &format!("/api/v1/accounts/{acc_id}/items/item-api"),
            true,
            Some(json!({ "title": "API测试月卡" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, items) = h
        .call(Method::GET, &format!("/api/v1/accounts/{acc_id}/items"), true, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(items.as_array().unwrap().len(), 1);
    assert_eq!(items[0]["item_id"], "item-api");

    let (st, binding) = h
        .call(
            Method::PUT,
            "/api/v1/bindings",
            true,
            Some(json!({
                "account_id": acc_id,
                "item_id": "item-api",
                "sku_key": "",
                "source_type": "card_pool",
                "card_group_id": grp_id,
                "keys_per_unit": 1,
                "message_template": "发货卡密：{card_keys}"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let binding_id = binding["id"].as_i64().unwrap();

    // 4. 添加回复规则并通过 Mock 调试接口模拟买家咨询
    let (st, _) = h
        .call(
            Method::POST,
            "/api/v1/rules",
            true,
            Some(json!({
                "account_id": acc_id,
                "layer": "keyword",
                "match_type": "contains",
                "pattern": "秒发",
                "reply_content": "您好{buyer_nick}，24小时自动秒发！"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/mock/accounts/{acc_id}/chat"),
            true,
            Some(json!({
                "session_id": "s-chat-1",
                "buyer_id": "buyer-chat-1",
                "text": "请问拍下秒发吗？"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 5. 通过 Mock 调试接口模拟同一订单 5 次重复付款推送 -> 幂等仅发 1 张卡密
    let (st, pay_res) = h
        .call(
            Method::POST,
            &format!("/api/v1/mock/accounts/{acc_id}/payment"),
            true,
            Some(json!({
                "order_id": "ORD-API-DUP-1",
                "buyer_id": "buyer-pay-1",
                "item_id": "item-api",
                "item_title": "API测试月卡",
                "quantity": 1,
                "pushes": 5
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pay_res["pushed_events"], 5);

    // 轮询等待异步 Actor 完成回复与发货
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (_, outbox) = h
            .call(Method::GET, &format!("/api/v1/mock/accounts/{acc_id}/outbox"), true, None)
            .await;
        let msgs = outbox["messages"].as_array().unwrap().len();
        let ships = outbox["shipments"].as_array().unwrap().len();
        if msgs >= 2 && ships >= 1 {
            assert_eq!(msgs, 2, "must have exactly 1 chat reply + 1 delivery message: {outbox}");
            assert_eq!(ships, 1, "must confirm shipment exactly once");
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for outbox: {outbox}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let (st, ord) = h.call(Method::GET, "/api/v1/orders/ORD-API-DUP-1", true, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ord["record"]["status"], "completed");
    assert_eq!(ord["record"]["key_count"], 1);

    // 6. 通过 REST 故障注入接口构造发送失败转人工订单，再通过 REST 接口手动触发补发
    let (st, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/mock/accounts/{acc_id}/fault"),
            true,
            Some(json!({ "op": "send_text", "times": 1, "message": "temporary error" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/mock/accounts/{acc_id}/payment"),
            true,
            Some(json!({
                "order_id": "ORD-API-FAIL-1",
                "buyer_id": "buyer-fail-1",
                "item_id": "item-api",
                "quantity": 1
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (_, attention) = h
            .call(Method::GET, "/api/v1/orders?attention=true", true, None)
            .await;
        if attention
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["order_id"] == "ORD-API-FAIL-1" && o["status"] == "manual_intervention_required")
        {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for manual_intervention order");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let (st, retry_res) = h
        .call(
            Method::POST,
            "/api/v1/orders/ORD-API-FAIL-1/retry",
            true,
            Some(json!({ "reset_retry_count": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{retry_res}");
    assert_eq!(retry_res["result"], "completed");

    // 7. 总览统计接口验证：今日发货 2 单、2 张卡、剩余 1 张卡
    let (st, stats) = h.call(Method::GET, "/api/v1/stats/overview", true, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(stats["accounts_summary"]["online"], 1);
    assert_eq!(stats["today_delivered_orders"], 2);
    assert_eq!(stats["today_delivered_keys"], 2);
    assert_eq!(stats["card_stocks"][0]["available"], 1);

    // 8. 注入滑块风控 -> 熔断 RiskPaused -> 查询告警并确认
    let (st, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/mock/accounts/{acc_id}/risk"),
            true,
            Some(json!({ "kind": "slider_captcha", "detail": "RGV587" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (_, list) = h.call(Method::GET, "/api/v1/accounts", true, None).await;
        if list[0]["status"] == "risk_paused" {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for risk_paused");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    let alert_id = loop {
        let (st, alerts) = h
            .call(
                Method::GET,
                &format!("/api/v1/alerts?account_id={acc_id}&category=risk&unacknowledged=true"),
                true,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        if let Some(risk_alert) = alerts.as_array().unwrap().first() {
            break risk_alert["id"].as_i64().unwrap();
        }
        assert!(Instant::now() < deadline, "timed out waiting for risk alert to be logged");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    let (st, ack) = h
        .call(Method::POST, &format!("/api/v1/alerts/{alert_id}/ack"), true, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ack["acknowledged"], true);

    // 9. 验证编辑账号切换 protocol_kind (mock -> web) 与删除发货绑定
    let (st, switched) = h
        .call(
            Method::PATCH,
            &format!("/api/v1/accounts/{acc_id}"),
            true,
            Some(json!({ "protocol_kind": "web" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(switched["protocol_kind"], "web");

    let (st, del_b) = h
        .call(Method::DELETE, &format!("/api/v1/bindings/{binding_id}"), true, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del_b["deleted"], true);

    h.state.supervisor.shutdown_all().await;
}

/// 扫码新增账号闭环集成测试：
/// 查询能力 -> 发起扫码 -> 轮询 pending -> 模拟扫码 scanned -> 确认登录签发一次性 login_ticket
/// （校验响应不泄露 Cookie 原文）-> 携带 ticket 新增账号自动回填 UID/昵称/加密 Cookie -> 重放票据被拒。
#[tokio::test]
async fn qr_login_ticket_creates_account_and_is_single_use() {
    let h = ApiHarness::new().await;

    let (st, caps) = h.call(Method::GET, "/api/v1/qr/capabilities", true, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(caps["sidecar_enabled"], false);
    assert_eq!(caps["mock_qr_supported"], true);

    let (st, started) = h
        .call(
            Method::POST,
            "/api/v1/qr/start",
            true,
            Some(json!({ "mode": "mock" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let token = started["session_token"].as_str().unwrap().to_owned();
    assert!(started["qr_image_data_uri"]
        .as_str()
        .unwrap()
        .starts_with("data:image/svg+xml;base64,"));

    let (st, p1) = h
        .call(Method::GET, &format!("/api/v1/qr/{token}"), true, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(p1["status"], "pending");

    let (st, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/mock/qr/{token}/action"),
            true,
            Some(json!({ "action": "scan" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, p2) = h
        .call(Method::GET, &format!("/api/v1/qr/{token}"), true, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(p2["status"], "scanned");

    let (st, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/mock/qr/{token}/action"),
            true,
            Some(json!({
                "action": "confirm",
                "nick": "扫码旗舰店",
                "xianyu_user_id": "220998877"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, confirmed) = h
        .call(Method::GET, &format!("/api/v1/qr/{token}"), true, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(confirmed["status"], "confirmed");
    assert_eq!(confirmed["nick"], "扫码旗舰店");
    assert_eq!(confirmed["xianyu_user_id"], "220998877");
    assert_eq!(confirmed["has_core_cookies"], true);
    // 响应体中严禁出现原始 cookie 明文值
    let body_str = confirmed.to_string();
    assert!(!body_str.contains("mock_c2_"), "raw cookie must not leak to browser: {body_str}");
    let ticket = confirmed["login_ticket"].as_str().unwrap().to_owned();

    // 使用扫码票据创建账号：自动加密保存 Cookie 并写入 UID / 昵称
    let (st, acc) = h
        .call(
            Method::POST,
            "/api/v1/accounts",
            true,
            Some(json!({
                "name": "扫码旗舰店",
                "protocol_kind": "mock",
                "qr_login_ticket": ticket,
                "auto_start": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{acc}");
    assert_eq!(acc["has_cookie"], true);
    assert_eq!(acc["xianyu_user_id"], "220998877");
    assert_eq!(acc["nick"], "扫码旗舰店");

    // 同一一次性票据重放必须被拒绝
    let (st, _) = h
        .call(
            Method::POST,
            "/api/v1/accounts",
            true,
            Some(json!({
                "name": "重放测试号",
                "protocol_kind": "mock",
                "qr_login_ticket": ticket,
                "auto_start": false
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    h.state.supervisor.shutdown_all().await;
}
