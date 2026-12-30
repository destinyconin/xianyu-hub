use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;
use xh_delivery::{
    DeliveryEngine, DeliveryEngineConfig, DeliveryReconciler, DeliveryRepo, ReconcilerConfig,
};
use xh_domain::crypto::Crypto;
use xh_notifier::{NotifierHub, NotifierHubConfig, RecordingChannel};
use xh_protocol::web::{WebClientConfig, WebProtocolFactory};
use xh_responder::{ResponderConfig, ResponderEngine, ResponderRepo};
use xh_session_keeper::manual::ManualCookieRefresher;
use xh_storage::{DatabaseConfig, DbPool};
use xh_supervisor::{AccountRepo, AccountSupervisor, SupervisorConfig};
use xianyu_hub::api;
use xianyu_hub::api::auth::ensure_bootstrap_admin;
use xianyu_hub::api::state::AppState;
use xianyu_hub::config::ServerConfig;
use xianyu_hub::desktop::{
    DesktopEnvManager, DesktopPaths, DynamicSessionRefresher, RemoteAuthClient,
};

struct ApiHarness {
    _dir: TempDir,
    app: Router,
}

impl ApiHarness {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let pool = DbPool::connect(&DatabaseConfig::sqlite_file(&dir.path().join("api.db")))
            .await
            .unwrap();
        ensure_bootstrap_admin(&pool, "admin", "AdminPass#2026")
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
            DeliveryEngineConfig::default(),
        )
        .with_alert_sink(Arc::new(notifier.clone()));

        let responder = ResponderEngine::new(
            ResponderRepo::new(pool.clone()),
            ResponderConfig::default(),
        )
        .with_delivery(delivery.clone());

        let web_factory = Arc::new(WebProtocolFactory::goofish(WebClientConfig::default()));
        let supervisor = AccountSupervisor::new(
            SupervisorConfig::default(),
            web_factory,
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
            Arc::new(ManualCookieRefresher),
            false,
            None,
            false,
            24,
        );
        let app = api::build_router(state, &ServerConfig::default());
        Self { _dir: dir, app }
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value, Option<String>) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            builder = builder.header(COOKIE, c);
        }
        let req = match body {
            Some(v) => builder
                .header("content-type", "application/json")
                .body(Body::from(v.to_string()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let set_cookie = resp
            .headers()
            .get(SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .map(str::to_owned);
        let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json, set_cookie)
    }
}

#[tokio::test]
async fn invite_only_registration_rbac_isolation_and_no_mock_routes() {
    let h = ApiHarness::new().await;

    // 1. 未登录访问受保护接口返回 401；OpenAPI 仅管理员可见（未登录 401）；Mock 路由已移除返回 404
    let (st, _, _) = h.call(Method::GET, "/api/v1/stats/overview", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = h.call(Method::GET, "/openapi.json", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = h
        .call(Method::POST, "/api/v1/mock/accounts/1/chat", None, Some(json!({})))
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 2. 无邀请码 / 假邀请码注册均被拒绝
    let (st, _, _) = h
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            Some(json!({
                "username": "alice",
                "password": "Password123!",
                "invite_code": "INVALID-CODE"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 3. 管理员登录并签发 1 次性邀请码
    let (st, _, admin_cookie) = h
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({ "username": "admin", "password": "AdminPass#2026" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let admin_cookie = admin_cookie.expect("session cookie");

    let (st, inv_resp, _) = h
        .call(
            Method::POST,
            "/api/v1/admin/invites",
            Some(&admin_cookie),
            Some(json!({ "note": "给 Alice", "count": 1, "max_uses": 1, "expires_in_days": 7 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let code = inv_resp["invites"][0]["code"].as_str().unwrap().to_owned();

    // 4. Alice 使用邀请码注册成功，第二次再用同一个一次性邀请码失败
    let (st, _, alice_cookie) = h
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            Some(json!({
                "username": "alice",
                "password": "AlicePassword1!",
                "invite_code": code,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let alice_cookie = alice_cookie.expect("alice cookie");

    let (st, _, _) = h
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            Some(json!({
                "username": "bob",
                "password": "BobPassword1!",
                "invite_code": code,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 5. 普通用户访问管理员接口（用户管理/邀请码管理/OpenAPI）返回 403，管理员访问 OpenAPI 返回 200
    let (st, _, _) = h
        .call(Method::GET, "/api/v1/admin/users", Some(&alice_cookie), None)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = h
        .call(Method::GET, "/openapi.json", Some(&alice_cookie), None)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = h
        .call(Method::GET, "/openapi.json", Some(&admin_cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = h
        .call(
            Method::POST,
            "/api/v1/admin/invites",
            Some(&alice_cookie),
            Some(json!({ "count": 1 })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 5b. 邀请码 expires_in_days <= 0 必须拒绝
    let (st, _, _) = h
        .call(
            Method::POST,
            "/api/v1/admin/invites",
            Some(&admin_cookie),
            Some(json!({ "count": 1, "expires_in_days": 0 })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 6. 拒绝创建 Mock 协议账号与 SSRF 代理；不同租户可创建同名账号与同名卡密分组
    let (st, _, _) = h
        .call(
            Method::POST,
            "/api/v1/accounts",
            Some(&admin_cookie),
            Some(json!({ "name": "bad-mock", "protocol_kind": "mock", "auto_start": false })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    for ssrf_proxy in [
        "http://169.254.169.254:80",
        "http://127.0.0.1:8080",
        "http://xianyu-sidecar:9100",
    ] {
        let (st, _, _) = h
            .call(
                Method::POST,
                "/api/v1/accounts",
                Some(&alice_cookie),
                Some(json!({ "name": "ssrf-test", "proxy_url": ssrf_proxy, "auto_start": false })),
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "must reject proxy {ssrf_proxy}");
    }

    let (st, admin_acc, _) = h
        .call(
            Method::POST,
            "/api/v1/accounts",
            Some(&admin_cookie),
            Some(json!({ "name": "shared-shop-name", "protocol_kind": "web", "auto_start": false })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let admin_acc_id = admin_acc["id"].as_i64().unwrap();

    // PATCH 账号名不能为空字符串
    let (st, _, _) = h
        .call(
            Method::PATCH,
            &format!("/api/v1/accounts/{admin_acc_id}"),
            Some(&admin_cookie),
            Some(json!({ "name": "   " })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Alice 看不到也改不了管理员的账号，但可以使用同名账号（多租户唯一性隔离）
    let (st, alice_list, _) = h
        .call(Method::GET, "/api/v1/accounts", Some(&alice_cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(alice_list.as_array().unwrap().len(), 0);

    let (st, alice_acc, _) = h
        .call(
            Method::POST,
            "/api/v1/accounts",
            Some(&alice_cookie),
            Some(json!({ "name": "shared-shop-name", "protocol_kind": "web", "auto_start": false })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let alice_acc_id = alice_acc["id"].as_i64().unwrap();

    // SSRF 防护：禁止外部 API 绑定指向云元数据/内网
    let (st, _, _) = h
        .call(
            Method::PUT,
            "/api/v1/bindings",
            Some(&alice_cookie),
            Some(json!({
                "account_id": alice_acc_id,
                "item_id": "item-ssrf",
                "source_type": "external_api",
                "external_api_url": "http://169.254.169.254/opc/v2/instance/"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 规则更新时单独改 match_type=regex 也要校验非法正则
    let (st, rule, _) = h
        .call(
            Method::POST,
            "/api/v1/rules",
            Some(&alice_cookie),
            Some(json!({
                "account_id": alice_acc_id,
                "layer": "keyword",
                "match_type": "contains",
                "pattern": "[unclosed",
                "reply_content": "ok"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let rule_id = rule["id"].as_i64().unwrap();
    let (st, _, _) = h
        .call(
            Method::PATCH,
            &format!("/api/v1/rules/{rule_id}"),
            Some(&alice_cookie),
            Some(json!({ "match_type": "regex" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 不同租户创建同名卡密分组，导入未发卡密后仍可正常删除分组
    let (st, _, _) = h
        .call(
            Method::POST,
            "/api/v1/card-groups",
            Some(&admin_cookie),
            Some(json!({ "name": "vip-pool" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, alice_grp, _) = h
        .call(
            Method::POST,
            "/api/v1/card-groups",
            Some(&alice_cookie),
            Some(json!({ "name": "vip-pool" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let alice_gid = alice_grp["id"].as_i64().unwrap();
    let (st, _, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/card-groups/{alice_gid}/import"),
            Some(&alice_cookie),
            Some(json!({ "lines": ["KEY-UNUSED-1"] })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = h
        .call(
            Method::DELETE,
            &format!("/api/v1/card-groups/{alice_gid}"),
            Some(&alice_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 验证单商品自动发货局部开关 PATCH 与账号自动好评 / 自动求小红花配置读写及跨租户隔离
    let (st, updated_acc, _) = h
        .call(
            Method::PATCH,
            &format!("/api/v1/accounts/{admin_acc_id}"),
            Some(&admin_cookie),
            Some(json!({
                "auto_rate_enabled": true,
                "auto_rate_delay_secs": 10,
                "auto_rate_content": "感谢好评，欢迎下次再来！",
                "auto_red_flower_enabled": true,
                "auto_red_flower_delay_secs": 5,
                "auto_red_flower_trigger": "after_delivery"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(updated_acc["auto_rate_enabled"], true);
    assert_eq!(updated_acc["auto_rate_delay_secs"], 10);
    assert_eq!(updated_acc["auto_rate_content"], "感谢好评，欢迎下次再来！");
    assert_eq!(updated_acc["auto_red_flower_enabled"], true);
    assert_eq!(updated_acc["auto_red_flower_trigger"], "after_delivery");

    let (st, _, _) = h
        .call(
            Method::PUT,
            &format!("/api/v1/accounts/{admin_acc_id}/items/1110082267102"),
            Some(&admin_cookie),
            Some(json!({
                "title": "小红书运营课程",
                "knowledge": "自动发货课程",
                "auto_delivery_enabled": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, patched_item, _) = h
        .call(
            Method::PATCH,
            &format!("/api/v1/accounts/{admin_acc_id}/items/1110082267102"),
            Some(&admin_cookie),
            Some(json!({ "auto_delivery_enabled": false, "ai_enabled": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(patched_item["auto_delivery_enabled"], false);
    assert_eq!(patched_item["ai_enabled"], true);
    assert_eq!(patched_item["title"], "小红书运营课程");
    assert_eq!(patched_item["knowledge"], "自动发货课程");

    // 显式传 ai_enabled: null 应成功重置为继承账号设置（NULL），且保留其他字段
    let (st, reset_ai_item, _) = h
        .call(
            Method::PATCH,
            &format!("/api/v1/accounts/{admin_acc_id}/items/1110082267102"),
            Some(&admin_cookie),
            Some(json!({ "ai_enabled": null })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(reset_ai_item["ai_enabled"].is_null());
    assert_eq!(reset_ai_item["auto_delivery_enabled"], false);

    let (st, _, _) = h
        .call(
            Method::PATCH,
            &format!("/api/v1/accounts/{admin_acc_id}/items/1110082267102"),
            Some(&alice_cookie),
            Some(json!({ "auto_delivery_enabled": true })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, actions_list, _) = h
        .call(Method::GET, "/api/v1/post-actions", Some(&admin_cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(actions_list.is_array());

    // 6b. 卡密重复导入、眼睛明文查看、作废与删除/批量清理及跨租户隔离
    let (st, grp, _) = h
        .call(
            Method::POST,
            "/api/v1/card-groups",
            Some(&admin_cookie),
            Some(json!({ "name": "重复测试池", "low_stock_threshold": 3 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let gid = grp["id"].as_i64().unwrap();

    // 默认去重模式：导入 2 行相同卡密仅新增 1 条
    let (st, imp_dedup, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/card-groups/{gid}/import"),
            Some(&admin_cookie),
            Some(json!({ "text": "DUP-KEY-001\nDUP-KEY-001" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(imp_dedup["imported"], 1);
    assert_eq!(imp_dedup["duplicates"], 1);

    // 开启重复开关：指定重复 5 次，再写入 5 条相同卡密（总计 6 条）
    let (st, imp_rep, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/card-groups/{gid}/import"),
            Some(&admin_cookie),
            Some(json!({
                "text": "DUP-KEY-001",
                "allow_duplicate": true,
                "repeat_count": 5
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(imp_rep["imported"], 5);

    // 默认列表不返回 secret_plain；传 reveal=true 返回完整明文
    let (st, masked_list, _) = h
        .call(
            Method::GET,
            &format!("/api/v1/card-groups/{gid}/keys"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let keys_arr = masked_list.as_array().unwrap();
    assert_eq!(keys_arr.len(), 6);
    assert!(keys_arr[0].get("secret_plain").is_none());
    let first_key_id = keys_arr[0]["id"].as_i64().unwrap();
    let second_key_id = keys_arr[1]["id"].as_i64().unwrap();

    let (st, revealed_list, _) = h
        .call(
            Method::GET,
            &format!("/api/v1/card-groups/{gid}/keys?reveal=true"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(revealed_list[0]["secret_plain"], "DUP-KEY-001");

    // 单条眼睛查看 + 跨租户 403
    let (st, single_rev, _) = h
        .call(
            Method::GET,
            &format!("/api/v1/card-keys/{first_key_id}/reveal"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(single_rev["secret"], "DUP-KEY-001");

    let (st, _, _) = h
        .call(
            Method::GET,
            &format!("/api/v1/card-keys/{first_key_id}/reveal"),
            Some(&alice_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 可用状态卡密禁止直接删除（400）；作废后可单条删除；批量清理可清除剩余已作废
    let (st, _, _) = h
        .call(
            Method::DELETE,
            &format!("/api/v1/card-keys/{first_key_id}"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/card-keys/{first_key_id}/void"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/card-keys/{second_key_id}/void"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 跨租户删除拒绝
    let (st, _, _) = h
        .call(
            Method::DELETE,
            &format!("/api/v1/card-keys/{first_key_id}"),
            Some(&alice_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, del_res, _) = h
        .call(
            Method::DELETE,
            &format!("/api/v1/card-keys/{first_key_id}"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del_res["deleted"], true);

    let (st, clean_res, _) = h
        .call(
            Method::POST,
            &format!("/api/v1/card-groups/{gid}/keys/cleanup"),
            Some(&admin_cookie),
            Some(json!({ "statuses": ["delivered", "voided"] })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(clean_res["deleted"], 1);

    let (st, _, _) = h
        .call(
            Method::DELETE,
            &format!("/api/v1/accounts/{admin_acc_id}"),
            Some(&alice_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 7. 管理员禁用 Alice 后，Alice 现有会话立即失效（401）
    let (st, users_list, _) = h
        .call(Method::GET, "/api/v1/admin/users", Some(&admin_cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let alice_id = users_list
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "alice")
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    let (st, _, _) = h
        .call(
            Method::PATCH,
            &format!("/api/v1/admin/users/{alice_id}"),
            Some(&admin_cookie),
            Some(json!({ "status": "disabled" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = h
        .call(Method::GET, "/api/v1/auth/me", Some(&alice_cookie), None)
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn desktop_local_mode_remote_invite_register_login_and_local_data_isolation() {
    // 1. 启动真实的中心 VPS 认证服务端（监听本机随机端口）
    let central = ApiHarness::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let central_addr = listener.local_addr().unwrap();
    let central_app = central.app.clone();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, central_app).await;
    });
    let central_url = format!("http://{central_addr}");

    // 2. 构建完全独立的桌面本地版实例（独立 SQLite + 本地主密钥，仅认证连中心服务器）
    let desktop_dir = TempDir::new().unwrap();
    let paths = DesktopPaths::resolve(Some(desktop_dir.path().to_str().unwrap()));
    paths.ensure_dirs().unwrap();
    let local_crypto = paths.load_or_create_crypto().unwrap();
    let local_pool = DbPool::connect(&DatabaseConfig::sqlite_file(&paths.db_path))
        .await
        .unwrap();
    let local_notifier = NotifierHub::new(
        vec![Arc::new(RecordingChannel::new())],
        NotifierHubConfig {
            dedup_window_ms: 0,
            timeout_ms: 2_000,
        },
    )
    .with_db(local_pool.clone());
    let local_delivery = DeliveryEngine::new(
        DeliveryRepo::new(local_pool.clone(), local_crypto.clone()),
        DeliveryEngineConfig::default(),
    )
    .with_alert_sink(Arc::new(local_notifier.clone()));
    let local_responder = ResponderEngine::new(
        ResponderRepo::new(local_pool.clone()),
        ResponderConfig::default(),
    )
    .with_delivery(local_delivery.clone());
    let local_supervisor = AccountSupervisor::new(
        SupervisorConfig::default(),
        Arc::new(WebProtocolFactory::goofish(WebClientConfig::default())),
        AccountRepo::new(local_pool.clone(), local_crypto.clone()),
        local_delivery.clone(),
        local_responder.clone(),
        local_notifier.clone(),
    );
    let local_reconciler = DeliveryReconciler::new(
        local_delivery.clone(),
        Arc::new(local_supervisor.clone()),
        ReconcilerConfig::default(),
    );
    let auth_client = Arc::new(RemoteAuthClient::new(&central_url).unwrap());
    let dynamic_refresher = Arc::new(DynamicSessionRefresher::new(
        Arc::new(ManualCookieRefresher),
        false,
    ));
    let env_mgr = Arc::new(
        DesktopEnvManager::new(
            paths,
            auth_client.clone(),
            19199,
            dynamic_refresher.clone(),
            tokio_util::sync::CancellationToken::new(),
        )
        .unwrap(),
    );
    let desktop_state = AppState::new_with_dynamic_refresher(
        local_pool,
        local_crypto,
        local_delivery,
        local_responder,
        local_notifier,
        local_supervisor,
        local_reconciler,
        dynamic_refresher,
        None,
        false,
        24,
    )
    .with_desktop(auth_client, Some(env_mgr));
    let desktop = ApiHarness {
        _dir: desktop_dir,
        app: api::build_router(desktop_state, &ServerConfig::default()),
    };

    // 3. 新电脑首次打开：/api/v1/auth/mode 返回桌面模式且默认展示「邀请码注册」页
    let (st, mode_res, _) = desktop
        .call(Method::GET, "/api/v1/auth/mode", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mode_res["desktop_mode"], true);
    assert_eq!(mode_res["has_local_users"], false);
    assert_eq!(mode_res["default_auth_tab"], "register");
    assert_eq!(mode_res["require_login_after_register"], true);

    // 4. 无效邀请码注册被中心服务器拒绝
    let (st, _, _) = desktop
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            Some(json!({
                "username": "winuser1",
                "password": "WinUserPass#2026",
                "invite_code": "XY-FAKE-0000-0000"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 5. 中心服务器管理员签发邀请码 -> 本地客户端使用邀请码注册（注册后要求重新登录，不签发 Cookie）
    let (st, _, admin_cookie) = central
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({ "username": "admin", "password": "AdminPass#2026" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let admin_cookie = admin_cookie.unwrap();

    let (st, inv_res, _) = central
        .call(
            Method::POST,
            "/api/v1/admin/invites",
            Some(&admin_cookie),
            Some(json!({ "count": 1, "max_uses": 1, "note": "windows-exe-user" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let invite_code = inv_res["invites"][0]["code"].as_str().unwrap().to_owned();

    let (st, reg_res, reg_cookie) = desktop
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            Some(json!({
                "username": "winuser1",
                "display_name": "桌面卖家",
                "password": "WinUserPass#2026",
                "invite_code": invite_code
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(reg_res["registered"], true);
    assert_eq!(reg_res["require_login"], true);
    assert!(reg_cookie.is_none(), "desktop register must require explicit login afterwards");

    // 6. 注册完成后使用账号密码登录，进入本地控制台
    let (st, login_res, desktop_cookie) = desktop
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({
                "username": "winuser1",
                "password": "WinUserPass#2026"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(login_res["desktop_mode"], true);
    let desktop_cookie = desktop_cookie.expect("desktop login must issue local session cookie");

    let (st, me_res, _) = desktop
        .call(Method::GET, "/api/v1/auth/me", Some(&desktop_cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me_res["desktop_mode"], true);
    assert_eq!(me_res["user"]["username"], "winuser1");
    assert_eq!(me_res["user"]["role"], "user");

    // 7. 业务数据 100% 仅保存在本机 SQLite，中心服务器中完全不可见
    let (st, grp_res, _) = desktop
        .call(
            Method::POST,
            "/api/v1/card-groups",
            Some(&desktop_cookie),
            Some(json!({ "name": "本机专属卡密池", "low_stock_threshold": 5 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(grp_res["name"], "本机专属卡密池");

    let (st, vps_groups, _) = central
        .call(Method::GET, "/api/v1/card-groups", Some(&admin_cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(vps_groups.as_array().unwrap().len(), 0);

    // 8. 桌面环境自检接口正常返回，且禁用本地管理员菜单与跨站/非回环 Host 访问
    let (st, env_res, _) = desktop
        .call(Method::GET, "/api/v1/desktop/env", Some(&desktop_cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(env_res["env"]["desktop_mode"], true);
    assert_eq!(env_res["env"]["all_required_ready"], true);

    let (st, _, _) = desktop
        .call(Method::GET, "/api/v1/admin/users", Some(&desktop_cookie), None)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let bad_host_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/auth/mode")
        .header("host", "evil.example.com")
        .body(Body::empty())
        .unwrap();
    let bad_host_resp = desktop.app.clone().oneshot(bad_host_req).await.unwrap();
    assert_eq!(bad_host_resp.status(), StatusCode::FORBIDDEN);

    let bad_origin_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/desktop/env/install")
        .header("host", "127.0.0.1:18080")
        .header("origin", "https://evil.example.com")
        .header(COOKIE, &desktop_cookie)
        .header("content-type", "application/json")
        .body(Body::from(json!({ "target": "all" }).to_string()))
        .unwrap();
    let bad_origin_resp = desktop.app.clone().oneshot(bad_origin_req).await.unwrap();
    assert_eq!(bad_origin_resp.status(), StatusCode::FORBIDDEN);

    // 校验跨站简易表单 POST 与畸形 Host 头同样被 403 拦截
    let bad_form_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/desktop/shutdown")
        .header("host", "127.0.0.1:18080")
        .header(COOKIE, &desktop_cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("x=1"))
        .unwrap();
    let bad_form_resp = desktop.app.clone().oneshot(bad_form_req).await.unwrap();
    assert_eq!(bad_form_resp.status(), StatusCode::FORBIDDEN);

    let malformed_host_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/auth/mode")
        .header("host", "[::1]evil.com")
        .body(Body::empty())
        .unwrap();
    let malformed_host_resp = desktop.app.clone().oneshot(malformed_host_req).await.unwrap();
    assert_eq!(malformed_host_resp.status(), StatusCode::FORBIDDEN);

    // 9. 中心服务器管理员禁用该用户后，本机桌面端即时失效（401）
    let (st, users_list, _) = central
        .call(Method::GET, "/api/v1/admin/users", Some(&admin_cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let remote_uid = users_list
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "winuser1")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let (st, _, _) = central
        .call(
            Method::PATCH,
            &format!("/api/v1/admin/users/{remote_uid}"),
            Some(&admin_cookie),
            Some(json!({ "status": "disabled" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = desktop
        .call(Method::GET, "/api/v1/auth/me", Some(&desktop_cookie), None)
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    server_task.abort();
}

/// 验证原账号重新扫码/更新 Cookie（`PATCH /api/v1/accounts/{id}` + `auto_start: true`）：
/// 1. `account_id` 保持不变，Cookie 加密更新成功；
/// 2. 原先配置好的商品与 SKU 卡密绑定关系、卡密分组库存全部完整保留并继续生效。
#[tokio::test]
async fn account_relogin_updates_cookie_and_preserves_sku_bindings() {
    let h = ApiHarness::new().await;
    let (_, _, admin_cookie) = h
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({ "username": "admin", "password": "AdminPass#2026" })),
        )
        .await;
    let cookie = admin_cookie.unwrap();

    // 1. 创建账号、卡密分组并绑定 SKU
    let (st, acc_json, _) = h
        .call(
            Method::POST,
            "/api/v1/accounts",
            Some(&cookie),
            Some(json!({
                "name": "主店铺",
                "cookie": "unb=2223544443489; cookie2=OLD_EXPIRED_COOKIE; _m_h5_tk=old_1",
                "auto_start": false,
                "auto_rate_enabled": true,
                "auto_rate_delay_secs": 10,
                "auto_red_flower_enabled": true,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let acc_id = acc_json["id"].as_i64().unwrap();

    let (st, grp_json, _) = h
        .call(
            Method::POST,
            "/api/v1/card-groups",
            Some(&cookie),
            Some(json!({ "name": "10美金卡池", "low_stock_threshold": 5 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let grp_id = grp_json["id"].as_i64().unwrap();

    let (st, _, _) = h
        .call(
            Method::PUT,
            "/api/v1/bindings",
            Some(&cookie),
            Some(json!({
                "account_id": acc_id,
                "item_id": "1110082267102",
                "sku_key": "面额:10美金",
                "source_type": "card_pool",
                "card_group_id": grp_id,
                "keys_per_unit": 1,
                "message_template": "卡密：{card_keys}",
                "enabled": true,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 2. 通过 PATCH 原账号续登更新 Cookie 并传入 auto_start=true
    let (st, updated_acc, _) = h
        .call(
            Method::PATCH,
            &format!("/api/v1/accounts/{acc_id}"),
            Some(&cookie),
            Some(json!({
                "cookie": "unb=2223544443489; cookie2=FRESH_RELOGGED_COOKIE; _m_h5_tk=new_2",
                "enabled": true,
                "auto_start": true,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(updated_acc["id"], acc_id);
    assert_eq!(updated_acc["has_cookie"], true);
    assert_eq!(updated_acc["auto_rate_enabled"], true);
    assert_eq!(updated_acc["auto_red_flower_enabled"], true);

    // 3. 校验 SKU 卡密绑定关系完整保留、未被清空
    let (st, bindings, _) = h
        .call(Method::GET, "/api/v1/bindings", Some(&cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let arr = bindings.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["account_id"], acc_id);
    assert_eq!(arr[0]["item_id"], "1110082267102");
    assert_eq!(arr[0]["sku_key"], "面额:10美金");
    assert_eq!(arr[0]["card_group_id"], grp_id);
    assert_eq!(arr[0]["enabled"], true);
}
