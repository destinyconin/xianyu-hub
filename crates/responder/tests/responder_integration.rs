use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xh_delivery::{DeliveryEngine, DeliveryEngineConfig, DeliveryRepo, UpsertBindingInput};
use xh_domain::crypto::Crypto;
use xh_domain::delivery::DeliverySourceType;
use xh_domain::ids::{AccountId, BuyerId, ItemId, MessageId, OrderId, SessionId};
use xh_domain::reply::{MatchType, ReplyLayer, ReplySource};
use xh_domain::secret::SecretString;
use xh_domain::time::{Clock, ManualClock};
use xh_protocol::mock::{sample_order, MockXianyuClient};
use xh_protocol::{ChatMessage, MessageContent, OrderPaidEvent};
use xh_responder::{
    CreateRuleInput, DefaultReplyConfig, IncomingChatContext, LlmClientConfig, ReplyDecision,
    ResponderConfig, ResponderEngine, ResponderRepo, SuppressReason,
};
use xh_storage::{DatabaseConfig, DbPool};

fn make_chat(
    msg_id: &str,
    session_id: &str,
    sender_id: &str,
    item_id: Option<&str>,
    text: &str,
    is_self: bool,
    sent_at: i64,
) -> ChatMessage {
    ChatMessage {
        message_id: MessageId::new(msg_id),
        session_id: SessionId::new(session_id),
        sender_id: BuyerId::new(sender_id),
        sender_nick: Some("测试买家".into()),
        item_id: item_id.map(ItemId::new),
        content: MessageContent::Text(text.to_owned()),
        sent_at_ms: sent_at,
        is_self,
    }
}

/// 完整验证 6 层责任链严格优先级、动态变量渲染、人工接管冷却、发货确认词拦截、
/// OpenAI 兼容 LLM+RAG 与轮次限制、兜底冷却、以及 WS 消息去重。
#[tokio::test]
async fn full_six_layer_chain_priority_rag_and_takeover() {
    let dir = TempDir::new().unwrap();
    let pool = DbPool::connect(&DatabaseConfig::sqlite_file(&dir.path().join("resp.db")))
        .await
        .unwrap();
    let sqlite = pool.as_sqlite().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let ts = clock.now_ms();

    let acc_id: i64 = sqlx::query_scalar(
        "INSERT INTO accounts (name, protocol_kind, auto_reply_enabled, auto_delivery_enabled, ai_enabled, created_at, updated_at) \
         VALUES ('shop-ai', 'mock', TRUE, TRUE, TRUE, ?, ?) RETURNING id",
    )
    .bind(ts)
    .bind(ts)
    .fetch_one(sqlite)
    .await
    .unwrap();
    let account_id = AccountId(acc_id);

    // 写入商品档案（开启确认语句防刷 + RAG 专属知识）
    sqlx::query(
        "INSERT INTO items \
         (account_id, item_id, title, description, knowledge, ai_enabled, auto_reply_enabled, \
          auto_delivery_enabled, require_confirmation, confirmation_prompt, confirmation_keywords, created_at, updated_at) \
         VALUES (?, 'item-1', '网易云月卡', '官方直充月卡', '兑换地址：https://music.example.com/redeem', TRUE, TRUE, TRUE, TRUE, '请回复【确认收货】提取卡密', '[\"确认收货\"]', ?, ?)",
    )
    .bind(acc_id)
    .bind(ts)
    .bind(ts)
    .execute(sqlite)
    .await
    .unwrap();

    // 写入 RAG 知识片段
    sqlx::query(
        "INSERT INTO knowledge_snippets (account_id, item_id, title, content, keywords, enabled, created_at, updated_at) \
         VALUES (?, 'item-1', '有效期说明', '卡密自发货日起 30 天内有效，请尽快激活。', '有效期,过期,多久', TRUE, ?, ?)",
    )
    .bind(acc_id)
    .bind(ts)
    .bind(ts)
    .execute(sqlite)
    .await
    .unwrap();

    // 初始化发货引擎并准备 1 张卡密 + 1 笔待确认订单
    let crypto = Crypto::from_master_key(&[3u8; 32]);
    let delivery = DeliveryEngine::new(
        DeliveryRepo::new(pool.clone(), crypto),
        DeliveryEngineConfig::default(),
    )
    .with_clock(clock.clone());
    let grp = delivery.create_card_group("music", None, 1).await.unwrap();
    delivery
        .import_cards(grp.id, &["MUSIC-CARD-888".into()], None)
        .await
        .unwrap();
    delivery
        .upsert_binding(&UpsertBindingInput {
            account_id: acc_id,
            item_id: "item-1".into(),
            sku_key: String::new(),
            source_type: DeliverySourceType::CardPool,
            card_group_id: Some(grp.id),
            keys_per_unit: 1,
            fixed_content: None,
            fixed_image_url: None,
            external_api_url: None,
            external_api_secret: None,
            external_timeout_ms: None,
            message_template: "卡密：{card_keys}".into(),
            enabled: true,
        })
        .await
        .unwrap();

    let mock = Arc::new(MockXianyuClient::new(account_id));
    let mut ord = sample_order("ORD-RESP-1", "buyer-1", "item-1", 1);
    ord.sku_name = Some("30天会员".into());
    mock.upsert_order(ord);
    delivery
        .handle_order_paid(
            account_id,
            mock.as_ref(),
            &OrderPaidEvent {
                order_id: OrderId::new("ORD-RESP-1"),
                buyer_id: Some(BuyerId::new("buyer-1")),
                session_id: Some(SessionId::new("s-buyer-1")),
                item_id: Some(ItemId::new("item-1")),
                paid_at_ms: Some(ts),
            },
        )
        .await
        .unwrap();

    // 启动本地模拟 OpenAI 兼容服务端，验证 RAG 知识注入与最大轮次拦截
    let llm_calls = Arc::new(AtomicUsize::new(0));
    let llm_calls_srv = llm_calls.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let calls = llm_calls_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]);
                let (_, body) = raw.split_once("\r\n\r\n").unwrap_or(("", ""));
                let req_json: serde_json::Value = serde_json::from_str(body).unwrap();
                let sys_prompt = req_json["messages"][0]["content"].as_str().unwrap();
                // 确认 System Prompt 同时注入了商品专属知识与 RAG 知识片段
                assert!(sys_prompt.contains("music.example.com/redeem"), "{sys_prompt}");
                assert!(sys_prompt.contains("30 天内有效"), "{sys_prompt}");
                calls.fetch_add(1, Ordering::SeqCst);

                let resp_body =
                    r#"{"choices":[{"message":{"role":"assistant","content":"卡密自发货日起30天内有效哦~"}}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let repo = ResponderRepo::new(pool.clone());
    // 添加规则：故意给 keyword 更小优先级数值（1），验证 item_exclusive（优先级 50）依然优先！
    repo.create_rule(
        &CreateRuleInput {
            account_id: Some(acc_id),
            item_id: None,
            layer: ReplyLayer::Keyword,
            match_type: MatchType::Contains,
            pattern: "怎么用".into(),
            reply_content: "全局通用回答".into(),
            reply_image_url: None,
            priority: 1,
            enabled: true,
        },
        ts,
    )
    .await
    .unwrap();
    let exclusive_rule = repo
        .create_rule(
            &CreateRuleInput {
                account_id: Some(acc_id),
                item_id: Some("item-1".into()),
                layer: ReplyLayer::ItemExclusive,
                match_type: MatchType::Contains,
                pattern: "怎么用".into(),
                reply_content: "你好{buyer_nick}，{item_title}({sku_name})状态={order_status}，请前往官网兑换".into(),
                reply_image_url: None,
                priority: 50,
                enabled: true,
            },
            ts,
        )
        .await
        .unwrap();
    repo.create_rule(
        &CreateRuleInput {
            account_id: None,
            item_id: None,
            layer: ReplyLayer::Keyword,
            match_type: MatchType::Regex,
            pattern: r"(?i)^price\s*\?$".into(),
            reply_content: "拍下就是页面标价哦".into(),
            reply_image_url: None,
            priority: 10,
            enabled: true,
        },
        ts,
    )
    .await
    .unwrap();

    let engine = ResponderEngine::new(
        repo.clone(),
        ResponderConfig {
            llm: LlmClientConfig {
                enabled: true,
                base_url: format!("http://{addr}/v1"),
                model: "gpt-4o-mini".into(),
                api_key: Some(SecretString::new("sk-mock")),
                timeout_ms: 5_000,
                max_tokens: 200,
                temperature: 0.3,
                max_rounds_per_session: 1, // 仅允许 1 轮 AI，便于测试防刷 Token 上限
                context_messages: 6,
                max_rag_snippets: 3,
                ..Default::default()
            },
            default_reply: DefaultReplyConfig {
                enabled: true,
                content: "您好{buyer_nick}，稍后人工为您解答~".into(),
                cooldown_ms: 60_000,
            },
            dedup_cache_capacity: 1000,
        },
    )
    .with_delivery(delivery.clone())
    .with_clock(clock.clone());

    let ctx_for = |msg: ChatMessage| IncomingChatContext {
        account_id,
        account_auto_reply: true,
        account_ai_enabled: true,
        manual_takeover_minutes: 30,
        message: msg,
        protocol: mock.clone(),
    };

    // 1. Layer 2: 买家发送「确认收货」 -> 命中确认词，路由至发货引擎并停止链
    let d1 = engine
        .handle_message(ctx_for(make_chat(
            "m1",
            "s-buyer-1",
            "buyer-1",
            Some("item-1"),
            "确认收货",
            false,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    assert!(matches!(d1, ReplyDecision::DelegatedToDelivery { ref outcomes } if outcomes.len() == 1));
    assert_eq!(mock.sent_texts_to("s-buyer-1").last().unwrap(), "卡密：MUSIC-CARD-888");

    // 0. 重复 message_id 推送必须被去重抑制
    let dup = engine
        .handle_message(ctx_for(make_chat(
            "m1",
            "s-buyer-1",
            "buyer-1",
            Some("item-1"),
            "确认收货",
            false,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    assert_eq!(
        dup,
        ReplyDecision::Suppressed {
            reason: SuppressReason::DuplicateMessage
        }
    );

    // 2. Layer 3 优先于 Layer 4，且动态变量 {buyer_nick}/{item_title}/{sku_name}/{order_status} 渲染准确
    let d2 = engine
        .handle_message(ctx_for(make_chat(
            "m2",
            "s-buyer-1",
            "buyer-1",
            Some("item-1"),
            "请问这个怎么用？",
            false,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    match d2 {
        ReplyDecision::Reply {
            text,
            source,
            matched_rule_id,
            ..
        } => {
            assert_eq!(source, ReplySource::Rule);
            assert_eq!(matched_rule_id, Some(exclusive_rule.id));
            assert_eq!(
                text,
                "你好测试买家，网易云月卡(30天会员)状态=completed，请前往官网兑换"
            );
        }
        other => panic!("expected item_exclusive rule reply, got {other:?}"),
    }

    // 3. Layer 4: 正则全局规则命中
    let d3 = engine
        .handle_message(ctx_for(make_chat(
            "m3",
            "s-buyer-1",
            "buyer-1",
            Some("item-1"),
            "PRICE ?",
            false,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    assert!(matches!(
        d3,
        ReplyDecision::Reply { ref text, source: ReplySource::Rule, .. } if text == "拍下就是页面标价哦"
    ));

    // 4. Layer 5: AI + RAG 命中（第 1 轮，允许调用 LLM）
    let d4 = engine
        .handle_message(ctx_for(make_chat(
            "m4",
            "s-buyer-1",
            "buyer-1",
            Some("item-1"),
            "这个有效期是多久呀？",
            false,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    assert!(matches!(
        d4,
        ReplyDecision::Reply { ref text, source: ReplySource::Ai, .. } if text.contains("30天内有效")
    ));
    assert_eq!(llm_calls.load(Ordering::SeqCst), 1);

    // 5. 第 2 次未命中规则的消息：AI 已达单会话上限(1轮)，不再调 LLM，降级到 Layer 6 默认兜底回复
    let d5 = engine
        .handle_message(ctx_for(make_chat(
            "m5",
            "s-buyer-1",
            "buyer-1",
            Some("item-1"),
            "还有别的有效期说明吗？",
            false,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    assert!(matches!(
        d5,
        ReplyDecision::Reply { ref text, source: ReplySource::Default, .. } if text == "您好测试买家，稍后人工为您解答~"
    ));
    assert_eq!(llm_calls.load(Ordering::SeqCst), 1, "AI round cap must prevent second LLM call");

    // 6. Layer 6 冷却防刷屏：60 秒内再次触发默认回复被抑制，超过 60 秒后恢复
    let d6 = engine
        .handle_message(ctx_for(make_chat(
            "m6",
            "s-buyer-1",
            "buyer-1",
            Some("item-1"),
            "在吗在吗",
            false,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    assert_eq!(
        d6,
        ReplyDecision::Suppressed {
            reason: SuppressReason::DefaultReplyCooldown
        }
    );

    clock.advance_ms(61_000);
    let d7 = engine
        .handle_message(ctx_for(make_chat(
            "m7",
            "s-buyer-1",
            "buyer-1",
            Some("item-1"),
            "有人吗",
            false,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    assert!(matches!(d7, ReplyDecision::Reply { source: ReplySource::Default, .. }));

    // 7. Layer 1: 商家人工介入（is_self = true）-> 激活 30 分钟冷却，期间所有自动回复均被拦截
    let d8 = engine
        .handle_message(ctx_for(make_chat(
            "m8",
            "s-buyer-1",
            "seller-me",
            Some("item-1"),
            "亲我在的，我手动帮你处理",
            true,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    assert_eq!(
        d8,
        ReplyDecision::Suppressed {
            reason: SuppressReason::ManualTakeoverTriggered
        }
    );

    clock.advance_ms(10 * 60_000); // 10 分钟内仍处于人工冷却
    let d9 = engine
        .handle_message(ctx_for(make_chat(
            "m9",
            "s-buyer-1",
            "buyer-1",
            Some("item-1"),
            "怎么用",
            false,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    assert!(matches!(
        d9,
        ReplyDecision::Suppressed {
            reason: SuppressReason::ManualTakeoverActive { .. }
        }
    ));

    // 超过 30 分钟后自动恢复托管
    clock.advance_ms(21 * 60_000);
    let d10 = engine
        .handle_message(ctx_for(make_chat(
            "m10",
            "s-buyer-1",
            "buyer-1",
            Some("item-1"),
            "怎么用",
            false,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    assert!(matches!(d10, ReplyDecision::Reply { source: ReplySource::Rule, .. }));

    // 后台手动永久关闭该会话自动托管
    repo.set_session_auto_reply_disabled(acc_id, "s-buyer-1", true, clock.now_ms())
        .await
        .unwrap();
    let d11 = engine
        .handle_message(ctx_for(make_chat(
            "m11",
            "s-buyer-1",
            "buyer-1",
            Some("item-1"),
            "怎么用",
            false,
            clock.now_ms(),
        )))
        .await
        .unwrap();
    assert_eq!(
        d11,
        ReplyDecision::Suppressed {
            reason: SuppressReason::AutoReplyDisabledForSession
        }
    );
}
