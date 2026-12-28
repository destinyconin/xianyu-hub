//! 内置 OpenAPI 3.0.3 接口文档（`GET /openapi.json`）。

use axum::Json;
use serde_json::{json, Map, Value};

pub async fn openapi_json() -> Json<Value> {
    let mut paths = Map::new();
    let mut add = |path: &str, spec: Value| {
        paths.insert(path.to_owned(), spec);
    };

    add("/", json!({ "get": { "summary": "内嵌 Web 管理后台入口（免鉴权）", "security": [] } }));
    add("/healthz", json!({ "get": { "summary": "健康检查（免鉴权）", "security": [] } }));
    add("/openapi.json", json!({ "get": { "summary": "OpenAPI 3.0 文档（免鉴权）", "security": [] } }));
    add("/ws/events", json!({ "get": { "summary": "WebSocket 实时状态/发货/回复事件流（支持 ?token= 鉴权）" } }));
    add("/api/v1/stats/overview", json!({ "get": { "summary": "总览统计（在线状态、今日发货数、卡密库存、待处理异常单、未读告警）" } }));
    add("/api/v1/alerts", json!({ "get": { "summary": "查询告警日志" } }));
    add("/api/v1/alerts/{id}/ack", json!({ "post": { "summary": "确认告警" } }));
    add("/api/v1/qr/capabilities", json!({ "get": { "summary": "查询扫码登录 Sidecar 启用状态与能力" } }));
    add("/api/v1/qr/start", json!({ "post": { "summary": "发起闲鱼扫码登录（支持新建账号前扫码，兼容 sidecar 与 mock 演示）" } }));
    add("/api/v1/qr/{token}", json!({ "get": { "summary": "轮询扫码状态，确认后返回一次性 login_ticket 与提取的用户 ID/昵称/Cookie 字段摘要" } }));
    add("/api/v1/mock/qr/{token}/action", json!({ "post": { "summary": "[Mock 调试] 模拟手机扫码/确认/过期" } }));
    add(
        "/api/v1/accounts",
        json!({
            "get": { "summary": "账号列表（脱敏代理，合并实时运行状态）" },
            "post": { "summary": "新增账号（Cookie/代理自动 AES-256-GCM 静态加密）" }
        }),
    );
    add(
        "/api/v1/accounts/{id}",
        json!({
            "patch": { "summary": "更新账号配置并热重载 Actor" },
            "delete": { "summary": "停止并删除账号" }
        }),
    );
    add("/api/v1/accounts/{id}/start", json!({ "post": { "summary": "启动账号或从 RiskPaused/Paused 恢复" } }));
    add("/api/v1/accounts/{id}/pause", json!({ "post": { "summary": "暂停账号并断开 WS" } }));
    add("/api/v1/accounts/{id}/messages", json!({ "post": { "summary": "人工代发消息（同步激活人工接管冷却）" } }));
    add("/api/v1/accounts/{id}/qr/start", json!({ "post": { "summary": "发起 Sidecar 扫码登录" } }));
    add("/api/v1/accounts/{id}/qr/{token}", json!({ "get": { "summary": "轮询扫码状态，确认后自动加密落库并热重载" } }));
    add("/api/v1/accounts/{id}/items", json!({ "get": { "summary": "查询账号下已配置的商品档案列表" } }));
    add("/api/v1/accounts/{id}/items/{item_id}", json!({ "put": { "summary": "新增/更新商品档案、RAG 知识与确认语句配置" } }));
    add(
        "/api/v1/card-groups",
        json!({
            "get": { "summary": "卡密分组及库存统计列表" },
            "post": { "summary": "新建卡密分组" }
        }),
    );
    add("/api/v1/card-groups/{id}", json!({ "delete": { "summary": "删除空卡密分组" } }));
    add("/api/v1/card-groups/{id}/import", json!({ "post": { "summary": "批量导入卡密（去空 + 批内/库内盲索引去重）" } }));
    add("/api/v1/card-groups/{id}/keys", json!({ "get": { "summary": "分页查询分组内卡密（默认打码脱敏）" } }));
    add("/api/v1/card-keys/{id}/void", json!({ "post": { "summary": "作废单张未发出卡密" } }));
    add(
        "/api/v1/bindings",
        json!({
            "get": { "summary": "查询商品/SKU 发货绑定列表" },
            "put": { "summary": "新增/更新商品+SKU 发货源绑定（卡密池/固定内容/外部 API）" }
        }),
    );
    add("/api/v1/bindings/{id}", json!({ "delete": { "summary": "删除商品/SKU 发货绑定" } }));
    add("/api/v1/orders", json!({ "get": { "summary": "查询发货订单流水（支持 ?attention=true 筛选异常待处理订单）" } }));
    add("/api/v1/orders/{order_id}", json!({ "get": { "summary": "查看单个订单详情及发货尝试审计记录" } }));
    add("/api/v1/orders/{order_id}/retry", json!({ "post": { "summary": "手动触发幂等补发（只重发原绑定卡密/快照）" } }));
    add("/api/v1/reconcile/run", json!({ "post": { "summary": "手动触发一轮补偿拉单与卡单恢复" } }));
    add(
        "/api/v1/rules",
        json!({
            "get": { "summary": "查询自动回复规则" },
            "post": { "summary": "新建商品专属/关键词/正则回复规则" }
        }),
    );
    add(
        "/api/v1/rules/{id}",
        json!({
            "patch": { "summary": "更新回复规则" },
            "delete": { "summary": "删除回复规则" }
        }),
    );
    add(
        "/api/v1/knowledge",
        json!({
            "get": { "summary": "查询轻量 RAG 知识片段" },
            "post": { "summary": "新增知识片段" }
        }),
    );
    add("/api/v1/knowledge/{id}", json!({ "delete": { "summary": "删除知识片段" } }));
    add("/api/v1/conversations", json!({ "get": { "summary": "查询会话托管状态" } }));
    add("/api/v1/conversations/{account_id}/{session_id}/auto-reply", json!({ "post": { "summary": "开关单会话自动托管或设置人工接管冷却" } }));
    add("/api/v1/mock/accounts/{id}/chat", json!({ "post": { "summary": "[Mock 调试] 注入模拟买家/商家聊天消息" } }));
    add("/api/v1/mock/accounts/{id}/payment", json!({ "post": { "summary": "[Mock 调试] 模拟买家付款（支持 pushes>1 模拟重复推送）" } }));
    add("/api/v1/mock/accounts/{id}/refund", json!({ "post": { "summary": "[Mock 调试] 模拟买家退款" } }));
    add("/api/v1/mock/accounts/{id}/risk", json!({ "post": { "summary": "[Mock 调试] 注入 Token 失效或风控挑战（滑块/人脸）" } }));
    add("/api/v1/mock/accounts/{id}/fault", json!({ "post": { "summary": "[Mock 调试] 注入临时发消息/确认发货故障（测试重试与手动补发）" } }));
    add("/api/v1/mock/accounts/{id}/outbox", json!({ "get": { "summary": "[Mock 调试] 查看模拟客户端发出的消息与发货记录" } }));

    Json(json!({
        "openapi": "3.0.3",
        "info": {
            "title": "xianyu-hub Admin API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "闲鱼多账号自动化管理工具（自动卡密发货 + 分层智能客服）REST & WebSocket 管理接口"
        },
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer"
                }
            }
        },
        "security": [{ "BearerAuth": [] }],
        "paths": Value::Object(paths)
    }))
}
