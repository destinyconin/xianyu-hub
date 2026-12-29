//! 内置 OpenAPI 3.0.3 接口文档（`GET /openapi.json`）。

use axum::Json;
use serde_json::{json, Map, Value};

pub async fn openapi_json() -> Json<Value> {
    let mut paths = Map::new();
    let mut add = |path: &str, spec: Value| {
        paths.insert(path.to_owned(), spec);
    };

    add("/", json!({ "get": { "summary": "内嵌 Web 可视化管理控制台（免鉴权）", "security": [] } }));
    add("/healthz", json!({ "get": { "summary": "健康检查（免鉴权）", "security": [] } }));
    add("/openapi.json", json!({ "get": { "summary": "[管理员] OpenAPI 3.0 文档" } }));

    // 认证与用户自助
    add("/api/v1/auth/login", json!({ "post": { "summary": "用户名密码登录（下发 HttpOnly Session Cookie）", "security": [] } }));
    add("/api/v1/auth/register", json!({ "post": { "summary": "凭管理员邀请码注册普通用户账号（无有效邀请码禁止注册）", "security": [] } }));
    add("/api/v1/auth/logout", json!({ "post": { "summary": "登出并吊销当前会话", "security": [] } }));
    add("/api/v1/auth/me", json!({ "get": { "summary": "获取当前登录用户信息与权限角色" } }));
    add("/api/v1/auth/password", json!({ "post": { "summary": "修改当前用户密码并吊销其他设备会话" } }));

    // 管理员专属：用户与邀请码管理
    add(
        "/api/v1/admin/users",
        json!({
            "get": { "summary": "[管理员] 查询全部用户列表及统计" },
            "post": { "summary": "[管理员] 直接创建用户或管理员账号" }
        }),
    );
    add(
        "/api/v1/admin/users/{id}",
        json!({
            "patch": { "summary": "[管理员] 更新用户状态（启用/禁用）、角色或资料" },
            "delete": { "summary": "[管理员] 删除用户账号" }
        }),
    );
    add("/api/v1/admin/users/{id}/reset-password", json!({ "post": { "summary": "[管理员] 重置用户密码并踢下线" } }));
    add(
        "/api/v1/admin/invites",
        json!({
            "get": { "summary": "[管理员] 查看全部邀请码及核销记录" },
            "post": { "summary": "[管理员] 生成单个或批量注册邀请码" }
        }),
    );
    add("/api/v1/admin/invites/{id}/revoke", json!({ "post": { "summary": "[管理员] 作废指定邀请码" } }));
    add("/api/v1/admin/invites/{id}", json!({ "delete": { "summary": "[管理员] 删除指定邀请码" } }));

    // 业务管理（均按用户归属隔离，管理员可全局管理）
    add("/ws/events", json!({ "get": { "summary": "WebSocket 实时状态/发货/回复事件流（基于 Session Cookie 鉴权并按用户过滤）" } }));
    add("/api/v1/stats/overview", json!({ "get": { "summary": "总览统计（在线状态、今日发货数、卡密库存、异常待处理订单、未读告警）" } }));
    add("/api/v1/alerts", json!({ "get": { "summary": "查询告警日志" } }));
    add("/api/v1/alerts/{id}/ack", json!({ "post": { "summary": "确认告警" } }));
    add("/api/v1/qr/capabilities", json!({ "get": { "summary": "查询真实闲鱼扫码 Sidecar 状态" } }));
    add("/api/v1/qr/start", json!({ "post": { "summary": "通过 Sidecar 发起真实闲鱼扫码登录" } }));
    add("/api/v1/qr/{token}", json!({ "get": { "summary": "轮询扫码状态，确认后签发一次性 login_ticket" } }));
    add(
        "/api/v1/accounts",
        json!({
            "get": { "summary": "账号列表（脱敏代理，合并实时运行状态）" },
            "post": { "summary": "新增真实闲鱼 Web 协议账号（Cookie/代理 AES-256-GCM 静态加密）" }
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
    add("/api/v1/accounts/{id}/qr/start", json!({ "post": { "summary": "为已有账号发起真实 Sidecar 扫码续期" } }));
    add("/api/v1/accounts/{id}/qr/{token}", json!({ "get": { "summary": "轮询扫码状态，确认后自动加密落库并热重载" } }));
    add("/api/v1/accounts/{id}/items", json!({ "get": { "summary": "查询账号下已配置的商品档案与 SKU 列表" } }));
    add("/api/v1/accounts/{id}/items/sync", json!({ "post": { "summary": "同步账号在售商品列表及全部 SKU 明细" } }));
    add(
        "/api/v1/accounts/{id}/items/{item_id}",
        json!({
            "put": { "summary": "新增/更新商品档案、RAG 知识与确认语句配置" },
            "patch": { "summary": "局部切换单商品自动发货/自动回复/AI/自动擦亮开关" }
        }),
    );
    add("/api/v1/accounts/{id}/items/{item_id}/detail", json!({ "get": { "summary": "获取商品完整详情与全部 SKU ID/规格明细" } }));
    add("/api/v1/accounts/{id}/items/{item_id}/polish", json!({ "post": { "summary": "擦亮指定商品" } }));
    add("/api/v1/items", json!({ "get": { "summary": "跨账号查询已同步商品与 SKU 列表" } }));
    add(
        "/api/v1/card-groups",
        json!({
            "get": { "summary": "卡密分组及库存统计列表" },
            "post": { "summary": "新建卡密分组" }
        }),
    );
    add(
        "/api/v1/card-groups/{id}",
        json!({
            "patch": { "summary": "更新卡密分组名称、描述或低库存阈值" },
            "delete": { "summary": "删除无绑定/无历史出卡的卡密分组" }
        }),
    );
    add("/api/v1/card-groups/{id}/import", json!({ "post": { "summary": "批量导入卡密（支持盲索引去重或重复导入指定次数，静态加密）" } }));
    add("/api/v1/card-groups/{id}/keys", json!({ "get": { "summary": "分页查询分组内卡密（默认脱敏，可选 reveal=true 查看明文）" } }));
    add("/api/v1/card-groups/{id}/keys/cleanup", json!({ "post": { "summary": "批量清理分组内已发出/已作废卡密" } }));
    add("/api/v1/card-keys/{id}", json!({ "delete": { "summary": "删除单张已发出或已作废卡密" } }));
    add("/api/v1/card-keys/{id}/reveal", json!({ "get": { "summary": "按需解密查看单张卡密明文" } }));
    add("/api/v1/card-keys/{id}/void", json!({ "post": { "summary": "作废单张未发出卡密" } }));
    add(
        "/api/v1/bindings",
        json!({
            "get": { "summary": "查询商品/SKU 发货绑定列表" },
            "put": { "summary": "新增/更新商品+SKU 发货源绑定（卡密池/固定内容/外部 API）" }
        }),
    );
    add("/api/v1/bindings/{id}", json!({ "delete": { "summary": "删除商品/SKU 发货绑定" } }));
    add("/api/v1/orders", json!({ "get": { "summary": "查询发货订单流水" } }));
    add("/api/v1/orders/{order_id}", json!({ "get": { "summary": "查看单个订单详情及发货尝试审计记录" } }));
    add("/api/v1/orders/{order_id}/retry", json!({ "post": { "summary": "手动触发幂等补发（只重发原绑定卡密/快照）" } }));
    add("/api/v1/orders/{order_id}/rate", json!({ "post": { "summary": "手动对订单买家发表好评（支持自定义文案）" } }));
    add("/api/v1/orders/{order_id}/red-flower", json!({ "post": { "summary": "手动向订单买家发送求小红花互动卡片" } }));
    add("/api/v1/post-actions", json!({ "get": { "summary": "查询自动好评与自动求小红花执行记录" } }));
    add("/api/v1/reconcile/run", json!({ "post": { "summary": "[管理员] 手动触发一轮补偿拉单与卡单恢复" } }));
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
    add("/api/v1/conversations/{account_id}/{session_id}/messages", json!({ "get": { "summary": "查询单会话历史聊天记录（最近 100 条）" } }));
    add("/api/v1/conversations/{account_id}/{session_id}/auto-reply", json!({ "post": { "summary": "开关单会话自动托管或设置人工接管冷却" } }));

    Json(json!({
        "openapi": "3.0.3",
        "info": {
            "title": "xianyu-hub API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "闲鱼多账号自动化可视化管理平台（含邀请码注册用户系统、管理员用户管理、真实闲鱼 Web 协议、自动卡密发货与智能客服）"
        },
        "components": {
            "securitySchemes": {
                "SessionCookie": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": "xh_session"
                },
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer"
                }
            }
        },
        "security": [{ "SessionCookie": [] }, { "BearerAuth": [] }],
        "paths": Value::Object(paths)
    }))
}
