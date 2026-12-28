# xianyu-hub

基于 **Rust + Tokio** 构建的高并发闲鱼多账号自动化管理工具（**强幂等自动卡密发货 + 6 层责任链智能客服 + 独立代理风控熔断 + 内嵌 Web 管理台**）。

## 核心特性

- **极致轻量与高并发**：Tokio 异步运行时，单机低内存托管多账号长连接，每个账号独立 `Actor`、独立代理（直连 / HTTP / SOCKS5h）、独立 `governor` 令牌桶限流与拟人化随机延时。
- **零重复发货 / 零漏发（强幂等）**：
  - `delivery_records.order_id` 唯一索引 + 租约锁 + 乐观锁 CAS；
  - 单事务原子锁定并扣减卡密（SQLite WAL `BEGIN IMMEDIATE` / PostgreSQL `FOR UPDATE SKIP LOCKED`）；
  - 发送失败绝不重分配新卡密，后台 `Reconciler` 补偿轮询器补漏 WS 漏推并按进度断点幂等重试；
  - 支持 **卡密池（一单一码/多码）**、**固定内容复用**、**外部 Webhook/API（双向 HMAC-SHA256 签名）** 三种发货源及**发货确认语句防刷**。
- **6 层责任链智能客服**：人工接管冷却（默认 30 分钟）→ 发货确认词拦截 → 商品专属规则 → 商品级/全局关键词与正则 → OpenAI 兼容 LLM + 轻量 RAG（带单会话轮次上限）→ 默认兜底回复。
- **风控熔断与多渠道告警**：Cookie 失效 / 滑块 / 人脸 / 连续报错达阈值立即置为 `RiskPaused`、断开 WS，并经由 Bark / 飞书 / 钉钉 / 企业微信 / 通用 Webhook 推送告警。
- **静态加密与日志脱敏**：Cookie、代理密码、未发卡密与外部密钥经 HKDF + AES-256-GCM（字段级 AAD）静态加密，卡密采用 HMAC 盲索引去重；日志全局正则脱敏。
- **开箱即用 Web 管理台**：零外部 CDN 依赖静态嵌入二进制，挂载于 `/`，支持实时 WebSocket 状态推送、闲鱼扫码登录新增账号与全链路 Mock 调试台。

## Workspace 目录结构

```text
xianyu-hub/
├── Cargo.toml
├── Dockerfile / docker-compose.yml
├── .env.example / config.example.toml
├── migrations/
│   ├── sqlite/0001_init.sql
│   └── postgres/0001_init.sql
├── sidecar/                     # 可选轻量 Python (Patchright/Playwright) 闲鱼扫码与保活服务
└── crates/
    ├── domain/                  # 强类型 ID、订单/卡密状态机、AES-256-GCM 加密与日志脱敏
    ├── protocol/                # XianyuProtocol Trait、MockXianyuClient 与 WebXianyuClient 插件骨架
    ├── storage/                 # SQLite WAL / PostgreSQL 双引擎连接池与迁移执行器
    ├── session-keeper/          # SessionRefresher Trait（手动 Cookie / Sidecar HTTP RPC）
    ├── delivery/                # 自动卡密发货引擎、三种发货源、确认防刷与补偿轮询器
    ├── responder/               # 6 层责任链自动回复引擎与 OpenAI 兼容 LLM+RAG
    ├── notifier/                # Bark / 飞书 / 钉钉 / 企业微信 / Webhook 告警中枢
    ├── supervisor/              # 多账号 Actor 调度、独立限流与风控熔断器
    └── server/                  # Axum REST/WS API、内嵌 Web 管理台（web/）与优雅停机
```

## 快速开始

### 1. 本地运行（SQLite WAL 零依赖）

```bash
# 生成 32 字节主密钥
cargo run --bin xianyu-hub -- generate-key

# 复制环境变量模板并填入 MASTER_KEY 与 ADMIN_TOKEN
cp .env.example .env

# 启动服务（自动建表与迁移）
cargo run --bin xianyu-hub -- serve
```

浏览器打开 **http://127.0.0.1:8080/**，输入 `ADMIN_TOKEN` 即可进入管理后台（接口文档位于 `/openapi.json`）。进入「Mock 调试台」点击「⚡ 一键初始化测试闭环环境」可立即体验自动回复、并发防重发卡、异常手动补发与风控熔断。

### 2. Docker Compose 部署

```bash
cp .env.example .env
# 单机 SQLite WAL 模式：
docker compose up -d --build

# 切换 PostgreSQL 16 模式（需同步修改 .env 中 DATABASE_URL）：
docker compose --profile postgres up -d --build
```

### 3. 开启真实闲鱼扫码登录（可选 Sidecar）

参见 [`sidecar/README.md`](sidecar/README.md)。

### 4. 对接真实闲鱼 Web 协议

`crates/protocol/src/web/` 已完整封装独立代理连接、Cookie Jar、WS 心跳/ACK/超时与重连逻辑，并将平台具体协议隔离在 4 个插件点：
- `crates/protocol/src/web/endpoints.rs`（接口路径与 WS URL）
- `crates/protocol/src/web/sign.rs`（`SignProvider` 签名实现）
- `crates/protocol/src/web/codec.rs`（`WsCodec` 帧编解码实现）
- `crates/protocol/src/web/parse.rs`（订单与 Token 响应字段解析）

## 运行测试

```bash
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
