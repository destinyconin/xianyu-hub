# xianyu-hub

基于 **Rust + Tokio** 构建的高并发闲鱼多账号自动化管理工具（**强幂等自动卡密发货 + 6 层责任链智能客服 + 自动好评与求小红花 + 独立代理风控熔断 + Apple 风格 Web/移动端控制台 + Windows 本地安装版 EXE**）。

## 核心特性

- **极致轻量与高并发**：Tokio 异步运行时，单机低内存托管多账号长连接，每个账号独立 `Actor`、独立代理（直连 / HTTP / SOCKS5h）、独立 `governor` 令牌桶限流与拟人化随机延时。
- **零重复发货 / 零漏发（强幂等）**：
  - `delivery_records.order_id` 唯一索引 + 租约锁 + 乐观锁 CAS；
  - 单事务原子锁定并扣减卡密（SQLite WAL `BEGIN IMMEDIATE` / PostgreSQL `FOR UPDATE SKIP LOCKED`）；
  - 发送失败绝不重分配新卡密，后台 `Reconciler` 补偿轮询器补漏 WS 漏推并按进度断点幂等重试；
  - 支持单商品开启/关闭自动发货、多 SKU 独立绑定、**卡密池（含眼睛显隐、删除/清理与重复次数导入）**、**固定内容复用**、**外部 Webhook/API（双向 HMAC-SHA256 签名）** 与**发货确认语句防刷**。
- **自动好评与自动求小红花**：
  - 买家评价后自动延迟指定秒数（默认 10 秒）发送自定义好评文案；
  - 支持发货后或确认收货后自动向买家发送「求小红花」；
  - 支持在订单流水页随时手动触发好评与求小红花。
- **6 层责任链智能客服**：人工接管冷却（默认 30 分钟）→ 发货确认词拦截 → 商品专属规则 → 商品级/全局关键词与正则 → OpenAI 兼容 LLM + 轻量 RAG（带单会话轮次上限）→ 默认兜底回复。
- **风控熔断与多渠道告警**：Cookie 失效 / 滑块 / 人脸 / 连续报错达阈值立即置为 `RiskPaused`、断开 WS，并经由 Bark / 飞书 / 钉钉 / 企业微信 / 通用 Webhook 推送告警。
- **静态加密与多用户邀请制**：Cookie、代理密码、未发卡密与外部密钥经 HKDF + AES-256-GCM（字段级 AAD）静态加密；支持管理员发放邀请码注册、多用户资源隔离与实时会话吊销。
- **Windows 本地安装版 EXE（`XianyuHub-Setup-v0.1.2.exe`）**：
  - **100% 本地数据存储**：所有账号 Cookie、商品、卡密、订单流水、规则与加密主密钥均保存在用户本机 `%LOCALAPPDATA%\XianyuHub\data`，绝不上传业务数据；
  - **中心邀请码注册与鉴权**：仅邀请码注册与账号认证通过 HTTPS 连接中心服务器（默认 `https://yubot.xxbot.org`）；新电脑首次打开直达「邀请码注册」页，凭管理员邀请码注册后再登录进入本地系统；
  - **本地运行环境自检与一键安装**：原生独立桌面应用窗口运行（基于 Windows WebView2），自动检测 WebView2 运行时、Python 3、本地闲鱼扫码组件与可选 Playwright 内核，缺失时支持一键下载安装（免管理员权限，安装后无需重启立即热启用扫码登录）。

## Workspace 目录结构

```text
xianyu-hub/
├── Cargo.toml
├── Dockerfile / docker-compose.yml
├── desktop/                     # Windows EXE 交叉编译 Dockerfile、NSIS 安装脚本与说明
├── .github/workflows/           # GitHub Actions 自动构建与发布 Windows EXE 安装包
├── migrations/
│   ├── sqlite/                  # SQLite WAL 迁移脚本（0001 ~ 0007）
│   └── postgres/                # PostgreSQL 迁移脚本（0001 ~ 0007）
├── sidecar/                     # 轻量 Python 闲鱼扫码与 Cookie 续期服务（Playwright 可选）
└── crates/
    ├── domain/                  # 强类型 ID、订单/卡密状态机、AES-256-GCM 加密与日志脱敏
    ├── protocol/                # 真实闲鱼（Goofish）Web/MTOP/WS 协议客户端
    ├── storage/                 # SQLite WAL / PostgreSQL 双引擎连接池与迁移执行器
    ├── session-keeper/          # SessionRefresher Trait（手动 Cookie / Sidecar HTTP RPC）
    ├── delivery/                # 自动卡密发货引擎、三种发货源、确认防刷与补偿轮询器
    ├── responder/               # 6 层责任链自动回复引擎与 OpenAI 兼容 LLM+RAG
    ├── notifier/                # Bark / 飞书 / 钉钉 / 企业微信 / Webhook 告警中枢
    ├── supervisor/              # 多账号 Actor 调度、自动好评/求小红花、限流与风控熔断器
    └── server/                  # Axum REST/WS API、桌面本地版运行时、内嵌 Web 控制台
```

## 快速开始

### 1. Windows 本地安装版（推荐个人电脑直接使用）

1. 从 Releases 下载并运行 `XianyuHub-Setup-v0.1.2.exe`；
2. 安装完成后双击桌面「Xianyu Hub」图标启动（自动以独立应用窗口打开）；
3. 首次打开进入「邀请码注册」页，输入中心服务器管理员提供的邀请码完成注册；
4. 注册完成后使用账号密码登录进入本地控制台；
5. 如需扫码登录闲鱼账号，点击右上角「运行环境」一键安装缺失的 Python 与扫码组件即可立即使用。

自行通过 Docker 交叉编译 Windows 安装包：

```bash
docker build -f desktop/Dockerfile.windows --output type=local,dest=./dist .
# 产物输出至 ./dist/XianyuHub-Setup-v0.1.2.exe 与 ./dist/SHA256SUMS.txt
```

### 2. VPS 服务端 Docker Compose 部署

```bash
cp .env.example .env
# 填入 MASTER_KEY、ADMIN_PASSWORD、SIDECAR_TOKEN 后启动：
docker compose up -d --build
```

### 3. 本地开发运行与测试

```bash
cargo check --workspace --all-targets
cargo test --workspace
```
