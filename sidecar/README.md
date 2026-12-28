# 闲鱼扫码登录 Sidecar（Patchright / Playwright）

轻量级外部浏览器服务，与 Rust 主程序通过 HTTP JSON 解耦通信，负责：
- 弹出闲鱼登录二维码并回传 Base64 PNG 给管理后台；
- 按账号独立代理隔离出口 IP，避免扫码 IP 与长连接 IP 漂移；
- 扫码确认后自动采集 `Cookie`（含 `unb` / `cookie2` / `_m_h5_tk` 等）、平台用户 ID 与闲鱼昵称并回传 Rust 主程序加密入库；
- 定时或手动刷新登录态保活。

## 本地启动步骤

```bash
pip install -r sidecar/requirements.txt
playwright install chromium

# 启动扫码服务（如需可视化查看浏览器窗口可加 SIDECAR_HEADLESS=false）
SIDECAR_TOKEN=change-me-sidecar python sidecar/qr_sidecar.py
```

随后在项目根目录 `.env` 中启用 Sidecar 并重启 `xianyu-hub`：

```env
XIANYU_SIDECAR__ENABLED=true
XIANYU_SIDECAR__BASE_URL=http://127.0.0.1:9100
SIDECAR_TOKEN=change-me-sidecar
```

完成后打开管理后台 `http://127.0.0.1:8080/` → **账号管理 → + 新增账号 → 闲鱼扫码登录 → 获取闲鱼登录二维码**，用手机闲鱼 App 扫码确认即可自动获取账号信息与加密凭据。
