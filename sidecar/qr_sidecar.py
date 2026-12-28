"""
xianyu-hub 轻量级闲鱼扫码与 Cookie 续期 Sidecar（FastAPI + Patchright/Playwright）。

协议与 Rust 端 `crates/session-keeper/src/sidecar.rs` 严格对齐：
  - POST /v1/qr/start          -> 打开闲鱼登录页并截取二维码 PNG (Base64)
  - GET  /v1/qr/{token}        -> 轮询扫码状态，确认后返回 Cookie / xianyu_user_id / nick
  - POST /v1/sessions/refresh  -> 携带已有 Cookie 访问闲鱼首页刷新短期令牌
  - GET  /healthz              -> 健康检查

启动方式：
  pip install -r sidecar/requirements.txt && playwright install chromium
  SIDECAR_TOKEN=change-me python sidecar/qr_sidecar.py
"""

from __future__ import annotations

import asyncio
import base64
import os
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlparse

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

try:
    from patchright.async_api import Browser, BrowserContext, Page, async_playwright
except ImportError:
    from playwright.async_api import Browser, BrowserContext, Page, async_playwright

SIDECAR_TOKEN = os.getenv("SIDECAR_TOKEN", "").strip()
SIDECAR_HOST = os.getenv("SIDECAR_HOST", "127.0.0.1")
SIDECAR_PORT = int(os.getenv("SIDECAR_PORT", "9100"))
HEADLESS = os.getenv("SIDECAR_HEADLESS", "true").lower() not in ("0", "false", "no")
QR_TTL_SECONDS = int(os.getenv("SIDECAR_QR_TTL_SECONDS", "180"))
GOOFISH_URL = os.getenv("SIDECAR_GOOFISH_URL", "https://www.goofish.com/")

app = FastAPI(title="xianyu-hub QR Sidecar", version="0.1.0")


def require_auth(authorization: str | None = Header(default=None)) -> None:
    if not SIDECAR_TOKEN:
        return
    expected = f"Bearer {SIDECAR_TOKEN}"
    if not authorization or not secrets.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="invalid sidecar bearer token")


@dataclass
class QrSession:
    token: str
    status: str  # pending | scanned | confirmed | expired
    expires_at_ms: int
    cookie: str | None = None
    xianyu_user_id: str | None = None
    nick: str | None = None
    context: BrowserContext | None = None


_pw_cm: Any = None
_browser: Browser | None = None
_sessions: dict[str, QrSession] = {}


@app.on_event("startup")
async def on_startup() -> None:
    global _pw_cm, _browser
    _pw_cm = await async_playwright().start()
    _browser = await _pw_cm.chromium.launch(headless=HEADLESS)


@app.on_event("shutdown")
async def on_shutdown() -> None:
    for sess in list(_sessions.values()):
        if sess.context is not None:
            try:
                await sess.context.close()
            except Exception:
                pass
    _sessions.clear()
    if _browser is not None:
        await _browser.close()
    if _pw_cm is not None:
        await _pw_cm.stop()


def parse_proxy(proxy_url: str | None) -> dict[str, str] | None:
    if not proxy_url or proxy_url.strip().lower() in ("", "direct"):
        return None
    u = urlparse(proxy_url.strip())
    scheme = "socks5" if u.scheme == "socks5h" else u.scheme
    server = f"{scheme}://{u.hostname}:{u.port}" if u.port else f"{scheme}://{u.hostname}"
    cfg: dict[str, str] = {"server": server}
    if u.username:
        cfg["username"] = unquote(u.username)
    if u.password:
        cfg["password"] = unquote(u.password)
    return cfg


def extract_user_info(cookies: list[dict[str, Any]]) -> tuple[str, str | None, str | None]:
    relevant = [
        c for c in cookies
        if any(dom in (c.get("domain") or "") for dom in ("goofish.com", "taobao.com", "tmall.com"))
    ] or cookies
    kv: dict[str, str] = {}
    for c in relevant:
        name = (c.get("name") or "").strip()
        val = (c.get("value") or "").strip()
        if name:
            kv[name] = val

    cookie_str = "; ".join(f"{k}={v}" for k, v in kv.items())
    uid = kv.get("unb") or kv.get("uid") or None
    nick_raw = kv.get("dnk") or kv.get("_nk_") or kv.get("lgc") or kv.get("tracknick")
    nick = unquote(nick_raw).strip() if nick_raw else None
    if nick and "\\u" in nick:
        try:
            nick = nick.encode("utf-8").decode("unicode_escape")
        except Exception:
            pass
    return cookie_str, uid, nick


async def find_and_capture_qr(page: Page) -> str:
    """尝试触发登录弹窗并在主页面或登录 iframe 中定位二维码元素截图。"""
    # 尝试点击首页「登录」入口（不同版本文案可能为 登录 / 马上登录）
    for sel in [
        "text=登录",
        "button:has-text('登录')",
        "a:has-text('登录')",
        "[class*='login']",
    ]:
        try:
            loc = page.locator(sel).first
            if await loc.is_visible(timeout=1500):
                await loc.click(timeout=2000)
                await page.wait_for_timeout(1200)
                break
        except Exception:
            continue

    # 若出现密码登录页，尝试切回扫码登录 Tab
    for frame in [page, *page.frames]:
        for switch_sel in ["[class*='qrcode']", "text=扫码登录", "i.icon-qrcode"]:
            try:
                loc = frame.locator(switch_sel).first
                if await loc.is_visible(timeout=800):
                    await loc.click(timeout=1000)
                    await page.wait_for_timeout(800)
                    break
            except Exception:
                continue

    # 在主页面与所有子 iframe 中定位二维码元素（canvas / img）
    qr_selectors = [
        "canvas",
        "img[src*='qrcode']",
        "img[alt*='二维码']",
        "[class*='qrcode-img'] img",
        "[class*='qrcode'] canvas",
        "[class*='qrcode'] img",
    ]
    for frame in [page, *page.frames]:
        for sel in qr_selectors:
            try:
                loc = frame.locator(sel).first
                if await loc.is_visible(timeout=1200):
                    box = await loc.bounding_box()
                    if box and box["width"] >= 100 and box["height"] >= 100:
                        png = await loc.screenshot(type="png")
                        return base64.b64encode(png).decode("ascii")
            except Exception:
                continue

    # 兜底截取当前登录视口，方便用户直接扫码
    png = await page.screenshot(type="png")
    return base64.b64encode(png).decode("ascii")


async def watch_qr_login(sess: QrSession, page: Page) -> None:
    try:
        while int(time.time() * 1000) < sess.expires_at_ms:
            await asyncio.sleep(1.5)
            if sess.context is None:
                return

            cookies = await sess.context.cookies()
            names = {c.get("name") for c in cookies}
            if "unb" in names and "cookie2" in names:
                cookie_str, uid, nick = extract_user_info(cookies)
                # 若 Cookie 中未包含昵称，尝试从页面读取
                if not nick:
                    try:
                        nick = await page.evaluate(
                            """() => {
                                const el = document.querySelector("[class*='nick'], [class*='user-name']");
                                return el ? el.textContent.trim() : null;
                            }"""
                        )
                    except Exception:
                        pass
                sess.cookie = cookie_str
                sess.xianyu_user_id = uid
                sess.nick = nick
                sess.status = "confirmed"
                return

            # 检测是否出现「已扫码请在手机确认」提示
            try:
                for frame in [page, *page.frames]:
                    if await frame.locator("text=扫描成功").first.is_visible(timeout=200):
                        sess.status = "scanned"
                        break
            except Exception:
                pass

        sess.status = "expired"
    except Exception:
        sess.status = "expired"
    finally:
        if sess.context is not None:
            try:
                await sess.context.close()
            except Exception:
                pass
            sess.context = None


class QrStartReq(BaseModel):
    account_id: int = 0
    proxy_url: str | None = None


class RefreshReq(BaseModel):
    account_id: int
    cookie: str
    proxy_url: str | None = None
    user_agent: str | None = None


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/qr/start", dependencies=[Depends(require_auth)])
async def qr_start(req: QrStartReq) -> dict[str, Any]:
    if _browser is None:
        raise HTTPException(status_code=503, detail="browser not initialized")

    proxy = parse_proxy(req.proxy_url)
    ctx = await _browser.new_context(
        proxy=proxy,
        viewport={"width": 1280, "height": 800},
        locale="zh-CN",
    )
    page = await ctx.new_page()
    try:
        await page.goto(GOOFISH_URL, wait_until="domcontentloaded", timeout=25_000)
        await page.wait_for_timeout(1500)
        qr_b64 = await find_and_capture_qr(page)
    except Exception as exc:
        await ctx.close()
        raise HTTPException(status_code=502, detail=f"load goofish login failed: {exc}") from exc

    token = f"qr_{secrets.token_hex(12)}"
    expires_at_ms = int((time.time() + QR_TTL_SECONDS) * 1000)
    sess = QrSession(token=token, status="pending", expires_at_ms=expires_at_ms, context=ctx)
    _sessions[token] = sess
    asyncio.create_task(watch_qr_login(sess, page))

    return {
        "session_token": token,
        "qr_image_base64": qr_b64,
        "qr_url": GOOFISH_URL,
        "expires_at_ms": expires_at_ms,
    }


@app.get("/v1/qr/{session_token}", dependencies=[Depends(require_auth)])
async def qr_poll(session_token: str) -> dict[str, Any]:
    sess = _sessions.get(session_token)
    if sess is None:
        return {"status": "expired"}
    if sess.status == "confirmed":
        _sessions.pop(session_token, None)
        return {
            "status": "confirmed",
            "cookie": sess.cookie,
            "xianyu_user_id": sess.xianyu_user_id,
            "nick": sess.nick,
            "expires_at_ms": int((time.time() + 7 * 86400) * 1000),
        }
    if int(time.time() * 1000) >= sess.expires_at_ms:
        sess.status = "expired"
    return {"status": sess.status}


@app.post("/v1/sessions/refresh", dependencies=[Depends(require_auth)])
async def refresh_session(req: RefreshReq) -> dict[str, Any]:
    if _browser is None:
        raise HTTPException(status_code=503, detail="browser not initialized")

    proxy = parse_proxy(req.proxy_url)
    ctx = await _browser.new_context(
        proxy=proxy,
        user_agent=req.user_agent,
        locale="zh-CN",
    )
    try:
        parsed_cookies = []
        for seg in req.cookie.split(";"):
            if "=" in seg:
                k, v = seg.split("=", 1)
                if k.strip():
                    parsed_cookies.append({
                        "name": k.strip(),
                        "value": v.strip(),
                        "domain": ".goofish.com",
                        "path": "/",
                    })
        if parsed_cookies:
            await ctx.add_cookies(parsed_cookies)
        page = await ctx.new_page()
        await page.goto(GOOFISH_URL, wait_until="domcontentloaded", timeout=25_000)
        await page.wait_for_timeout(2000)
        cookie_str, uid, nick = extract_user_info(await ctx.cookies())
        if not cookie_str:
            raise HTTPException(status_code=401, detail="cookie expired")
        return {
            "cookie": cookie_str,
            "xianyu_user_id": uid,
            "nick": nick,
            "expires_at_ms": int((time.time() + 7 * 86400) * 1000),
        }
    finally:
        await ctx.close()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=SIDECAR_HOST, port=SIDECAR_PORT)
