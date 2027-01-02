"""
xianyu-hub 生产级闲鱼扫码登录与 Cookie 续期 Sidecar（官方 Passport API + 自动人脸核验 + 轻量续期）。

协议与 Rust 端 `crates/session-keeper/src/sidecar.rs` 严格对齐：
  - POST /v1/qr/start          -> 调用 passport.goofish.com 官方接口生成二维码 PNG (Base64)
  - GET  /v1/qr/{token}        -> 轮询扫码状态（pending / scanned / verification_required / confirmed / expired / failed）
  - POST /v1/sessions/refresh  -> 优先走 silentHasLogin.do 轻量 HTTP 续期，必要时回退 Playwright
  - GET  /healthz              -> 健康检查
"""

from __future__ import annotations

import asyncio
import base64
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import hashlib
from io import BytesIO
import ipaddress
import json
import logging
import os
import random
import re
import secrets
import socket
import time
from typing import Any
from urllib.parse import quote, unquote, urljoin, urlparse

from fastapi import Depends, FastAPI, Header, HTTPException
import httpx
from pydantic import BaseModel
import qrcode
import qrcode.constants

try:
    from patchright.async_api import Browser, BrowserContext, async_playwright
except ImportError:
    try:
        from playwright.async_api import Browser, BrowserContext, async_playwright
    except ImportError:
        Browser = Any  # type: ignore[misc,assignment]
        BrowserContext = Any  # type: ignore[misc,assignment]
        async_playwright = None  # type: ignore[assignment]

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("xianyu-sidecar")

SIDECAR_TOKEN = os.getenv("SIDECAR_TOKEN", "").strip()
SIDECAR_HOST = os.getenv("SIDECAR_HOST", "0.0.0.0")
SIDECAR_PORT = int(os.getenv("SIDECAR_PORT", "9100"))
HEADLESS = os.getenv("SIDECAR_HEADLESS", "true").lower() not in ("0", "false", "no")
QR_TTL_SECONDS = int(os.getenv("SIDECAR_QR_TTL_SECONDS", "240"))
FACE_VERIFY_TTL_SECONDS = int(os.getenv("SIDECAR_FACE_VERIFY_TTL_SECONDS", "300"))
MAX_CONCURRENT_SESSIONS = max(1, int(os.getenv("SIDECAR_MAX_SESSIONS", "12")))
GOOFISH_URL = os.getenv("SIDECAR_GOOFISH_URL", "https://www.goofish.com/")

PASSPORT_HOST = "https://passport.goofish.com"
API_MINI_LOGIN = f"{PASSPORT_HOST}/mini_login.htm"
API_GENERATE_QR = f"{PASSPORT_HOST}/newlogin/qrcode/generate.do"
API_QUERY_QR = f"{PASSPORT_HOST}/newlogin/qrcode/query.do"
API_FACE_CHECK = f"{PASSPORT_HOST}/iv/photoVerify/check.do"
API_SILENT_HAS_LOGIN = f"{PASSPORT_HOST}/newlogin/silentHasLogin.do"
API_QUERY_LOGIN_SETTINGS = f"{PASSPORT_HOST}/ac/account/queryLoginSettings.do"
API_SET_LOGIN_SETTINGS = f"{PASSPORT_HOST}/ac/account/setLoginSettings.do"
API_H5_TK = "https://h5api.m.goofish.com/h5/mtop.gaia.nodejs.gaia.idle.data.gw.v2.index.get/1.0/"
API_LOGIN_USER = "https://h5api.m.goofish.com/h5/mtop.taobao.idlemessage.pc.loginuser.get/1.0/"
MTOP_APP_KEY = "34839810"

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
)

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")
_FORBIDDEN_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa")
_TRUSTED_ALIBABA_DOMAINS = (
    "goofish.com",
    "taobao.com",
    "tmall.com",
    "alibaba.com",
    "alipay.com",
    "alicdn.com",
)

_HTTP_TIMEOUT = httpx.Timeout(connect=20.0, read=30.0, write=20.0, pool=30.0)


def _passport_headers(referer: str = f"{PASSPORT_HOST}/") -> dict[str, str]:
    return {
        "User-Agent": DEFAULT_UA,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Connection": "keep-alive",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
        "Origin": PASSPORT_HOST,
        "Referer": referer,
    }


def _mtop_headers() -> dict[str, str]:
    return {
        "User-Agent": DEFAULT_UA,
        "Accept": "application/json",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Origin": "https://www.goofish.com",
        "Referer": "https://www.goofish.com/",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-site",
    }


def _render_qr_base64(content: str) -> str:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(content)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _is_trusted_alibaba_https(url: str) -> bool:
    try:
        u = urlparse(url.strip())
    except Exception:
        return False
    if u.scheme != "https" or not u.hostname:
        return False
    host = u.hostname.lower().rstrip(".")
    return any(host == d or host.endswith(f".{d}") for d in _TRUSTED_ALIBABA_DOMAINS)


def require_auth(authorization: str | None = Header(default=None)) -> None:
    # Fail-Closed：未配置令牌时拒绝一切业务请求
    if not SIDECAR_TOKEN:
        raise HTTPException(status_code=503, detail="sidecar bearer token is not configured")
    expected = f"Bearer {SIDECAR_TOKEN}"
    if not authorization or not secrets.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="invalid sidecar bearer token")


@dataclass
class QrSession:
    token: str
    status: str  # pending | scanned | verification_required | confirmed | expired | failed
    expires_at_ms: int
    proxy_url: str | None = None
    params: dict[str, Any] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    cookie: str | None = None
    xianyu_user_id: str | None = None
    nick: str | None = None
    verify_message: str | None = None
    verify_qr_base64: str | None = None
    verify_url: str | None = None
    fail_reason: str | None = None
    task: asyncio.Task[None] | None = None
    sem_released: bool = False


_pw_cm: Any = None
_browser: Browser | None = None
_browser_lock = asyncio.Lock()
_sessions: dict[str, QrSession] = {}
_reaper_task: asyncio.Task[None] | None = None
_session_sem = asyncio.Semaphore(MAX_CONCURRENT_SESSIONS)
_active_sessions = 0


def _release_session_slot(sess: QrSession) -> None:
    global _active_sessions
    if not sess.sem_released:
        sess.sem_released = True
        _active_sessions = max(0, _active_sessions - 1)
        _session_sem.release()


async def _ensure_browser() -> Browser:
    """按需惰性启动 Chromium（仅在 HTTP 轻量续期失败回退 Playwright 时使用）。"""
    global _pw_cm, _browser
    if async_playwright is None:
        raise HTTPException(
            status_code=503,
            detail="未安装 Playwright 浏览器内核，请在本地「运行环境」中一键安装，或重新扫码更新 Cookie",
        )
    async with _browser_lock:
        if _browser is not None and _browser.is_connected():
            return _browser
        if _pw_cm is None:
            _pw_cm = await async_playwright().start()
        _browser = await _pw_cm.chromium.launch(
            headless=HEADLESS,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-blink-features=AutomationControlled",
            ],
        )
        logger.info("Playwright Chromium lazily initialized (headless=%s)", HEADLESS)
        return _browser


async def _reap_expired_sessions() -> None:
    while True:
        await asyncio.sleep(30)
        now = int(time.time() * 1000)
        stale = [
            tok
            for tok, s in list(_sessions.items())
            if (s.status in ("expired", "failed") and now - s.expires_at_ms > 60_000)
            or (now - s.expires_at_ms > 240_000)
        ]
        for tok in stale:
            sess = _sessions.pop(tok, None)
            if sess is not None:
                if sess.task is not None and not sess.task.done():
                    sess.task.cancel()
                _release_session_slot(sess)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _pw_cm, _browser, _reaper_task
    _reaper_task = asyncio.create_task(_reap_expired_sessions())
    logger.info(
        "xianyu-sidecar initialized (mode=passport_api, max_sessions=%d, qr_ttl=%ds)",
        MAX_CONCURRENT_SESSIONS,
        QR_TTL_SECONDS,
    )
    try:
        yield
    finally:
        if _reaper_task is not None:
            _reaper_task.cancel()
        for sess in list(_sessions.values()):
            if sess.task is not None and not sess.task.done():
                sess.task.cancel()
            _release_session_slot(sess)
        _sessions.clear()
        if _browser is not None:
            await _browser.close()
            _browser = None
        if _pw_cm is not None:
            await _pw_cm.stop()
            _pw_cm = None


app = FastAPI(title="xianyu-hub QR Sidecar", version="2.0.0", lifespan=lifespan)


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NET or ip in _BENCHMARK_NET:
            return True
    return False


def _validate_public_host_sync(host: str, port: int) -> None:
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned:
        raise ValueError("代理主机不能为空")
    try:
        ip = ipaddress.ip_address(cleaned)
        if _is_forbidden_ip(ip):
            raise ValueError("禁止使用内网、回环或云元数据地址作为代理")
        return
    except ValueError as exc:
        if "禁止使用" in str(exc):
            raise

    if "." not in cleaned or cleaned.endswith(_FORBIDDEN_HOST_SUFFIXES):
        raise ValueError("禁止使用内部主机名作为代理")

    try:
        infos = socket.getaddrinfo(cleaned, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"无法解析代理域名: {exc}") from exc

    if not infos:
        raise ValueError("代理域名未解析到有效公网 IP")

    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        addr_str = sockaddr[0].split("%")[0]
        ip = ipaddress.ip_address(addr_str)
        if _is_forbidden_ip(ip):
            raise ValueError("代理域名解析到了禁止访问的内网/保留地址")


async def parse_proxy(proxy_url: str | None) -> tuple[str | None, dict[str, str] | None]:
    """校验代理并防 SSRF，返回 (httpx_proxy_url, playwright_proxy_dict)。"""
    if not proxy_url or proxy_url.strip().lower() in ("", "direct"):
        return None, None
    u = urlparse(proxy_url.strip())
    if u.scheme not in ("http", "https", "socks5", "socks5h"):
        raise HTTPException(status_code=400, detail=f"不支持的代理协议: {u.scheme}")
    if not u.hostname:
        raise HTTPException(status_code=400, detail="代理 URL 缺少主机名")
    port = u.port or (443 if u.scheme == "https" else (1080 if u.scheme.startswith("socks") else 80))

    try:
        await asyncio.to_thread(_validate_public_host_sync, u.hostname, port)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    pw_scheme = "socks5" if u.scheme == "socks5h" else u.scheme
    host_fmt = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    server = f"{pw_scheme}://{host_fmt}:{u.port}" if u.port else f"{pw_scheme}://{host_fmt}"
    pw_cfg: dict[str, str] = {"server": server}
    auth_prefix = ""
    if u.username:
        user_dec = unquote(u.username)
        pw_cfg["username"] = user_dec
        if u.password:
            pass_dec = unquote(u.password)
            pw_cfg["password"] = pass_dec
            auth_prefix = f"{quote(user_dec, safe='')}:{quote(pass_dec, safe='')}@"
        else:
            auth_prefix = f"{quote(user_dec, safe='')}@"

    httpx_scheme = "socks5" if u.scheme == "socks5h" else u.scheme
    httpx_url = f"{httpx_scheme}://{auth_prefix}{host_fmt}:{port}"
    return httpx_url, pw_cfg


def _parse_cookie_str(raw: str) -> dict[str, str]:
    kv: dict[str, str] = {}
    for seg in raw.split(";"):
        if "=" in seg:
            k, v = seg.split("=", 1)
            k = k.strip()
            v = v.strip()
            if k:
                kv[k] = v
    return kv


def _marshal_cookies(kv: dict[str, str]) -> str:
    return "; ".join(
        f"{k}={v}"
        for k, v in kv.items()
        if k and v is not None and k.lower() != "sdksilent" and v.lower() != "deleted"
    )


def _strip_sdk_silent(kv: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in kv.items() if k.lower() != "sdksilent"}


def _parse_exp_ms(kv: dict[str, str], key: str) -> int | None:
    raw = (kv.get(key) or "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _summarize_renewal_cookies(kv: dict[str, str], now_ms: int | None = None) -> str:
    now = now_ms if now_ms is not None else int(time.time() * 1000)
    lgc_exp = _parse_exp_ms(kv, "havana_lgc_exp")
    c3_exp = _parse_exp_ms(kv, "cookie3_bak_exp")
    lgc_h = (lgc_exp - now) // 3_600_000 if lgc_exp is not None else None
    c3_h = (c3_exp - now) // 3_600_000 if c3_exp is not None else None
    has_lgc2 = bool(kv.get("havana_lgc2_0") or kv.get("havana_lgc2_77"))
    return (
        f"cookie2={'cookie2' in kv},"
        f"unb={'unb' in kv},"
        f"havana_lgc2={has_lgc2},"
        f"havana_lgc_exp_h={lgc_h},"
        f"cookie3_bak={'cookie3_bak' in kv},"
        f"cookie3_bak_exp_h={c3_h},"
        f"had_sdkSilent={any(k.lower() == 'sdksilent' for k in kv)}"
    )


def _choose_silent_refresh_modes(
    kv: dict[str, str], now_ms: int | None = None
) -> list[tuple[str, dict[str, str]]]:
    """对齐闲鱼官方 goofish-auto-login/plugin.js：按有效期优先选择 ltl=true 或 skipSessionFilter=true&c2r=true，并互为回退。"""
    now = now_ms if now_ms is not None else int(time.time() * 1000)
    ltl_params = {
        "documentReferer": "https://www.goofish.com/",
        "appName": "xianyu",
        "appEntrance": "xianyu_sdkSilent",
        "fromSite": "0",
        "ltl": "true",
    }
    c2r_params = {
        "documentReferer": "https://www.goofish.com/",
        "appName": "xianyu",
        "appEntrance": "xianyu_sdkSilent",
        "fromSite": "0",
        "skipSessionFilter": "true",
        "c2r": "true",
    }
    lgc_exp = _parse_exp_ms(kv, "havana_lgc_exp")
    c3_exp = _parse_exp_ms(kv, "cookie3_bak_exp")
    if lgc_exp is not None and lgc_exp > now:
        return [("ltl", ltl_params), ("c2r", c2r_params)]
    if c3_exp is not None and c3_exp > now:
        return [("c2r", c2r_params), ("ltl", ltl_params)]
    return [("ltl", ltl_params), ("c2r", c2r_params)]


def _is_silent_has_login_authenticated(status_code: int, s_status: str, body: Any) -> bool:
    """
    严格对齐闲鱼官方 goofish-auto-login/plugin.js 与 havana-nlogin：
    - 官方续期成功判定：processFinished === true && resultCode === 100（且无 STATUS_NOT_EXISTED 及失效提示）；
    - 游客/过期响应：同样返回 HTTP 200 + content.success=true + resultCode=100，但不含 processFinished=true，
      且携带失效 titleMsg（ltl 模式下响应头含 s_status=STATUS_NOT_EXISTED）。
    """
    s_upper = (s_status or "").strip().upper()
    if s_upper in ("STATUS_NOT_EXISTED", "STATUS_EXPIRED", "STATUS_INVALID"):
        return False
    if status_code not in (200, 302, 303):
        return False
    if not isinstance(body, dict):
        return status_code in (302, 303) and s_upper == "STATUS_OK"
    content = body.get("content")
    data = content.get("data") if isinstance(content, dict) else None
    if not isinstance(content, dict) or content.get("success") is not True or not isinstance(data, dict):
        return False
    if data.get("hasLogin") is False:
        return False
    title_msg = str(data.get("titleMsg") or "")
    if any(k in title_msg for k in ("失效", "重新登录", "过期", "未登录")):
        return False

    result_code = data.get("resultCode")
    process_finished = data.get("processFinished") is True
    if process_finished:
        return True
    if result_code == 100:
        return False

    return (
        data.get("hasLogin") is True
        or bool(data.get("asyncUrls"))
        or bool(data.get("redirectUrl"))
        or bool(data.get("st"))
        or result_code in (0, 200, 20000)
        or s_upper == "STATUS_OK"
    )


def _merge_single_set_cookie(dst: dict[str, str], hdr: str) -> None:
    parts = hdr.split(";")
    first = parts[0]
    for attr in parts[1:]:
        a = attr.strip().lower()
        if a == "max-age=0" or a.startswith("expires=thu, 01 jan 1970"):
            return
    if "=" not in first:
        return
    k, v = first.split("=", 1)
    k = k.strip()
    v = v.strip()
    if not k or not v or v == '""' or v.lower() == "deleted" or k.lower() == "sdksilent":
        return
    dst[k] = v


def _merge_httpx_cookies(dst: dict[str, str], resp: httpx.Response, client: httpx.AsyncClient | None = None) -> None:
    # 必须直接遍历 .jar，避免 .goofish.com 与 passport.goofish.com 同名 cookie（如 cookie2）触发 httpx.CookieConflict
    if client is not None:
        for c in client.cookies.jar:
            k = (c.name or "").strip()
            v = (c.value or "").strip()
            if k and v and v != '""' and v.lower() != "deleted" and k.lower() != "sdksilent":
                dst[k] = v
    for hist in list(resp.history) + [resp]:
        for c in hist.cookies.jar:
            k = (c.name or "").strip()
            v = (c.value or "").strip()
            if k and v and v != '""' and v.lower() != "deleted" and k.lower() != "sdksilent":
                dst[k] = v
        for hdr in hist.headers.get_list("set-cookie"):
            _merge_single_set_cookie(dst, hdr)
    # 清理历史残留的 sdkSilent，避免污染后续自动续登
    for k in [key for key in dst if key.lower() == "sdksilent"]:
        dst.pop(k, None)


def _sanitize_form_params(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if v is None:
            continue
        if isinstance(v, (dict, list)):
            out[k] = json.dumps(v, separators=(",", ":"), ensure_ascii=False)
        elif isinstance(v, bool):
            out[k] = "true" if v else "false"
        else:
            out[k] = str(v)
    return out


def _decode_nick(raw: str | None) -> str | None:
    if not raw:
        return None
    nick = unquote(raw).strip()
    if "\\u" in nick:
        try:
            nick = nick.encode("utf-8").decode("unicode_escape")
        except Exception:
            pass
    return nick or None


def _extract_uid_and_nick(kv: dict[str, str]) -> tuple[str | None, str | None]:
    uid = kv.get("unb") or kv.get("uid") or None
    nick_raw = kv.get("dnk") or kv.get("_nk_") or kv.get("lgc") or kv.get("tracknick")
    return uid, _decode_nick(nick_raw)


def _extract_user_info_playwright(cookies: list[dict[str, Any]]) -> tuple[str, str | None, str | None]:
    relevant = [
        c
        for c in cookies
        if any(dom in (c.get("domain") or "") for dom in ("goofish.com", "taobao.com", "tmall.com"))
    ] or cookies
    kv: dict[str, str] = {}
    for c in relevant:
        name = (c.get("name") or "").strip()
        val = (c.get("value") or "").strip()
        if name and val and val != '""' and val.lower() != "deleted" and name.lower() != "sdksilent":
            kv[name] = val
    uid, nick = _extract_uid_and_nick(kv)
    return _marshal_cookies(kv), uid, nick


async def _prime_mh5tk(cookies: dict[str, str], proxy_url: str | None) -> None:
    """获取或刷新 _m_h5_tk / _m_h5_tk_enc，使后续 MTOP 签名立即生效。"""
    data_str = json.dumps({"bizScene": "home"}, separators=(",", ":"))
    t = str(int(time.time() * 1000))
    headers = _mtop_headers()

    async with httpx.AsyncClient(
        timeout=_HTTP_TIMEOUT, follow_redirects=True, proxy=proxy_url, cookies=cookies
    ) as client:
        # 1. 首次请求拿未签发或已存在的 _m_h5_tk
        resp = await client.get(API_H5_TK, headers=headers)
        _merge_httpx_cookies(cookies, resp, client)

        mh5tk = cookies.get("_m_h5_tk") or cookies.get("m_h5_tk") or ""
        token = mh5tk.split("_", 1)[0] if "_" in mh5tk else ""
        sign = hashlib.md5(f"{token}&{t}&{MTOP_APP_KEY}&{data_str}".encode()).hexdigest()

        params = {
            "jsv": "2.7.2",
            "appKey": MTOP_APP_KEY,
            "t": t,
            "sign": sign,
            "v": "1.0",
            "type": "originaljson",
            "accountSite": "xianyu",
            "dataType": "json",
            "timeout": "20000",
            "api": "mtop.gaia.nodejs.gaia.idle.data.gw.v2.index.get",
            "sessionOption": "AutoLoginOnly",
        }
        resp2 = await client.post(
            API_H5_TK,
            params=params,
            data={"data": data_str},
            headers=headers,
        )
        _merge_httpx_cookies(cookies, resp2, client)


async def _fetch_login_nick(cookies: dict[str, str], proxy_url: str | None) -> str | None:
    """尝试通过官方 loginuser.get MTOP 接口获取真实闲鱼昵称。"""
    try:
        mh5tk = cookies.get("_m_h5_tk") or ""
        token = mh5tk.split("_", 1)[0] if "_" in mh5tk else ""
        t = str(int(time.time() * 1000))
        data_str = "{}"
        sign = hashlib.md5(f"{token}&{t}&{MTOP_APP_KEY}&{data_str}".encode()).hexdigest()
        params = {
            "jsv": "2.7.2",
            "appKey": MTOP_APP_KEY,
            "t": t,
            "sign": sign,
            "v": "1.0",
            "type": "originaljson",
            "accountSite": "xianyu",
            "dataType": "json",
            "timeout": "15000",
            "api": "mtop.taobao.idlemessage.pc.loginuser.get",
            "sessionOption": "AutoLoginOnly",
        }
        async with httpx.AsyncClient(
            timeout=_HTTP_TIMEOUT, follow_redirects=True, proxy=proxy_url, cookies=cookies
        ) as client:
            resp = await client.post(
                API_LOGIN_USER,
                params=params,
                data={"data": data_str},
                headers=_mtop_headers(),
            )
            _merge_httpx_cookies(cookies, resp, client)
            body = resp.json()
            data = body.get("data") if isinstance(body, dict) else None
            if isinstance(data, dict):
                nick = data.get("userNick") or data.get("nick") or data.get("displayName")
                if isinstance(nick, str) and nick.strip():
                    return nick.strip()
    except Exception as exc:
        logger.debug("fetch loginuser nick skipped: %s", exc)
    return None


async def _ensure_long_login(cookies: dict[str, str], proxy_url: str | None, token: str) -> str:
    """
    登录确认后自动查询并开启闲鱼官方「保存登录信息」（LongLogin，对应 p_layout.js 的
    queryLoginSettings.do / setLoginSettings.do status=0），争取签发长效 havana_lgc2 凭证。
    """
    params = {"fromSite": "77", "appName": "xianyu", "bizEntrance": "web"}
    headers = {
        "User-Agent": DEFAULT_UA,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": "https://www.goofish.com",
        "Referer": "https://www.goofish.com/",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-site",
    }
    try:
        async with httpx.AsyncClient(
            timeout=_HTTP_TIMEOUT,
            follow_redirects=False,
            proxy=proxy_url,
            cookies=_strip_sdk_silent(cookies),
        ) as client:
            q_resp = await client.post(API_QUERY_LOGIN_SETTINGS, params=params, data={}, headers=headers)
            _merge_httpx_cookies(cookies, q_resp, client)
            q_body = q_resp.json() if q_resp.text else {}
            rv = q_body.get("returnValue") if isinstance(q_body, dict) else None
            if not isinstance(rv, dict):
                return f"query_http_{q_resp.status_code}"
            can_open = bool(rv.get("canOpenLongLogin"))
            has_long = bool(rv.get("hasLongTokenLogin"))
            if has_long:
                return "already_enabled"
            if not can_open:
                return "not_allowed"
            # 官方 p_layout.js：status="0" 为开启「保存登录信息」，status="1" 为关闭
            s_resp = await client.post(
                API_SET_LOGIN_SETTINGS,
                params=params,
                data={"status": "0"},
                headers=headers,
            )
            _merge_httpx_cookies(cookies, s_resp, client)
            s_body = s_resp.json() if s_resp.text else {}
            if isinstance(s_body, dict) and s_body.get("success") is True:
                return "enabled_now"
            return f"set_rejected({str(s_body.get('msgInfo') if isinstance(s_body, dict) else '')[:40]})"
    except Exception as exc:
        logger.debug("token=%s ensure long login skipped: %s", token, exc)
        return "error"


async def _finalize_confirmed_session(sess: QrSession) -> None:
    """登录确认后尝试开启长效登录、补全 _m_h5_tk、提取 UID 与昵称并置为 confirmed。"""
    long_login_state = await _ensure_long_login(sess.cookies, sess.proxy_url, sess.token)
    try:
        await _prime_mh5tk(sess.cookies, sess.proxy_url)
    except Exception as exc:
        logger.warning("token=%s prime _m_h5_tk failed (non-fatal): %s", sess.token, exc)

    uid, nick = _extract_uid_and_nick(sess.cookies)
    if not nick:
        nick = await _fetch_login_nick(sess.cookies, sess.proxy_url)

    sess.cookie = _marshal_cookies(sess.cookies)
    sess.xianyu_user_id = uid
    sess.nick = nick
    sess.status = "confirmed"
    logger.info(
        "QR login CONFIRMED token=%s uid=%s has_cookie2=%s has_mh5tk=%s cookie_keys=%d long_login=%s renewal=[%s]",
        sess.token,
        uid,
        "cookie2" in sess.cookies,
        "_m_h5_tk" in sess.cookies,
        len(sess.cookies),
        long_login_state,
        _summarize_renewal_cookies(sess.cookies),
    )


async def _run_face_verification(sess: QrSession, iframe_url: str) -> None:
    """
    自动跟随闲鱼异地/风控二次核验链路（normal_validate.htm -> verify_modes.htm -> identity_verify.htm），
    抓取人脸核验二维码并轮询 photoVerify/check.do，通过后自动完成 ivCheckLogin.htm 登录并收集 Cookie。
    """
    if not _is_trusted_alibaba_https(iframe_url):
        sess.status = "failed"
        sess.fail_reason = "安全校验拦截：闲鱼返回了非预期的外部验证地址"
        logger.warning("token=%s rejected untrusted iframe_url host", sess.token)
        return

    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=_HTTP_TIMEOUT,
            proxy=sess.proxy_url,
            cookies=sess.cookies,
            headers=_passport_headers(),
        ) as client:
            # 1. 跟随 iframeRedirectUrl 落到 normal_validate.htm
            resp = await client.get(iframe_url)
            _merge_httpx_cookies(sess.cookies, resp, client)
            landed_url = str(resp.url)
            html = resp.text
            logger.info("token=%s face verify step1 landed=%s status=%d", sess.token, urlparse(landed_url).path, resp.status_code)

            # 提取 htoken
            htoken_match = re.search(r"htoken=([A-Za-z0-9_\-]+)", html) or re.search(
                r"htoken=([A-Za-z0-9_\-]+)", landed_url
            )
            if not htoken_match:
                logger.warning("token=%s non-face-QR verification triggered at %s", sess.token, urlparse(landed_url).netloc + urlparse(landed_url).path)
                sess.status = "failed"
                sess.fail_reason = (
                    "闲鱼对此服务器 IP 触发了非二维码形式的安全校验（如滑块/短信核验）。"
                    "建议为账号配置国内代理后重新扫码，或切换到「手动粘贴 Cookie」标签页粘贴本机浏览器 Cookie。"
                )
                return
            htoken = htoken_match.group(1)

            # 2. 如果当前页还没有 Qrcode，提取并跟随 verify_modes.htm -> identity_verify.htm
            face_qr_match = re.search(r'new\s+Qrcode\(\s*\{\s*text\s*:\s*["\']([^"\']+)["\']', html)
            identity_html = html
            if not face_qr_match:
                vm_match = re.search(
                    r'window\.location\.href\s*=\s*["\'](https://[^"\']*?/iv/mini/verify_modes\.htm\?[^"\']*)["\']',
                    html,
                )
                if not vm_match:
                    logger.warning("token=%s verify_modes link not found in normal_validate.htm", sess.token)
                    sess.status = "failed"
                    sess.fail_reason = (
                        "闲鱼要求进行安全验证，但当前账号未下发人脸扫码核验方式（可能需要短信/滑块验证）。"
                        "建议配置国内代理后重试，或使用「手动粘贴 Cookie」。"
                    )
                    return
                verify_modes_url = vm_match.group(1)
                if verify_modes_url.endswith("_umidfg="):
                    verify_modes_url += "1"
                if not _is_trusted_alibaba_https(verify_modes_url):
                    sess.status = "failed"
                    sess.fail_reason = "安全校验拦截：验证跳转域名不受信任"
                    return

                resp2 = await client.get(verify_modes_url)
                _merge_httpx_cookies(sess.cookies, resp2, client)
                identity_html = resp2.text
                logger.info("token=%s face verify step2 landed=%s", sess.token, urlparse(str(resp2.url)).path)
                face_qr_match = re.search(
                    r'new\s+Qrcode\(\s*\{\s*text\s*:\s*["\']([^"\']+)["\']',
                    identity_html,
                )

            if not face_qr_match:
                logger.warning("token=%s Qrcode content not found in identity_verify.htm", sess.token)
                sess.status = "failed"
                sess.fail_reason = (
                    "闲鱼触发了身份验证（非人脸二维码，可能需短信或滑块验证）。"
                    "请配置国内代理后重试，或切换「手动粘贴 Cookie」。"
                )
                return

            face_qr_content = face_qr_match.group(1)
            sess.verify_qr_base64 = _render_qr_base64(face_qr_content)
            sess.verify_message = (
                "触发异地/风控安全核验！请立即用手机「闲鱼 App」扫描上方【人脸核验二维码】并按提示完成人脸验证"
            )
            sess.expires_at_ms = int((time.time() + FACE_VERIFY_TTL_SECONDS) * 1000)
            logger.info("token=%s face verification QR rendered, polling photoVerify/check.do", sess.token)

            # 3. 轮询 photoVerify/check.do 等待用户完成人脸核验
            check_headers = _passport_headers(
                referer=f"{PASSPORT_HOST}/iv/mini/identity_verify.htm?htoken={htoken}"
            )
            check_headers["Accept"] = "application/json, text/javascript, */*; q=0.01"
            check_headers["X-Requested-With"] = "XMLHttpRequest"

            iv_check_url: str | None = None
            while int(time.time() * 1000) < sess.expires_at_ms:
                if sess.token not in _sessions:
                    return
                try:
                    check_resp = await client.get(
                        API_FACE_CHECK,
                        params={"htoken": htoken},
                        headers=check_headers,
                    )
                    _merge_httpx_cookies(sess.cookies, check_resp, client)
                    cjson = check_resp.json()
                    content = cjson.get("content", {}) if isinstance(cjson, dict) else {}
                    code = str(content.get("code", ""))
                    if code == "3":
                        iv_check_url = content.get("url")
                        logger.info("token=%s face verification PASSED!", sess.token)
                        break
                    elif code in ("0", ""):
                        pass
                    else:
                        logger.warning("token=%s photoVerify check.do code=%s", sess.token, code)
                except Exception as exc:
                    logger.warning("token=%s photoVerify poll error: %s", sess.token, exc)
                await asyncio.sleep(2.0)

            if not iv_check_url:
                sess.status = "expired"
                logger.info("token=%s face verification timed out", sess.token)
                return

            iv_check_url = urljoin(f"{PASSPORT_HOST}/", str(iv_check_url).strip())
            if not _is_trusted_alibaba_https(iv_check_url):
                sess.status = "failed"
                sess.fail_reason = "安全校验拦截：核验回调地址不受信任"
                return

            # 4. 跟随 ivCheckLogin.htm 完成最终登录并提取 Cookie
            final_resp = await client.get(iv_check_url, headers=check_headers)
            _merge_httpx_cookies(sess.cookies, final_resp, client)

            if sess.cookies.get("unb") and sess.cookies.get("cookie2"):
                await _finalize_confirmed_session(sess)
            else:
                logger.warning(
                    "token=%s face verify finished but missing unb/cookie2 (keys=%s)",
                    sess.token,
                    sorted(sess.cookies.keys()),
                )
                sess.status = "failed"
                sess.fail_reason = "人脸核验已通过，但闲鱼未返回完整登录凭据（unb/cookie2），请重新扫码或使用手动粘贴 Cookie"

    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.exception("token=%s face verification failed: %s", sess.token, exc)
        sess.status = "failed"
        sess.fail_reason = f"安全核验流程异常：{exc}"


async def _watch_qr_login(sess: QrSession) -> None:
    """后台轮询 passport.goofish.com/newlogin/qrcode/query.do，实时跟踪扫码与确认结果。"""
    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=_HTTP_TIMEOUT,
            proxy=sess.proxy_url,
            cookies=sess.cookies,
            headers=_passport_headers(),
        ) as client:
            last_qr_status = ""
            while int(time.time() * 1000) < sess.expires_at_ms:
                if sess.token not in _sessions:
                    return
                try:
                    resp = await client.post(
                        API_QUERY_QR,
                        data=sess.params,
                        headers=_passport_headers(),
                    )
                    _merge_httpx_cookies(sess.cookies, resp, client)
                    payload = resp.json()
                except Exception as exc:
                    logger.warning("token=%s query.do request error: %s", sess.token, exc)
                    await asyncio.sleep(1.5)
                    continue

                content = payload.get("content", {}) if isinstance(payload, dict) else {}
                data = content.get("data", {}) if isinstance(content, dict) else {}
                qr_status = str(data.get("qrCodeStatus") or "").upper()

                if qr_status != last_qr_status:
                    logger.info(
                        "token=%s query.do status=%s iframeRedirect=%s dialogAction=%s resultCode=%s",
                        sess.token,
                        qr_status or "<empty>",
                        data.get("iframeRedirect"),
                        data.get("dialogAction"),
                        data.get("resultCode"),
                    )
                    last_qr_status = qr_status

                if qr_status == "NEW":
                    pass
                elif qr_status == "SCANED":
                    sess.status = "scanned"
                elif qr_status == "EXPIRED":
                    sess.status = "expired"
                    return
                elif qr_status in ("CANCELED", "CANCELLED"):
                    sess.status = "failed"
                    sess.fail_reason = "已在手机闲鱼 App 取消本次登录"
                    return
                elif qr_status == "CONFIRMED":
                    if data.get("iframeRedirect") is True and data.get("iframeRedirectUrl"):
                        iframe_url = str(data["iframeRedirectUrl"])
                        sess.status = "verification_required"
                        sess.verify_url = iframe_url
                        sess.verify_message = "手机已确认！检测到异地/安全核验，正在自动获取人脸核验二维码..."
                        sess.expires_at_ms = int((time.time() + FACE_VERIFY_TTL_SECONDS) * 1000)
                        logger.info("token=%s CONFIRMED -> iframeRedirect triggered, starting face verification", sess.token)
                        await _run_face_verification(sess, iframe_url)
                        return

                    # 常规确认：检查核心 Cookie（如未下发但存在可信 asyncUrls 则尝试补拉）
                    if not (sess.cookies.get("unb") and sess.cookies.get("cookie2")):
                        async_urls = data.get("asyncUrls")
                        if isinstance(async_urls, list):
                            for aurl in async_urls[:4]:
                                if isinstance(aurl, str) and _is_trusted_alibaba_https(aurl):
                                    try:
                                        ar = await client.get(aurl)
                                        _merge_httpx_cookies(sess.cookies, ar, client)
                                    except Exception:
                                        pass

                    if sess.cookies.get("unb") and sess.cookies.get("cookie2"):
                        await _finalize_confirmed_session(sess)
                        return

                    title_msg = str(data.get("titleMsg") or data.get("resultMsg") or "").strip()
                    logger.warning(
                        "token=%s CONFIRMED without unb/cookie2 (keys=%s, titleMsg=%s)",
                        sess.token,
                        sorted(sess.cookies.keys()),
                        title_msg,
                    )
                    sess.status = "failed"
                    sess.fail_reason = (
                        title_msg
                        or "手机端已确认登录，但闲鱼未下发完整会话凭据（unb/cookie2），请重试或使用手动粘贴 Cookie"
                    )
                    return
                else:
                    # 未知终态（如风控拒绝）
                    if content.get("success") is False:
                        title_msg = str(data.get("titleMsg") or content.get("msg") or "二维码查询返回失败").strip()
                        sess.status = "failed"
                        sess.fail_reason = title_msg
                        return

                await asyncio.sleep(1.0)

            if sess.status not in ("confirmed", "expired", "failed"):
                sess.status = "expired"
                logger.info("token=%s QR session timed out -> expired", sess.token)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.exception("token=%s QR watcher unexpected error: %s", sess.token, exc)
        if sess.status not in ("confirmed", "expired", "failed"):
            sess.status = "failed"
            sess.fail_reason = f"扫码监听异常：{exc}"
    finally:
        _release_session_slot(sess)


class QrStartReq(BaseModel):
    account_id: int = 0
    proxy_url: str | None = None


class RefreshReq(BaseModel):
    account_id: int
    cookie: str
    proxy_url: str | None = None
    user_agent: str | None = None


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    return {
        "status": "ok",
        "mode": "passport_api",
        "instance_id": os.getenv("SIDECAR_INSTANCE_ID", ""),
        "playwright_available": async_playwright is not None,
        "active_sessions": _active_sessions,
        "max_sessions": MAX_CONCURRENT_SESSIONS,
    }


@app.post("/v1/qr/start", dependencies=[Depends(require_auth)])
async def qr_start(req: QrStartReq) -> dict[str, Any]:
    global _active_sessions
    httpx_proxy, _ = await parse_proxy(req.proxy_url)

    try:
        await asyncio.wait_for(_session_sem.acquire(), timeout=0.05)
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=429, detail="当前扫码会话数已达上限，请稍后再试") from exc

    _active_sessions += 1
    handed_off = False
    try:
        cookies: dict[str, str] = {}

        # 1. 预热 _m_h5_tk（非致命，失败也继续获取二维码）
        try:
            await _prime_mh5tk(cookies, httpx_proxy)
        except Exception as exc:
            logger.warning("pre-QR _m_h5_tk prime skipped: %s", exc)

        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=_HTTP_TIMEOUT,
            proxy=httpx_proxy,
            cookies=cookies,
            headers=_passport_headers(),
        ) as client:
            # 2. 拉取 mini_login.htm 获取 window.viewData.loginFormData
            mini_params = {
                "lang": "zh_cn",
                "appName": "xianyu",
                "appEntrance": "web",
                "styleType": "vertical",
                "bizParams": "",
                "notLoadSsoView": "false",
                "notKeepLogin": "false",
                "isMobile": "false",
                "qrCodeFirst": "false",
                "stie": "77",
                "rnd": str(random.random()),
            }
            mini_resp = await client.get(API_MINI_LOGIN, params=mini_params)
            _merge_httpx_cookies(cookies, mini_resp, client)

            vd_match = re.search(r"window\.viewData\s*=\s*(\{.*?\});", mini_resp.text, re.DOTALL)
            if not vd_match:
                raise HTTPException(status_code=502, detail="解析闲鱼 mini_login 页面登录参数失败（未找到 viewData）")
            view_data = json.loads(vd_match.group(1))
            raw_form_data = view_data.get("loginFormData")
            if not isinstance(raw_form_data, dict):
                raise HTTPException(status_code=502, detail="解析闲鱼登录表单参数失败（缺少 loginFormData）")
            login_form_data = _sanitize_form_params(raw_form_data)
            login_form_data["umidTag"] = "SERVER"

            # 3. 调用 newlogin/qrcode/generate.do 获取官方二维码链接与 t/ck
            gen_resp = await client.get(API_GENERATE_QR, params=login_form_data)
            _merge_httpx_cookies(cookies, gen_resp, client)
            gen_json = gen_resp.json()
            content = gen_json.get("content", {}) if isinstance(gen_json, dict) else {}
            if content.get("success") is not True:
                raise HTTPException(status_code=502, detail=f"闲鱼官方生成二维码失败: {content.get('msg') or gen_resp.text[:200]}")

            qr_data = content.get("data", {})
            code_content = str(qr_data.get("codeContent") or "").strip()
            t_val = qr_data.get("t")
            ck_val = qr_data.get("ck")
            if not code_content or t_val is None or not ck_val:
                raise HTTPException(status_code=502, detail="闲鱼二维码响应缺少 codeContent / t / ck")

            login_form_data["t"] = t_val
            login_form_data["ck"] = ck_val

        qr_b64 = _render_qr_base64(code_content)
        token = f"qr_{secrets.token_hex(12)}"
        expires_at_ms = int((time.time() + QR_TTL_SECONDS) * 1000)

        sess = QrSession(
            token=token,
            status="pending",
            expires_at_ms=expires_at_ms,
            proxy_url=httpx_proxy,
            params=login_form_data,
            cookies=cookies,
        )
        _sessions[token] = sess
        sess.task = asyncio.create_task(_watch_qr_login(sess))
        handed_off = True

        logger.info("QR generated via Passport API token=%s account_id=%d", token, req.account_id)
        return {
            "session_token": token,
            "qr_image_base64": qr_b64,
            "qr_url": code_content,
            "expires_at_ms": expires_at_ms,
        }
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("qr_start failed: %s", exc)
        raise HTTPException(status_code=502, detail=f"获取闲鱼登录二维码失败: {exc}") from exc
    finally:
        if not handed_off:
            _active_sessions = max(0, _active_sessions - 1)
            _session_sem.release()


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

    if sess.status == "failed":
        _sessions.pop(session_token, None)
        return {
            "status": "failed",
            "reason": sess.fail_reason or "扫码登录失败，请重试",
        }

    if sess.status == "verification_required":
        if int(time.time() * 1000) >= sess.expires_at_ms:
            sess.status = "expired"
            return {"status": "expired"}
        return {
            "status": "verification_required",
            "message": sess.verify_message or "需要完成闲鱼安全人脸核验",
            "qr_image_base64": sess.verify_qr_base64,
            "verify_url": sess.verify_url,
            "expires_at_ms": sess.expires_at_ms,
        }

    if int(time.time() * 1000) >= sess.expires_at_ms:
        sess.status = "expired"
    return {"status": sess.status}


async def _try_http_refresh(
    account_id: int,
    cookie_raw: str,
    proxy_url: str | None,
    user_agent: str | None,
) -> tuple[str, str | None, str | None, str] | None:
    """轻量 HTTP 续期：对齐官方 plugin.js 双模式（ltl=true / skipSessionFilter=true&c2r=true）并刷新 _m_h5_tk。"""
    raw_cookies = _parse_cookie_str(cookie_raw)
    if not raw_cookies:
        return None
    key_summary = _summarize_renewal_cookies(raw_cookies)
    cookies = _strip_sdk_silent(raw_cookies)
    headers = {
        "User-Agent": user_agent or DEFAULT_UA,
        "Accept": "*/*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
        "Origin": "https://www.goofish.com",
        "Referer": "https://www.goofish.com/",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-site",
    }
    modes = _choose_silent_refresh_modes(cookies)
    attempt_notes: list[str] = []

    for mode_name, params in modes:
        try:
            async with httpx.AsyncClient(
                timeout=_HTTP_TIMEOUT, follow_redirects=False, proxy=proxy_url, cookies=cookies
            ) as client:
                resp = await client.post(API_SILENT_HAS_LOGIN, params=params, headers=headers)
                s_status = (resp.headers.get("s_status") or "").strip()
                try:
                    body = resp.json() if resp.text else {}
                except Exception:
                    body = {}
                if _is_silent_has_login_authenticated(resp.status_code, s_status, body):
                    # 确认登录态真实有效后才合并 Set-Cookie，防止游客 cookie2 覆盖真实账号 Cookie
                    _merge_httpx_cookies(cookies, resp, client)
                    data = (
                        body.get("content", {}).get("data", {})
                        if isinstance(body, dict) and isinstance(body.get("content"), dict)
                        else {}
                    )
                    async_urls = data.get("asyncUrls") if isinstance(data, dict) else None
                    if isinstance(async_urls, list):
                        for aurl in async_urls[:4]:
                            if isinstance(aurl, str) and _is_trusted_alibaba_https(aurl):
                                try:
                                    ar = await client.get(aurl, headers=headers)
                                    _merge_httpx_cookies(cookies, ar, client)
                                except Exception:
                                    pass
                    try:
                        await _prime_mh5tk(cookies, proxy_url)
                    except Exception:
                        pass
                    uid, nick = _extract_uid_and_nick(cookies)
                    if cookies.get("unb") and cookies.get("cookie2"):
                        return _marshal_cookies(cookies), uid, nick, mode_name
                    attempt_notes.append(f"{mode_name}(authenticated_but_missing_unb_or_cookie2)")
                else:
                    content = body.get("content") if isinstance(body, dict) else None
                    data = content.get("data") if isinstance(content, dict) else None
                    rc = data.get("resultCode") if isinstance(data, dict) else None
                    pf = data.get("processFinished") if isinstance(data, dict) else None
                    tm = str(data.get("titleMsg") or "")[:40] if isinstance(data, dict) else ""
                    attempt_notes.append(
                        f"{mode_name}(http={resp.status_code},s_status={s_status},code={rc},finished={pf},msg={tm})"
                    )
        except Exception as exc:
            attempt_notes.append(f"{mode_name}(err={exc})")

    logger.warning(
        "HTTP silentHasLogin refresh failed account_id=%d attempts=[%s] cookies=[%s]",
        account_id,
        "; ".join(attempt_notes),
        key_summary,
    )
    return None


@app.post("/v1/sessions/refresh", dependencies=[Depends(require_auth)])
async def refresh_session(req: RefreshReq) -> dict[str, Any]:
    global _active_sessions
    httpx_proxy, pw_proxy = await parse_proxy(req.proxy_url)

    # 1. 优先尝试极速轻量 HTTP silentHasLogin.do 双模式续期
    http_res = await _try_http_refresh(req.account_id, req.cookie, httpx_proxy, req.user_agent)
    if http_res is not None:
        cookie_str, uid, nick, mode_name = http_res
        logger.info(
            "Session refreshed via silentHasLogin.do (%s) account_id=%d uid=%s",
            mode_name,
            req.account_id,
            uid,
        )
        return {
            "cookie": cookie_str,
            "xianyu_user_id": uid,
            "nick": nick,
            "expires_at_ms": int((time.time() + 7 * 86400) * 1000),
        }

    # 2. HTTP 轻量续期未成功时回退 Playwright 浏览器续期
    try:
        await asyncio.wait_for(_session_sem.acquire(), timeout=1.0)
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=429, detail="当前并发会话数已达上限，请稍后再试") from exc

    _active_sessions += 1
    ctx: BrowserContext | None = None
    inspect_tasks: set[asyncio.Task[Any]] = set()
    try:
        browser = await _ensure_browser()
        ctx = await browser.new_context(
            proxy=pw_proxy,
            user_agent=req.user_agent or DEFAULT_UA,
            locale="zh-CN",
        )
        # 注入 Cookie 前主动剔除 sdkSilent，防止 goofish-auto-login/plugin.js 触发 "request limit by fatigue" 跳过续登
        input_kv = _parse_cookie_str(req.cookie)
        parsed_cookies = []
        for k, v in _strip_sdk_silent(input_kv).items():
            if k and v and v != '""' and v.lower() != "deleted":
                parsed_cookies.append({
                    "name": k,
                    "value": v,
                    "domain": ".goofish.com",
                    "path": "/",
                })
        if parsed_cookies:
            await ctx.add_cookies(parsed_cookies)
        page = await ctx.new_page()

        silent_done = asyncio.Event()
        login_ok = asyncio.Event()
        silent_succeeded = False
        pw_silent_logs: list[str] = []

        async def _inspect_response(resp: Any) -> None:
            nonlocal silent_succeeded
            try:
                url = resp.url or ""
                if "passport.goofish.com/newlogin/silentHasLogin.do" in url:
                    s_st = (resp.headers.get("s_status") or "").strip()
                    try:
                        body = await resp.json()
                    except Exception:
                        body = {}
                    ok = _is_silent_has_login_authenticated(resp.status, s_st, body)
                    content = body.get("content") if isinstance(body, dict) else None
                    data = content.get("data") if isinstance(content, dict) else None
                    rc = data.get("resultCode") if isinstance(data, dict) else None
                    pf = data.get("processFinished") if isinstance(data, dict) else None
                    pw_silent_logs.append(f"http={resp.status},s_status={s_st},code={rc},finished={pf},ok={ok}")
                    if ok:
                        silent_succeeded = True
                    silent_done.set()
                elif "mtop.taobao.idlemessage.pc.loginuser.get" in url:
                    try:
                        body = await resp.json()
                    except Exception:
                        body = {}
                    ret_list = body.get("ret") if isinstance(body, dict) else None
                    if isinstance(ret_list, list) and any("SUCCESS" in str(x) for x in ret_list):
                        login_ok.set()
            except Exception:
                pass

        def _on_response(r: Any) -> None:
            url = getattr(r, "url", "") or ""
            if (
                "passport.goofish.com/newlogin/silentHasLogin.do" in url
                or "mtop.taobao.idlemessage.pc.loginuser.get" in url
            ):
                task = asyncio.create_task(_inspect_response(r))
                inspect_tasks.add(task)
                task.add_done_callback(inspect_tasks.discard)

        page.on("response", _on_response)

        im_url = GOOFISH_URL.rstrip("/") + "/im"
        await page.goto(im_url, wait_until="domcontentloaded", timeout=25_000)

        # 官方 plugin.js 内部固定延迟 2000ms 后才请求 silentHasLogin.do，叠加跨海 JS 下载需给予充足等待窗口（最多 10 秒）
        wait_silent = asyncio.create_task(silent_done.wait())
        wait_login = asyncio.create_task(login_ok.wait())
        try:
            await asyncio.wait(
                [wait_silent, wait_login],
                timeout=10.0,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            wait_silent.cancel()
            wait_login.cancel()

        if silent_succeeded:
            # 续登成功后官方 main.js 会触发 location.reload()，预留 2.5s 让新 Cookie 与页面落稳
            await page.wait_for_timeout(2500)
        elif not silent_done.is_set() and not login_ok.is_set():
            await page.wait_for_timeout(1500)

        cookie_str, uid, nick = _extract_user_info_playwright(await ctx.cookies())
        if not cookie_str or not uid:
            logger.warning(
                "Playwright refresh produced no valid uid/cookie account_id=%d silent_events=[%s] input_cookies=[%s]",
                req.account_id,
                "; ".join(pw_silent_logs),
                _summarize_renewal_cookies(input_kv),
            )
            raise HTTPException(status_code=401, detail="cookie expired")
        # 实测续期后的 Cookie 是否真正通过闲鱼 loginuser.get 鉴权，防止返回假活的失效 Cookie
        kv = _parse_cookie_str(cookie_str)
        try:
            await _prime_mh5tk(kv, httpx_proxy)
            mh5tk = kv.get("_m_h5_tk") or ""
            token = mh5tk.split("_", 1)[0] if "_" in mh5tk else ""
            t = str(int(time.time() * 1000))
            data_str = "{}"
            sign = hashlib.md5(f"{token}&{t}&{MTOP_APP_KEY}&{data_str}".encode()).hexdigest()
            params = {
                "jsv": "2.7.2",
                "appKey": MTOP_APP_KEY,
                "t": t,
                "sign": sign,
                "v": "1.0",
                "type": "originaljson",
                "accountSite": "xianyu",
                "dataType": "json",
                "timeout": "15000",
                "api": "mtop.taobao.idlemessage.pc.loginuser.get",
                "sessionOption": "AutoLoginOnly",
            }
            async with httpx.AsyncClient(
                timeout=_HTTP_TIMEOUT, follow_redirects=True, proxy=httpx_proxy, cookies=_strip_sdk_silent(kv)
            ) as client:
                chk = await client.post(
                    API_LOGIN_USER,
                    params=params,
                    data={"data": data_str},
                    headers=_mtop_headers(),
                )
                _merge_httpx_cookies(kv, chk, client)
                body = chk.json() if chk.text else {}
                ret_list = body.get("ret") if isinstance(body, dict) else None
                ret_str = " ".join(str(x) for x in ret_list) if isinstance(ret_list, list) else ""
                if "FAIL_SYS_SESSION_EXPIRED" in ret_str or "NOT_LOGIN" in ret_str:
                    logger.warning(
                        "Playwright refresh verify failed account_id=%d uid=%s ret=%s silent_events=[%s] cookies=[%s]",
                        req.account_id,
                        uid,
                        ret_str[:120],
                        "; ".join(pw_silent_logs),
                        _summarize_renewal_cookies(kv),
                    )
                    raise HTTPException(status_code=401, detail="cookie expired")
                data = body.get("data") if isinstance(body, dict) else None
                if isinstance(data, dict) and data.get("userNick") and not nick:
                    nick = str(data["userNick"])
            cookie_str = _marshal_cookies(kv)
        except HTTPException:
            raise
        except Exception as exc:
            logger.debug("post-playwright session verify skipped: %s", exc)
        logger.info(
            "Session refreshed via Playwright fallback account_id=%d uid=%s silent_events=[%s] cookies=[%s]",
            req.account_id,
            uid,
            "; ".join(pw_silent_logs),
            _summarize_renewal_cookies(kv),
        )
        return {
            "cookie": cookie_str,
            "xianyu_user_id": uid,
            "nick": nick,
            "expires_at_ms": int((time.time() + 7 * 86400) * 1000),
        }
    finally:
        for t in list(inspect_tasks):
            t.cancel()
        if inspect_tasks:
            await asyncio.gather(*inspect_tasks, return_exceptions=True)
        if ctx is not None:
            try:
                await ctx.close()
            except Exception:
                pass
        _active_sessions = max(0, _active_sessions - 1)
        _session_sem.release()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=SIDECAR_HOST, port=SIDECAR_PORT)
