//! 按账号隔离的网络出口：HTTP 客户端构建、经代理的 TCP 建连（直连 / HTTP CONNECT / SOCKS5）、
//! WebSocket 握手。每个账号持有独立的 reqwest::Client 与 Cookie Jar，互不共享连接池。

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use url::Url;
use xh_domain::account::{ProxyConfig, ProxyKind};

use crate::error::ProtocolError;

pub type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// 构建账号专属 HTTP 客户端（Cookie 统一由上层显式管理，避免 reqwest CookieJar 产生重复 Cookie 头）。
pub fn build_http_client(
    proxy: &ProxyConfig,
    user_agent: &str,
    timeout: Duration,
) -> Result<reqwest::Client, ProtocolError> {
    let mut builder = reqwest::Client::builder()
        .user_agent(user_agent)
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .pool_idle_timeout(Duration::from_secs(25))
        .tcp_keepalive(Duration::from_secs(20))
        .pool_max_idle_per_host(2)
        .gzip(true);
    match proxy.to_url() {
        Some(url) => {
            let p = reqwest::Proxy::all(&url)
                .map_err(|e| ProtocolError::Config(format!("invalid proxy: {}", redact_err(&e))))?;
            builder = builder.proxy(p);
        }
        // 显式禁用系统代理，并在直连模式下绑定 IPv4 本地源地址（0.0.0.0），
        // 避免容器无 IPv6 出口时命中 h5api.m.goofish.com 的 AAAA 记录导致偶发连接超时。
        None => {
            builder = builder
                .no_proxy()
                .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        }
    }
    builder
        .build()
        .map_err(|e| ProtocolError::Config(format!("build http client: {}", redact_err(&e))))
}

fn redact_err(e: &reqwest::Error) -> String {
    xh_domain::redact::redact(&e.to_string()).into_owned()
}

/// 直连模式优先尝试 IPv4，无可用 IPv4 时再回退 IPv6（兼容无 IPv6 路由的容器网络）。
async fn connect_direct_prefer_ipv4(host: &str, port: u16) -> Result<TcpStream, ProtocolError> {
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| ProtocolError::Network(format!("resolve {host}:{port}: {e}")))?;
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in resolved {
        if addr.is_ipv4() {
            v4.push(addr);
        } else {
            v6.push(addr);
        }
    }
    v4.extend(v6);
    if v4.is_empty() {
        return Err(ProtocolError::Network(format!(
            "resolve {host}:{port}: empty address list"
        )));
    }
    let mut last_err = None;
    for addr in v4 {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some((addr, e)),
        }
    }
    let (addr, e) = last_err.expect("non-empty addrs");
    Err(ProtocolError::Network(format!(
        "connect {host}:{port} ({addr}): {e}"
    )))
}

/// 经账号代理建立到 `host:port` 的 TCP 连接。
pub async fn connect_tcp(
    proxy: &ProxyConfig,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, ProtocolError> {
    let fut = async {
        match proxy.kind {
            ProxyKind::Direct => connect_direct_prefer_ipv4(host, port).await,
            ProxyKind::Socks5 => {
                let proxy_addr = (proxy.host.as_str(), proxy.port);
                let target = (host, port);
                let stream = match (&proxy.username, &proxy.password) {
                    (Some(u), Some(p)) => {
                        tokio_socks::tcp::Socks5Stream::connect_with_password(
                            proxy_addr,
                            target,
                            u,
                            p.expose(),
                        )
                        .await
                    }
                    _ => tokio_socks::tcp::Socks5Stream::connect(proxy_addr, target).await,
                }
                .map_err(|e| ProtocolError::Network(format!("socks5 proxy: {e}")))?;
                Ok(stream.into_inner())
            }
            ProxyKind::Http => http_connect_tunnel(proxy, host, port).await,
        }
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ProtocolError::Timeout(format!("tcp connect {host}:{port}")))?
}

/// HTTP CONNECT 隧道。
async fn http_connect_tunnel(
    proxy: &ProxyConfig,
    host: &str,
    port: u16,
) -> Result<TcpStream, ProtocolError> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .map_err(|e| ProtocolError::Network(format!("connect http proxy: {e}")))?;
    let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if let Some(user) = &proxy.username {
        let pass = proxy.password.as_ref().map(|p| p.expose()).unwrap_or("");
        let token = STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| ProtocolError::Network(format!("write CONNECT: {e}")))?;

    // 读取响应头直到 \r\n\r\n（限制 8KB，防止恶意代理）。
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() > 8192 {
            return Err(ProtocolError::Network("proxy response header too large".into()));
        }
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| ProtocolError::Network(format!("read CONNECT response: {e}")))?;
        if n == 0 {
            return Err(ProtocolError::Network("proxy closed connection during CONNECT".into()));
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&buf);
    let status_line = head.lines().next().unwrap_or_default();
    let code = status_line.split_whitespace().nth(1).unwrap_or_default();
    if code != "200" {
        return Err(ProtocolError::Network(format!(
            "proxy CONNECT failed: {status_line}"
        )));
    }
    Ok(stream)
}

/// 经代理建立 WebSocket 连接（wss 自动走 rustls）。
pub async fn connect_ws(
    proxy: &ProxyConfig,
    ws_url: &str,
    headers: &[(String, String)],
    timeout: Duration,
) -> Result<WsStream, ProtocolError> {
    let url = Url::parse(ws_url).map_err(|e| ProtocolError::Config(format!("invalid ws url: {e}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| ProtocolError::Config("ws url missing host".into()))?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| ProtocolError::Config("ws url missing port".into()))?;

    let mut request = ws_url
        .into_client_request()
        .map_err(|e| ProtocolError::Config(format!("ws request: {e}")))?;
    for (k, v) in headers {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| ProtocolError::Config(format!("invalid header name {k}: {e}")))?;
        let value = HeaderValue::from_str(v)
            .map_err(|_| ProtocolError::Config(format!("invalid header value for {k}")))?;
        request.headers_mut().insert(name, value);
    }

    let tcp = connect_tcp(proxy, &host, port, timeout).await?;
    let (ws, _resp) = tokio::time::timeout(
        timeout,
        tokio_tungstenite::client_async_tls_with_config(request, tcp, None, None),
    )
    .await
    .map_err(|_| ProtocolError::Timeout("websocket handshake".into()))??;
    Ok(ws)
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn http_connect_tunnel_happy_and_auth() {
        // 伪造一个 HTTP 代理：校验 CONNECT 请求与认证头后返回 200，然后回显。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                let n = s.read(&mut buf).await.unwrap();
                req.extend_from_slice(&buf[..n]);
            }
            let req = String::from_utf8(req).unwrap();
            assert!(req.starts_with("CONNECT example.com:443 HTTP/1.1"));
            assert!(req.contains(&format!("Proxy-Authorization: Basic {}", STANDARD.encode("u:p"))));
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        });

        let proxy = ProxyConfig::parse(&format!("http://u:p@{addr}")).unwrap();
        let mut stream = connect_tcp(&proxy, "example.com", 443, Duration::from_secs(5))
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_connect_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let _ = s.read(&mut buf).await;
            s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").await.unwrap();
        });
        let proxy = ProxyConfig::parse(&format!("http://{addr}")).unwrap();
        let err = connect_tcp(&proxy, "example.com", 443, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(err, ProtocolError::Network(ref m) if m.contains("407")), "{err}");
    }

    #[test]
    fn http_client_builds_with_each_proxy_kind() {
        for p in ["direct", "http://1.2.3.4:8080", "socks5://u:p@1.2.3.4:1080"] {
            let proxy = ProxyConfig::parse(p).unwrap();
            build_http_client(&proxy, "ua", Duration::from_secs(5)).unwrap();
        }
    }
}
