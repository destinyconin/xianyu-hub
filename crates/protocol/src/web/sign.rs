//! 闲鱼（Goofish）MTOP 请求签名实现与插件点。
//!
//! 签名算法：`MD5("{token}&{timestamp_ms}&{appKey}&{data}")`（32 位小写十六进制），
//! 其中 `token` 取自 Cookie `_m_h5_tk` 下划线之前的前缀部分。

use async_trait::async_trait;

use crate::error::ProtocolError;
use crate::web::endpoints::DEFAULT_MTOP_APP_KEY;

/// 签名所需的上下文。
#[derive(Debug, Clone)]
pub struct SignContext<'a> {
    /// API 名称。
    pub api: &'a str,
    /// API 版本。
    pub version: &'a str,
    /// 业务参数 JSON 字符串（参与签名的原文）。
    pub data: &'a str,
    /// 毫秒时间戳。
    pub timestamp_ms: i64,
    /// 当前 Cookie 头（敏感信息，禁止打印）。
    pub cookie_header: &'a str,
}

/// 签名结果：需要追加的查询参数与请求头。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignedParams {
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
}

#[async_trait]
pub trait SignProvider: Send + Sync + 'static {
    async fn sign(&self, ctx: &SignContext<'_>) -> Result<SignedParams, ProtocolError>;
}

/// 真实闲鱼 Web MTOP 签名器。
#[derive(Debug, Clone)]
pub struct GoofishMtopSignProvider {
    app_key: String,
}

impl Default for GoofishMtopSignProvider {
    fn default() -> Self {
        Self {
            app_key: DEFAULT_MTOP_APP_KEY.to_owned(),
        }
    }
}

impl GoofishMtopSignProvider {
    pub fn new(app_key: impl Into<String>) -> Self {
        let key = app_key.into();
        Self {
            app_key: if key.trim().is_empty() {
                DEFAULT_MTOP_APP_KEY.to_owned()
            } else {
                key
            },
        }
    }
}

#[async_trait]
impl SignProvider for GoofishMtopSignProvider {
    async fn sign(&self, ctx: &SignContext<'_>) -> Result<SignedParams, ProtocolError> {
        let token = extract_m_h5_token(ctx.cookie_header).unwrap_or("");
        let ts = ctx.timestamp_ms.to_string();
        let sign_input = format!("{token}&{ts}&{}&{}", self.app_key, ctx.data);
        let sign = md5_hex(sign_input.as_bytes());

        Ok(SignedParams {
            query: vec![
                ("jsv".into(), "2.7.2".into()),
                ("appKey".into(), self.app_key.clone()),
                ("t".into(), ts),
                ("sign".into(), sign),
                ("v".into(), ctx.version.to_owned()),
                ("type".into(), "originaljson".into()),
                ("accountSite".into(), "xianyu".into()),
                ("dataType".into(), "json".into()),
                ("timeout".into(), "20000".into()),
                ("api".into(), ctx.api.to_owned()),
                ("sessionOption".into(), "AutoLoginOnly".into()),
            ],
            headers: vec![
                ("Accept".into(), "application/json".into()),
                ("Accept-Language".into(), "zh-CN,zh;q=0.9".into()),
                ("Cache-Control".into(), "no-cache".into()),
                ("Pragma".into(), "no-cache".into()),
                ("Sec-Fetch-Dest".into(), "empty".into()),
                ("Sec-Fetch-Mode".into(), "cors".into()),
                ("Sec-Fetch-Site".into(), "same-site".into()),
            ],
        })
    }
}

/// 从 Cookie 头中提取 `_m_h5_tk` 的签名令牌前缀（`_` 之前的部分）。
pub fn extract_m_h5_token(cookie_header: &str) -> Option<&str> {
    for part in cookie_header.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            if k.trim() == "_m_h5_tk" {
                let raw = v.trim();
                let token = raw.split('_').next().unwrap_or("");
                if !token.is_empty() {
                    return Some(token);
                }
            }
        }
    }
    None
}

/// 占位签名器（仅供单元测试快速失败使用）。
#[derive(Debug, Default, Clone, Copy)]
pub struct UnimplementedSignProvider;

#[async_trait]
impl SignProvider for UnimplementedSignProvider {
    async fn sign(&self, _ctx: &SignContext<'_>) -> Result<SignedParams, ProtocolError> {
        Err(ProtocolError::NotImplemented("SignProvider not configured"))
    }
}

/// RFC 1321 标准 MD5 实现（专用于 MTOP 协议签名，不用于密码存储）。
pub(crate) fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());

    let mut out = String::with_capacity(32);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1321_md5_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
    }

    #[tokio::test]
    async fn goofish_mtop_sign_matches_formula() {
        let signer = GoofishMtopSignProvider::default();
        let ctx = SignContext {
            api: "mtop.taobao.idlemessage.pc.login.token",
            version: "1.0",
            data: r#"{"appKey":"444e9908a51d1cb236a27862abc769c9","deviceId":"dev1"}"#,
            timestamp_ms: 1700000000000,
            cookie_header: "unb=123; _m_h5_tk=deadbeef1234_1700009999000; cookie2=abc",
        };
        let signed = signer.sign(&ctx).await.unwrap();
        let expected = md5_hex(
            format!(
                "deadbeef1234&1700000000000&34839810&{}",
                ctx.data
            )
            .as_bytes(),
        );
        let got = signed
            .query
            .iter()
            .find(|(k, _)| k == "sign")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert_eq!(got, expected);
    }
}
