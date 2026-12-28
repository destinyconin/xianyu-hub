//! 请求签名插件点。
//!
//! **重要约束**：本项目不编造任何未公开的签名算法。真实实现请参考你提供的开源协议代码
//! （例如 Python 版本中计算 sign 的函数），在新的 `SignProvider` 实现中保持完全一致，
//! 并补充真实报文的单元测试。签名也可以委托给外部签名服务（async 接口已预留）。

use async_trait::async_trait;

use crate::error::ProtocolError;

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
    /// 当前 Cookie 头（签名 token 通常从 Cookie 中提取，例如 h5 token）。
    /// 包含敏感信息，实现方禁止打印。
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

/// 默认实现：尚未对接，任何调用都返回 NotImplemented（不会发出未签名请求）。
#[derive(Debug, Default, Clone, Copy)]
pub struct UnimplementedSignProvider;

#[async_trait]
impl SignProvider for UnimplementedSignProvider {
    async fn sign(&self, _ctx: &SignContext<'_>) -> Result<SignedParams, ProtocolError> {
        // TODO: 对接抓包/参考开源协议实现
        Err(ProtocolError::NotImplemented(
            "SignProvider: 请参考开源协议实现填入签名算法",
        ))
    }
}
