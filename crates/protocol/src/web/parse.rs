//! HTTP 响应 JSON 字段解析。字段路径集中于此文件，协议变更时只需修改这里。

use serde_json::Value;
use xh_domain::account::RiskKind;
use xh_domain::ids::OrderId;

use crate::error::ProtocolError;
use crate::types::OrderDetail;

/// mtop `ret` 错误码前缀 -> 错误分类。
///
/// 这是「错误分类表」而非签名算法：前缀来自公开资料/社区经验，可能随平台调整。
// TODO: 对接抓包/参考开源协议实现 —— 结合实际抓包补充/修正错误码。
const RET_CODE_TABLE: &[(&str, RetClass)] = &[
    ("SUCCESS", RetClass::Success),
    ("FAIL_SYS_TOKEN_EXOIRED", RetClass::TokenRefreshable),
    ("FAIL_SYS_TOKEN_EXPIRED", RetClass::TokenRefreshable),
    ("FAIL_SYS_TOKEN_EMPTY", RetClass::TokenRefreshable),
    ("FAIL_SYS_ILLEGAL_ACCESS", RetClass::TokenRefreshable),
    ("FAIL_SYS_SESSION_EXPIRED", RetClass::SessionExpired),
    ("FAIL_SYS_USER_VALIDATE", RetClass::Risk(RiskKind::SliderCaptcha)),
    ("RGV587_ERROR", RetClass::Risk(RiskKind::SliderCaptcha)),
    ("FAIL_SYS_TRAFFIC_LIMIT", RetClass::RateLimited),
    ("FAIL_SYS_FLOWLIMIT", RetClass::RateLimited),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetClass {
    Success,
    /// 网关 h5 token 过期：通常刷新 token 后重试一次即可（不等同于登录失效）。
    TokenRefreshable,
    /// 登录会话失效：需要重新登录。
    SessionExpired,
    Risk(RiskKind),
    RateLimited,
    Other,
}

/// 根据 `ret` 首个元素分类。
pub fn classify_ret(ret: &str) -> RetClass {
    RET_CODE_TABLE
        .iter()
        .find(|(prefix, _)| ret.starts_with(prefix))
        .map(|(_, c)| *c)
        .unwrap_or(RetClass::Other)
}

/// 校验 mtop 响应信封，成功时返回 `data` 节点。
pub fn unwrap_mtop_envelope(body: &Value) -> Result<&Value, ProtocolError> {
    let ret = body
        .get("ret")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError::Decode("missing `ret` field".into()))?;
    let (code, message) = ret.split_once("::").unwrap_or((ret, ""));
    match classify_ret(ret) {
        RetClass::Success => body
            .get("data")
            .ok_or_else(|| ProtocolError::Decode("missing `data` field".into())),
        RetClass::TokenRefreshable => Err(ProtocolError::Rejected {
            code: code.to_owned(),
            message: format!("h5 token refresh required: {message}"),
        }),
        RetClass::SessionExpired => Err(ProtocolError::TokenExpired(message.to_owned())),
        RetClass::Risk(kind) => Err(ProtocolError::RiskChallenge {
            kind,
            detail: format!("{code}: {message}"),
        }),
        RetClass::RateLimited => Err(ProtocolError::RateLimited(message.to_owned())),
        RetClass::Other => Err(ProtocolError::Rejected {
            code: code.to_owned(),
            message: message.to_owned(),
        }),
    }
}

/// 解析 IM accessToken。
pub fn parse_ws_access_token(_data: &Value) -> Result<String, ProtocolError> {
    // TODO: 对接抓包/参考开源协议实现
    Err(ProtocolError::NotImplemented("parse_ws_access_token"))
}

/// 解析订单详情。
pub fn parse_order_detail(_order_id: &OrderId, _data: &Value) -> Result<OrderDetail, ProtocolError> {
    // TODO: 对接抓包/参考开源协议实现
    // 需提取：买家 ID / 昵称、商品 ID / 标题、SKU 规格、购买数量、订单状态、金额、会话 ID。
    Err(ProtocolError::NotImplemented("parse_order_detail"))
}

/// 解析待发货订单列表。
pub fn parse_pending_orders(_data: &Value) -> Result<Vec<OrderId>, ProtocolError> {
    // TODO: 对接抓包/参考开源协议实现
    Err(ProtocolError::NotImplemented("parse_pending_orders"))
}

/// 解析图片上传结果，返回图片 URL。
pub fn parse_image_upload(_body: &Value) -> Result<String, ProtocolError> {
    // TODO: 对接抓包/参考开源协议实现
    Err(ProtocolError::NotImplemented("parse_image_upload"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn envelope_success() {
        let body = json!({"ret": ["SUCCESS::调用成功"], "data": {"x": 1}});
        assert_eq!(unwrap_mtop_envelope(&body).unwrap()["x"], 1);
    }

    #[test]
    fn envelope_errors_are_classified() {
        let e = unwrap_mtop_envelope(&json!({"ret": ["FAIL_SYS_SESSION_EXPIRED::Session过期"]})).unwrap_err();
        assert!(matches!(e, ProtocolError::TokenExpired(_)));
        assert!(e.is_session_fatal());

        let e = unwrap_mtop_envelope(&json!({"ret": ["RGV587_ERROR::SM::哎哟喂"]})).unwrap_err();
        assert!(matches!(e, ProtocolError::RiskChallenge { kind: RiskKind::SliderCaptcha, .. }));

        let e = unwrap_mtop_envelope(&json!({"ret": ["FAIL_SYS_TOKEN_EXOIRED::令牌过期"]})).unwrap_err();
        assert!(!e.is_session_fatal());

        let e = unwrap_mtop_envelope(&json!({"ret": ["FAIL_BIZ_X::业务错误"]})).unwrap_err();
        assert_eq!(
            e,
            ProtocolError::Rejected {
                code: "FAIL_BIZ_X".into(),
                message: "业务错误".into()
            }
        );

        assert!(matches!(
            unwrap_mtop_envelope(&json!({"data": {}})),
            Err(ProtocolError::Decode(_))
        ));
    }
}
