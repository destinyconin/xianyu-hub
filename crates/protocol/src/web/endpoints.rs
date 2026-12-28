//! 接口地址与 API 名称配置。全部可通过配置文件覆盖，**不在业务代码中硬编码**。
//!
//! 约定：API 名称以 `TODO` 开头表示尚未对接，调用时直接返回 `ProtocolError::NotImplemented`，
//! 不会向平台发出任何请求（避免用错误参数触发风控）。

use serde::{Deserialize, Serialize};

/// 一个 mtop 风格的 HTTP API（名称 + 版本）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtopApi {
    pub name: String,
    pub version: String,
}

impl MtopApi {
    pub fn todo(hint: &str) -> Self {
        Self {
            name: format!("TODO:{hint}"),
            version: "1.0".into(),
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.name.is_empty() && !self.name.starts_with("TODO")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebEndpoints {
    /// IM 长连接地址。
    // TODO: 对接抓包/参考开源协议实现 —— 以实际抓包为准。
    pub ws_url: String,
    /// mtop 网关前缀，最终 URL 形如 `{mtop_base}{api.name}/{api.version}/`。
    // TODO: 对接抓包/参考开源协议实现 —— 以实际抓包为准。
    pub mtop_base: String,
    /// 浏览器 Origin / Referer。
    pub origin: String,
    /// Cookie 作用域（写入 Cookie Jar 时使用）。
    pub cookie_url: String,
    /// 获取 IM 长连接 accessToken。
    pub api_ws_token: MtopApi,
    /// 订单详情。
    pub api_order_detail: MtopApi,
    /// 虚拟发货（无需物流）。
    pub api_confirm_shipment: MtopApi,
    /// 擦亮商品。
    pub api_polish_item: MtopApi,
    /// 待发货订单列表。
    pub api_pending_orders: MtopApi,
    /// 图片上传地址（发送图片消息前需先上传）。
    pub image_upload_url: String,
}

impl Default for WebEndpoints {
    fn default() -> Self {
        Self {
            // TODO: 对接抓包/参考开源协议实现
            ws_url: "wss://wss-goofish.dingtalk.com/".into(),
            // TODO: 对接抓包/参考开源协议实现
            mtop_base: "https://h5api.m.goofish.com/h5/".into(),
            origin: "https://www.goofish.com".into(),
            cookie_url: "https://www.goofish.com/".into(),
            api_ws_token: MtopApi::todo("im.login.token"),
            api_order_detail: MtopApi::todo("order.detail"),
            api_confirm_shipment: MtopApi::todo("order.virtual.ship"),
            api_polish_item: MtopApi::todo("item.polish"),
            api_pending_orders: MtopApi::todo("order.pending.list"),
            image_upload_url: "TODO:image.upload".into(),
        }
    }
}

impl WebEndpoints {
    pub fn mtop_url(&self, api: &MtopApi) -> String {
        format!(
            "{}/{}/{}/",
            self.mtop_base.trim_end_matches('/'),
            api.name,
            api.version
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn todo_apis_are_not_configured() {
        let e = WebEndpoints::default();
        assert!(!e.api_order_detail.is_configured());
        let api = MtopApi {
            name: "mtop.demo.api".into(),
            version: "2.0".into(),
        };
        assert!(api.is_configured());
        assert_eq!(e.mtop_url(&api), "https://h5api.m.goofish.com/h5/mtop.demo.api/2.0/");
    }
}
