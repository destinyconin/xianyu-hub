//! 闲鱼（Goofish）Web 接口地址与 API 名称配置。
//!
//! 全部参数均可通过 `config.toml` 或 `XIANYU_PROTOCOL__ENDPOINTS__*` 环境变量覆盖。

use serde::{Deserialize, Serialize};

/// 默认闲鱼 Web MTOP appKey。
pub const DEFAULT_MTOP_APP_KEY: &str = "34839810";
/// 默认闲鱼 Web IM WebSocket app-key。
pub const DEFAULT_WS_APP_KEY: &str = "444e9908a51d1cb236a27862abc769c9";

/// 一个 mtop 风格的 HTTP API（名称 + 版本）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtopApi {
    pub name: String,
    pub version: String,
}

impl MtopApi {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
        }
    }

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
    /// IM 长连接地址（Goofish / DingTalk IMPaaS）。
    pub ws_url: String,
    /// mtop 网关前缀，最终 URL 形如 `{mtop_base}/{api.name}/{api.version}/`。
    pub mtop_base: String,
    /// MTOP 签名使用的 appKey。
    pub mtop_app_key: String,
    /// IM WebSocket 注册与获取 token 使用的 appKey。
    pub ws_app_key: String,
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
    /// 待评价订单列表（自动好评轮询兜底）。
    pub api_pending_rates: MtopApi,
    /// 卖家发表好评。
    pub api_rate_create: MtopApi,
    /// 向买家发送「求小红花」互动请求。
    pub api_red_flower: MtopApi,
    /// 个人版账号在售商品列表。
    pub api_item_list: MtopApi,
    /// 鱼小铺专业版在售商品列表（自带多规格 SKU 明细）。
    pub api_seller_item_list: MtopApi,
    /// 鱼小铺专业版商品编辑详情（卖家鉴权接口，含完整描述、图片与 SKU ID，无公开页滑块风控）。
    pub api_seller_item_detail: MtopApi,
    /// 单个商品公开详情（兜底，含 SKU ID、规格、价格、库存、图片、描述）。
    pub api_item_detail: MtopApi,
    /// 图片上传地址（发送图片消息前需先上传）。
    pub image_upload_url: String,
}

impl Default for WebEndpoints {
    fn default() -> Self {
        Self {
            ws_url: "wss://wss-goofish.dingtalk.com/".into(),
            mtop_base: "https://h5api.m.goofish.com/h5/".into(),
            mtop_app_key: DEFAULT_MTOP_APP_KEY.into(),
            ws_app_key: DEFAULT_WS_APP_KEY.into(),
            origin: "https://www.goofish.com".into(),
            cookie_url: "https://www.goofish.com/".into(),
            api_ws_token: MtopApi::new("mtop.taobao.idlemessage.pc.login.token", "1.0"),
            api_order_detail: MtopApi::new("mtop.idle.web.trade.order.detail", "1.0"),
            api_confirm_shipment: MtopApi::new("mtop.taobao.idle.logistic.consign.dummy", "1.0"),
            api_polish_item: MtopApi::new("mtop.taobao.idle.item.polish", "1.0"),
            api_pending_orders: MtopApi::new("mtop.taobao.idle.trade.merchant.sold.get", "1.0"),
            api_pending_rates: MtopApi::new("mtop.taobao.idle.merchant.rate.list", "1.0"),
            api_rate_create: MtopApi::new("mtop.taobao.idle.rate.create", "4.0"),
            api_red_flower: MtopApi::new("mtop.taobao.idlemessage.red.flower", "1.0"),
            api_item_list: MtopApi::new("mtop.idle.web.xyh.item.list", "1.0"),
            api_seller_item_list: MtopApi::new("mtop.alibaba.idle.seller.pc.common.item.search", "1.0"),
            api_seller_item_detail: MtopApi::new("mtop.idle.pc.backend.idleitem.editdetail", "1.0"),
            api_item_detail: MtopApi::new("mtop.taobao.idle.pc.detail", "1.0"),
            image_upload_url:
                "https://stream-upload.goofish.com/api/upload.api?floderId=0&appkey=xy_chat&_input_charset=utf-8"
                    .into(),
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
    fn default_goofish_endpoints_are_configured() {
        let e = WebEndpoints::default();
        assert!(e.api_ws_token.is_configured());
        assert!(e.api_order_detail.is_configured());
        assert!(e.api_confirm_shipment.is_configured());
        assert_eq!(
            e.mtop_url(&e.api_ws_token),
            "https://h5api.m.goofish.com/h5/mtop.taobao.idlemessage.pc.login.token/1.0/"
        );
    }
}
