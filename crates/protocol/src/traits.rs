use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use futures::Stream;
use xh_domain::account::{ProtocolKind, ProxyConfig};
use xh_domain::ids::{AccountId, ItemId, OrderId, XianyuUserId};
use xh_domain::secret::SecretString;

use crate::error::ProtocolError;
use crate::types::{ChatTarget, OrderDetail, ProtocolEvent, SendReceipt};

/// 长连接事件流。流结束即表示连接已关闭（通常最后一个元素为 `Disconnected`）。
pub type EventStream = Pin<Box<dyn Stream<Item = ProtocolEvent> + Send + 'static>>;

/// 闲鱼协议抽象。所有方法必须是「单账号」语义：实例与账号一一绑定，
/// 内部持有该账号独立的 Cookie、代理与连接，绝不跨账号共享。
#[async_trait]
pub trait XianyuProtocol: Send + Sync + 'static {
    /// 实现名称（web / mock），用于日志与指标。
    fn kind(&self) -> &'static str;

    /// 建立 WS 长连接并返回标准化事件流。
    async fn connect_ws(&self) -> Result<EventStream, ProtocolError>;

    /// 主动断开长连接（风控熔断 / 优雅停机）。
    async fn disconnect(&self);

    async fn send_text_message(
        &self,
        target: &ChatTarget,
        text: &str,
    ) -> Result<SendReceipt, ProtocolError>;

    async fn send_image_message(
        &self,
        target: &ChatTarget,
        image: &[u8],
    ) -> Result<SendReceipt, ProtocolError>;

    /// 拉取订单详情（买家、商品、SKU、数量、状态）。
    async fn fetch_order_detail(&self, order_id: &OrderId) -> Result<OrderDetail, ProtocolError>;

    /// 虚拟商品无需物流发货。
    async fn confirm_virtual_shipment(&self, order_id: &OrderId) -> Result<(), ProtocolError>;

    /// 擦亮商品。
    async fn polish_item(&self, item_id: &ItemId) -> Result<(), ProtocolError>;

    /// 拉取「已付款待发货」订单列表（补偿任务防 WS 漏推）。
    async fn list_pending_shipments(&self) -> Result<Vec<OrderId>, ProtocolError>;

    /// 热更新 Cookie（保活续期后调用，无需重建实例）。
    async fn update_cookie(&self, cookie: SecretString) -> Result<(), ProtocolError>;
}

/// 构造协议实例所需的账号上下文。
#[derive(Debug, Clone)]
pub struct AccountContext {
    pub account_id: AccountId,
    pub account_name: String,
    pub protocol_kind: ProtocolKind,
    pub xianyu_user_id: Option<XianyuUserId>,
    pub cookie: SecretString,
    pub proxy: ProxyConfig,
    pub user_agent: Option<String>,
}

impl AccountContext {
    pub fn new(account_id: AccountId, account_name: impl Into<String>) -> Self {
        Self {
            account_id,
            account_name: account_name.into(),
            protocol_kind: ProtocolKind::Web,
            xianyu_user_id: None,
            cookie: SecretString::default(),
            proxy: ProxyConfig::direct(),
            user_agent: None,
        }
    }
}

/// 协议实例工厂：supervisor 通过它为每个账号创建独立实例。
pub trait ProtocolFactory: Send + Sync + 'static {
    fn create(&self, ctx: &AccountContext) -> Result<Arc<dyn XianyuProtocol>, ProtocolError>;
}

/// 路由工厂：按账号的 [`ProtocolKind`] 分发到 `web` 或 `mock` 工厂，允许生产账号与测试账号共存。
pub struct RouterProtocolFactory {
    web: Arc<dyn ProtocolFactory>,
    mock: Arc<dyn ProtocolFactory>,
}

impl RouterProtocolFactory {
    pub fn new(web: Arc<dyn ProtocolFactory>, mock: Arc<dyn ProtocolFactory>) -> Self {
        Self { web, mock }
    }
}

impl ProtocolFactory for RouterProtocolFactory {
    fn create(&self, ctx: &AccountContext) -> Result<Arc<dyn XianyuProtocol>, ProtocolError> {
        match ctx.protocol_kind {
            ProtocolKind::Web => self.web.create(ctx),
            ProtocolKind::Mock => self.mock.create(ctx),
        }
    }
}
