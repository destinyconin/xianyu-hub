//! 聊天消息相关枚举。

string_enum! {
    pub enum ChatDirection {
        In => "in",
        Out => "out",
    }
}

string_enum! {
    pub enum ChatContentType {
        Text => "text",
        Image => "image",
        System => "system",
    }
}

/// 发货消息入库时使用的脱敏摘要，避免卡密明文落入 `chat_messages`。
pub fn delivery_message_placeholder(order_id: &str, key_count: usize) -> String {
    format!("[自动发货] 订单 {order_id} 已发送 {key_count} 条发货内容（明文已脱敏）")
}
