//! 发货模板渲染与确认关键词匹配。

/// 发货消息模板上下文。
#[derive(Debug, Clone, Default)]
pub struct TemplateContext<'a> {
    pub card_keys: &'a str,
    pub buyer_nick: &'a str,
    pub item_title: &'a str,
    pub sku_name: &'a str,
    pub order_id: &'a str,
    pub quantity: i64,
}

/// 渲染发货消息模板。支持占位符：
/// `{card_keys}`、`{buyer_nick}`、`{item_title}`、`{sku_name}`、`{order_id}`、`{quantity}`。
///
/// 若模板未包含 `{card_keys}`，会自动将卡密追加到末尾，防止配置疏漏导致买家收不到卡密。
pub fn render_delivery_message(template: &str, ctx: &TemplateContext<'_>) -> String {
    let tpl = if template.trim().is_empty() {
        "{card_keys}"
    } else {
        template
    };
    let has_keys_placeholder = tpl.contains("{card_keys}");
    let mut out = tpl
        .replace("{card_keys}", ctx.card_keys)
        .replace("{buyer_nick}", ctx.buyer_nick)
        .replace("{item_title}", ctx.item_title)
        .replace("{sku_name}", ctx.sku_name)
        .replace("{order_id}", ctx.order_id)
        .replace("{quantity}", &ctx.quantity.to_string());

    if !has_keys_placeholder && !ctx.card_keys.is_empty() {
        out.push('\n');
        out.push_str(ctx.card_keys);
    }
    out
}

/// 校验买家消息是否命中确认关键词（去除首尾空白、大小写不敏感包含匹配）。
/// 若关键词列表为空，默认匹配 `确认` / `确认收货`。
pub fn matches_confirmation_keywords(message: &str, keywords: &[String]) -> bool {
    let msg = message.trim().to_lowercase();
    if msg.is_empty() {
        return false;
    }
    if keywords.is_empty() {
        return msg.contains("确认收货") || msg == "确认";
    }
    keywords.iter().any(|kw| {
        let kw = kw.trim().to_lowercase();
        !kw.is_empty() && msg.contains(&kw)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_placeholders() {
        let out = render_delivery_message(
            "亲爱的{buyer_nick}，订单{order_id}（{item_title}-{sku_name} x{quantity}）：\n{card_keys}",
            &TemplateContext {
                card_keys: "KEY-1\nKEY-2",
                buyer_nick: "小明",
                item_title: "会员月卡",
                sku_name: "30天",
                order_id: "O123",
                quantity: 2,
            },
        );
        assert_eq!(out, "亲爱的小明，订单O123（会员月卡-30天 x2）：\nKEY-1\nKEY-2");
    }

    #[test]
    fn appends_keys_if_placeholder_missing() {
        let out = render_delivery_message(
            "感谢购买！",
            &TemplateContext {
                card_keys: "KEY-9",
                ..Default::default()
            },
        );
        assert_eq!(out, "感谢购买！\nKEY-9");
    }

    #[test]
    fn confirmation_keyword_matching() {
        let kws = vec!["确认收货".to_owned(), "OK".to_owned()];
        assert!(matches_confirmation_keywords("我确认收货了", &kws));
        assert!(matches_confirmation_keywords("  ok  ", &kws));
        assert!(!matches_confirmation_keywords("在吗", &kws));
        assert!(matches_confirmation_keywords("确认收货", &[]));
        assert!(!matches_confirmation_keywords("  ", &kws));
    }
}
