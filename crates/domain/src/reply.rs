//! 自动回复规则相关枚举。

string_enum! {
    /// 规则所在的责任链层级。
    pub enum ReplyLayer {
        /// 指定商品专属问答（优先级高于关键词层）。
        ItemExclusive => "item_exclusive",
        /// 商品级 / 全局关键词规则。
        Keyword => "keyword",
    }
}

string_enum! {
    pub enum MatchType {
        Exact => "exact",
        Contains => "contains",
        Regex => "regex",
    }
}

string_enum! {
    /// 出站消息来源（用于统计与审计）。
    pub enum ReplySource {
        Rule => "rule",
        Ai => "ai",
        Default => "default",
        Delivery => "delivery",
        Manual => "manual",
        System => "system",
    }
}
