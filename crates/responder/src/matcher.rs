//! 规则匹配器（精确 / 包含 / 正则缓存）与回复动态变量渲染。

use dashmap::DashMap;
use regex::Regex;
use tracing::warn;
use xh_domain::reply::MatchType;

use crate::types::ReplyRule;

/// 回复模板动态变量。
#[derive(Debug, Clone, Default)]
pub struct ReplyTemplateVars<'a> {
    pub buyer_nick: &'a str,
    pub item_title: &'a str,
    pub sku_name: &'a str,
    pub order_status: &'a str,
}

/// 渲染回复中的动态变量：`{buyer_nick}`、`{item_title}`、`{sku_name}`、`{order_status}`。
pub fn render_reply_vars(template: &str, vars: &ReplyTemplateVars<'_>) -> String {
    template
        .replace("{buyer_nick}", vars.buyer_nick)
        .replace("{item_title}", vars.item_title)
        .replace("{sku_name}", vars.sku_name)
        .replace("{order_status}", vars.order_status)
}

/// 线程安全的规则匹配器，内置正则表达式编译缓存。
#[derive(Debug, Default)]
pub struct RuleMatcher {
    regex_cache: DashMap<String, Regex>,
}

impl RuleMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// 校验单条规则是否命中文本。
    pub fn matches(&self, rule: &ReplyRule, text: &str) -> bool {
        let pattern = rule.pattern.trim();
        if pattern.is_empty() {
            return false;
        }
        match rule.match_type {
            MatchType::Exact => text.trim().to_lowercase() == pattern.to_lowercase(),
            MatchType::Contains => text.to_lowercase().contains(&pattern.to_lowercase()),
            MatchType::Regex => self.matches_regex(pattern, text),
        }
    }

    fn matches_regex(&self, pattern: &str, text: &str) -> bool {
        if let Some(re) = self.regex_cache.get(pattern) {
            return re.is_match(text);
        }
        match Regex::new(pattern) {
            Ok(re) => {
                let matched = re.is_match(text);
                if self.regex_cache.len() > 1024 {
                    self.regex_cache.clear();
                }
                self.regex_cache.insert(pattern.to_owned(), re);
                matched
            }
            Err(e) => {
                warn!(pattern, error = %e, "ignoring invalid regex rule");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use xh_domain::reply::ReplyLayer;

    use super::*;

    fn rule(match_type: MatchType, pattern: &str) -> ReplyRule {
        ReplyRule {
            id: 1,
            account_id: None,
            item_id: None,
            layer: ReplyLayer::Keyword,
            match_type,
            pattern: pattern.into(),
            reply_content: "ok".into(),
            reply_image_url: None,
            priority: 100,
            enabled: true,
            hit_count: 0,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn match_types_work() {
        let m = RuleMatcher::new();
        assert!(m.matches(&rule(MatchType::Exact, "在吗"), "  在吗 "));
        assert!(!m.matches(&rule(MatchType::Exact, "在吗"), "你好在吗"));
        assert!(m.matches(&rule(MatchType::Contains, "发货"), "请问多久发货啊"));
        assert!(m.matches(&rule(MatchType::Regex, r"^\d{6,}\s*单号"), "123456 单号查一下"));
        assert!(!m.matches(&rule(MatchType::Regex, "[invalid("), "anything"));
    }

    #[test]
    fn template_vars_render() {
        let out = render_reply_vars(
            "你好{buyer_nick}，关于{item_title}({sku_name})当前状态：{order_status}",
            &ReplyTemplateVars {
                buyer_nick: "小王",
                item_title: "会员卡",
                sku_name: "季卡",
                order_status: "completed",
            },
        );
        assert_eq!(out, "你好小王，关于会员卡(季卡)当前状态：completed");
    }
}
