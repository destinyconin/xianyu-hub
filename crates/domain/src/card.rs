//! 卡密状态机。核心不变式：**已分配（Allocated）的卡密永远不会回到 Available**，
//! 即使发送失败也只会重发同一张卡密；退款时直接作废（Voided）。

use crate::error::InvalidTransition;

string_enum! {
    pub enum CardKeyStatus {
        Available => "available",
        Allocated => "allocated",
        Delivered => "delivered",
        Voided => "voided",
    }
}

string_enum! {
    pub enum CardKeyEvent {
        /// 事务内绑定到订单。
        Allocate => "allocate",
        /// 发货消息已成功送达。
        MarkDelivered => "mark_delivered",
        /// 作废（手动下架 / 退款）。
        Void => "void",
    }
}

impl CardKeyStatus {
    pub fn transition(self, event: CardKeyEvent) -> Result<CardKeyStatus, InvalidTransition> {
        use CardKeyEvent as E;
        use CardKeyStatus as S;
        match (self, event) {
            (S::Available, E::Allocate) => Ok(S::Allocated),
            (S::Allocated, E::MarkDelivered) => Ok(S::Delivered),
            (S::Available | S::Allocated, E::Void) => Ok(S::Voided),
            _ => Err(InvalidTransition {
                machine: "card_key",
                from: self.as_str(),
                event: event.as_str(),
                reason: "transition not allowed",
            }),
        }
    }
}

/// 规范化单条卡密文本：去除首尾空白与 BOM，空行返回 `None`。
pub fn normalize_secret(raw: &str) -> Option<String> {
    let s = raw.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::CardKeyEvent as E;
    use super::CardKeyStatus as S;
    use super::*;

    #[test]
    fn allocated_never_returns_to_available() {
        for from in S::ALL {
            for ev in E::ALL {
                if let Ok(to) = from.transition(*ev) {
                    assert_ne!(to, S::Available, "{from} --{ev}--> available is forbidden");
                }
            }
        }
    }

    #[test]
    fn lifecycle() {
        assert_eq!(S::Available.transition(E::Allocate).unwrap(), S::Allocated);
        assert_eq!(S::Allocated.transition(E::MarkDelivered).unwrap(), S::Delivered);
        assert_eq!(S::Allocated.transition(E::Void).unwrap(), S::Voided);
        assert!(S::Delivered.transition(E::Void).is_err());
        assert!(S::Allocated.transition(E::Allocate).is_err());
        assert!(S::Voided.transition(E::Allocate).is_err());
    }

    #[test]
    fn normalize() {
        assert_eq!(normalize_secret("  \u{feff}ABC-123 \r\n").as_deref(), Some("ABC-123"));
        assert_eq!(normalize_secret("   \t"), None);
    }
}
