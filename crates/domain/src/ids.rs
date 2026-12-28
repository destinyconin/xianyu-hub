//! 强类型 ID。平台侧 ID 一律按字符串处理（闲鱼订单号可能超过 i64 / JS 安全整数范围）。

use std::fmt;

use serde::{Deserialize, Serialize};

macro_rules! string_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

string_id!(
    /// 闲鱼订单号。
    OrderId
);
string_id!(
    /// 闲鱼商品 ID。
    ItemId
);
string_id!(
    /// 买家（对端用户）平台 ID。
    BuyerId
);
string_id!(
    /// 聊天会话 ID（cid）。
    SessionId
);
string_id!(
    /// 平台消息 ID（用于 WS 重复推送去重）。
    MessageId
);
string_id!(
    /// 我方账号在平台上的用户 ID。
    XianyuUserId
);

/// 本地账号主键。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AccountId(pub i64);

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<i64> for AccountId {
    fn from(v: i64) -> Self {
        Self(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_serialize_transparently() {
        let id = OrderId::new("3141592653589793238");
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"3141592653589793238\"");
        let back: OrderId = serde_json::from_str("\"42\"").unwrap();
        assert_eq!(back.as_str(), "42");
        assert_eq!(serde_json::to_string(&AccountId(7)).unwrap(), "7");
    }
}
