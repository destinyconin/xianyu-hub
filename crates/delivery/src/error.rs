use thiserror::Error;
use xh_domain::crypto::CryptoError;
use xh_domain::{InvalidTransition, ParseEnumError};
use xh_protocol::ProtocolError;
use xh_storage::StorageError;

#[derive(Debug, Error)]
pub enum DeliveryError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Transition(#[from] InvalidTransition),
    #[error(transparent)]
    ParseEnum(#[from] ParseEnumError),
    #[error("no delivery binding configured for account={account_id}, item={item_id}, sku={sku:?}")]
    BindingNotFound {
        account_id: i64,
        item_id: String,
        sku: String,
    },
    #[error("insufficient card stock in group {group_id}: needed {needed}, available {available}")]
    InsufficientStock {
        group_id: i64,
        needed: usize,
        available: usize,
    },
    #[error("order {order_id} missing chat session_id")]
    MissingSessionId { order_id: String },
    #[error("delivery record not found: {0}")]
    RecordNotFound(String),
    #[error("card key not found or invalid state: {0}")]
    CardKeyInvalid(String),
    #[error("external card API error: {0}")]
    ExternalApi(String),
    #[error("external card API signature verification failed: {0}")]
    ExternalSignatureInvalid(String),
    #[error("invalid binding configuration: {0}")]
    InvalidConfig(String),
    #[error("delivery lease lost or optimistic lock conflict on order {0}")]
    ConcurrencyConflict(String),
}

impl DeliveryError {
    /// 是否属于协议会话级致命错误（如 Cookie 失效、滑块风控），需要通知 supervisor 熔断账号。
    pub fn is_session_fatal(&self) -> bool {
        matches!(self, Self::Protocol(e) if e.is_session_fatal())
    }

    /// 是否属于配置/参数级不可自愈错误，应直接人工介入而非盲目重试。
    pub fn is_non_retryable(&self) -> bool {
        matches!(
            self,
            Self::BindingNotFound { .. }
                | Self::InvalidConfig(_)
                | Self::ExternalSignatureInvalid(_)
                | Self::Transition(_)
        )
    }
}
