use thiserror::Error;
use xh_delivery::DeliveryError;
use xh_domain::ParseEnumError;
use xh_storage::StorageError;

#[derive(Debug, Error)]
pub enum ResponderError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    #[error(transparent)]
    ParseEnum(#[from] ParseEnumError),
    #[error(transparent)]
    Delivery(#[from] DeliveryError),
    #[error("invalid regex pattern `{pattern}`: {reason}")]
    InvalidRegex { pattern: String, reason: String },
    #[error("LLM request failed: {0}")]
    Llm(String),
    #[error("invalid responder configuration: {0}")]
    Config(String),
}
