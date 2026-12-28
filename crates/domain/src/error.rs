use thiserror::Error;

use crate::crypto::CryptoError;

/// 字符串无法解析为领域枚举。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid {type_name} value: {value:?}")]
pub struct ParseEnumError {
    pub type_name: &'static str,
    pub value: String,
}

/// 状态机非法迁移。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid {machine} transition: {from} --{event}--> ? ({reason})")]
pub struct InvalidTransition {
    pub machine: &'static str,
    pub from: &'static str,
    pub event: &'static str,
    pub reason: &'static str,
}

/// 领域层统一错误。
#[derive(Debug, Error)]
pub enum DomainError {
    #[error(transparent)]
    InvalidTransition(#[from] InvalidTransition),
    #[error(transparent)]
    ParseEnum(#[from] ParseEnumError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("validation failed: {0}")]
    Validation(String),
}
