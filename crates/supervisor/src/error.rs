use thiserror::Error;
use xh_domain::crypto::CryptoError;
use xh_domain::{DomainError, ParseEnumError};
use xh_protocol::ProtocolError;
use xh_storage::StorageError;

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    ParseEnum(#[from] ParseEnumError),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error("account {0} not found")]
    AccountNotFound(i64),
    #[error("account {0} actor is not running")]
    ActorStopped(i64),
    #[error("account {0} already managed")]
    AlreadyManaged(i64),
}
