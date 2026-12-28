//! 统一 HTTP JSON 错误响应映射（绝不暴露内部堆栈或敏感密文）。

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use thiserror::Error;
use xh_delivery::DeliveryError;
use xh_domain::crypto::CryptoError;
use xh_domain::{DomainError, ParseEnumError};
use xh_responder::ResponderError;
use xh_session_keeper::SessionError;
use xh_storage::StorageError;
use xh_supervisor::SupervisorError;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Unprocessable(String),
    #[error("{0}")]
    Internal(String),
}

impl ApiError {
    fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            Self::Unprocessable(_) => (StatusCode::UNPROCESSABLE_ENTITY, "unprocessable"),
            Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();
        let message = xh_domain::redact::redact(&self.to_string()).into_owned();
        let body = json!({
            "error": {
                "code": code,
                "message": message,
            }
        });
        (status, Json(body)).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        let se = StorageError::Sqlx(e);
        if se.is_unique_violation() {
            Self::Conflict("记录已存在（违反唯一约束）".into())
        } else if se.is_foreign_key_violation() {
            Self::Conflict("存在关联数据，禁止直接删除或修改".into())
        } else {
            Self::Internal(format!("database error: {se}"))
        }
    }
}

impl From<StorageError> for ApiError {
    fn from(e: StorageError) -> Self {
        if e.is_unique_violation() {
            Self::Conflict("记录已存在（违反唯一约束）".into())
        } else if e.is_foreign_key_violation() {
            Self::Conflict("存在关联数据，禁止直接删除".into())
        } else {
            Self::Internal(e.to_string())
        }
    }
}

impl From<DomainError> for ApiError {
    fn from(e: DomainError) -> Self {
        Self::BadRequest(e.to_string())
    }
}

impl From<ParseEnumError> for ApiError {
    fn from(e: ParseEnumError) -> Self {
        Self::BadRequest(e.to_string())
    }
}

impl From<CryptoError> for ApiError {
    fn from(e: CryptoError) -> Self {
        Self::Internal(e.to_string())
    }
}

impl From<SessionError> for ApiError {
    fn from(e: SessionError) -> Self {
        match e {
            SessionError::InvalidCookie(m) => Self::BadRequest(m),
            SessionError::Unsupported(k) => {
                Self::BadRequest(format!("当前登录模式 ({k}) 不支持扫码登录，请配置 Sidecar"))
            }
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<DeliveryError> for ApiError {
    fn from(e: DeliveryError) -> Self {
        match e {
            DeliveryError::RecordNotFound(m) => Self::NotFound(m),
            DeliveryError::CardKeyInvalid(m) | DeliveryError::InvalidConfig(m) => {
                Self::BadRequest(m)
            }
            DeliveryError::ConcurrencyConflict(m) => Self::Conflict(m),
            DeliveryError::Transition(t) => Self::Conflict(t.to_string()),
            DeliveryError::Sqlx(se) => Self::from(se),
            DeliveryError::Storage(se) => Self::from(se),
            other => Self::Unprocessable(other.to_string()),
        }
    }
}

impl From<ResponderError> for ApiError {
    fn from(e: ResponderError) -> Self {
        match e {
            ResponderError::InvalidRegex { pattern, reason } => {
                Self::BadRequest(format!("无效正则表达式 `{pattern}`: {reason}"))
            }
            ResponderError::Sqlx(se) => Self::from(se),
            ResponderError::Storage(se) => Self::from(se),
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<SupervisorError> for ApiError {
    fn from(e: SupervisorError) -> Self {
        match e {
            SupervisorError::AccountNotFound(id) => Self::NotFound(format!("账号 {id} 不存在")),
            SupervisorError::AlreadyManaged(id) => Self::Conflict(format!("账号 {id} 已在托管中")),
            SupervisorError::ActorStopped(id) => Self::Conflict(format!("账号 {id} 未运行")),
            SupervisorError::Domain(d) => Self::from(d),
            SupervisorError::Sqlx(se) => Self::from(se),
            SupervisorError::Storage(se) => Self::from(se),
            other => Self::Internal(other.to_string()),
        }
    }
}
