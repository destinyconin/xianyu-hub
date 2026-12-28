use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("unsupported database url scheme (expected sqlite:// or postgres://)")]
    UnsupportedUrl,
    #[error("invalid database configuration: {0}")]
    Config(String),
    #[error("database io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database query error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("database migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

impl StorageError {
    /// 判断是否为唯一约束冲突（跨 SQLite 与 PostgreSQL）。
    pub fn is_unique_violation(&self) -> bool {
        match self {
            Self::Sqlx(e) => Self::is_sqlx_unique_violation(e),
            _ => false,
        }
    }

    pub fn is_sqlx_unique_violation(e: &sqlx::Error) -> bool {
        matches!(e, sqlx::Error::Database(db_err) if db_err.is_unique_violation())
    }

    /// 判断是否为外键约束冲突（兼容 SQLite `ON DELETE RESTRICT` 返回的 1811 错误码）。
    pub fn is_foreign_key_violation(&self) -> bool {
        match self {
            Self::Sqlx(sqlx::Error::Database(db_err)) => {
                db_err.is_foreign_key_violation()
                    || (db_err.code().as_deref() == Some("1811")
                        && db_err.message().contains("FOREIGN KEY"))
            }
            _ => false,
        }
    }
}
