//! # xh-storage
//!
//! 统一封装 SQLite（WAL + `BEGIN IMMEDIATE`）与 PostgreSQL 连接池，自动执行对应方言的
//! `sqlx` 迁移脚本，供 `delivery` / `supervisor` / `responder` / `notifier` / `server` 复用。

pub mod config;
pub mod error;
pub mod pool;

pub use config::DatabaseConfig;
pub use error::StorageError;
pub use pool::{DbKind, DbPool};
