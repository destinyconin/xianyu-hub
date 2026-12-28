use serde::{Deserialize, Serialize};

/// 数据库连接配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    /// 支持：
    /// - `sqlite://./data/xianyu-hub.db`
    /// - `sqlite::memory:`（测试用）
    /// - `postgres://user:pass@host:5432/xianyu_hub`
    pub url: String,
    /// 连接池最大连接数。SQLite WAL 模式下建议 4~8，PostgreSQL 可按需调高。
    pub max_connections: u32,
    /// SQLite `busy_timeout`（毫秒），写锁竞争时的等待时间，防止高并发瞬间报 `SQLITE_BUSY`。
    pub busy_timeout_ms: u64,
    /// 获取连接的超时时间（毫秒）。
    pub acquire_timeout_ms: u64,
    /// 启动时自动执行 SQL 迁移。
    pub auto_migrate: bool,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: "sqlite://./data/xianyu-hub.db".to_owned(),
            max_connections: 8,
            busy_timeout_ms: 10_000,
            acquire_timeout_ms: 15_000,
            auto_migrate: true,
        }
    }
}

impl DatabaseConfig {
    pub fn sqlite_memory() -> Self {
        Self {
            url: "sqlite::memory:".to_owned(),
            max_connections: 1,
            busy_timeout_ms: 5_000,
            acquire_timeout_ms: 5_000,
            auto_migrate: true,
        }
    }

    pub fn sqlite_file(path: &std::path::Path) -> Self {
        // Windows 路径统一转为正斜杠，确保 sqlx SqliteConnectOptions 解析一致。
        let normalized = path.to_string_lossy().replace('\\', "/");
        Self {
            url: format!("sqlite://{normalized}"),
            ..Self::default()
        }
    }
}
