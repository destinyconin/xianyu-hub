use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{PgPool, Postgres, Sqlite, SqlitePool, Transaction};
use tracing::info;

use crate::config::DatabaseConfig;
use crate::error::StorageError;

static SQLITE_MIGRATOR: Migrator = sqlx::migrate!("../../migrations/sqlite");
static POSTGRES_MIGRATOR: Migrator = sqlx::migrate!("../../migrations/postgres");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbKind {
    Sqlite,
    Postgres,
}

/// 跨 SQLite / PostgreSQL 的连接池枚举。
///
/// 相比 `sqlx::Any`，强类型枚举可以直接使用：
/// - SQLite 的 `PRAGMA journal_mode=WAL` 与 `BEGIN IMMEDIATE` 写锁事务；
/// - PostgreSQL 的 `FOR UPDATE SKIP LOCKED` 行级锁；
/// - 原生 `BLOB`/`BYTEA` 与 `BOOLEAN` 绑定，无驱动类型映射歧义。
#[derive(Clone, Debug)]
pub enum DbPool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

impl DbPool {
    pub async fn connect(cfg: &DatabaseConfig) -> Result<Self, StorageError> {
        let url = cfg.url.trim();
        let pool = if url.starts_with("sqlite:") {
            Self::connect_sqlite(cfg).await?
        } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            Self::connect_postgres(cfg).await?
        } else {
            return Err(StorageError::UnsupportedUrl);
        };

        if cfg.auto_migrate {
            pool.migrate().await?;
        }
        Ok(pool)
    }

    async fn connect_sqlite(cfg: &DatabaseConfig) -> Result<Self, StorageError> {
        let is_pure_memory = cfg.url == "sqlite::memory:" || cfg.url == "sqlite://:memory:";
        if !is_pure_memory {
            ensure_sqlite_parent_dir(&cfg.url)?;
        }

        let options = build_sqlite_options(&cfg.url)?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_millis(cfg.busy_timeout_ms))
            .foreign_keys(true);

        // `sqlite::memory:` 每个连接都会创建独立内存库，必须限制为 1 连接。
        let max_conns = if is_pure_memory {
            1
        } else {
            cfg.max_connections.max(1)
        };

        let pool = SqlitePoolOptions::new()
            .max_connections(max_conns)
            .acquire_timeout(Duration::from_millis(cfg.acquire_timeout_ms))
            .connect_with(options)
            .await?;

        info!(db = "sqlite", max_connections = max_conns, "database connected");
        Ok(Self::Sqlite(pool))
    }

    async fn connect_postgres(cfg: &DatabaseConfig) -> Result<Self, StorageError> {
        let max_conns = cfg.max_connections.max(1);
        let pool = PgPoolOptions::new()
            .max_connections(max_conns)
            .acquire_timeout(Duration::from_millis(cfg.acquire_timeout_ms))
            .connect(&cfg.url)
            .await?;

        info!(db = "postgres", max_connections = max_conns, "database connected");
        Ok(Self::Postgres(pool))
    }

    pub fn kind(&self) -> DbKind {
        match self {
            Self::Sqlite(_) => DbKind::Sqlite,
            Self::Postgres(_) => DbKind::Postgres,
        }
    }

    pub fn as_sqlite(&self) -> Option<&SqlitePool> {
        match self {
            Self::Sqlite(p) => Some(p),
            Self::Postgres(_) => None,
        }
    }

    pub fn as_postgres(&self) -> Option<&PgPool> {
        match self {
            Self::Postgres(p) => Some(p),
            Self::Sqlite(_) => None,
        }
    }

    /// 执行对应方言的 SQL 迁移。
    pub async fn migrate(&self) -> Result<(), StorageError> {
        match self {
            Self::Sqlite(p) => SQLITE_MIGRATOR.run(p).await?,
            Self::Postgres(p) => POSTGRES_MIGRATOR.run(p).await?,
        }
        Ok(())
    }

    /// 探活（健康检查）。
    pub async fn health_check(&self) -> Result<(), StorageError> {
        match self {
            Self::Sqlite(p) => {
                sqlx::query("SELECT 1").execute(p).await?;
            }
            Self::Postgres(p) => {
                sqlx::query("SELECT 1").execute(p).await?;
            }
        }
        Ok(())
    }

    /// 优雅关闭连接池。
    pub async fn close(&self) {
        match self {
            Self::Sqlite(p) => p.close().await,
            Self::Postgres(p) => p.close().await,
        }
    }

    /// 在 SQLite 上以 `BEGIN IMMEDIATE` 开启写事务：
    /// 立即获取 RESERVED 写锁并配合 `busy_timeout` 排队，彻底规避 WAL 下
    /// `BEGIN DEFERRED` 读升写时可能触发的即时 `SQLITE_BUSY` 死锁。
    pub async fn begin_sqlite_immediate(
        pool: &SqlitePool,
    ) -> Result<Transaction<'_, Sqlite>, StorageError> {
        Ok(pool.begin_with("BEGIN IMMEDIATE").await?)
    }

    /// 在 PostgreSQL 上开启标准事务（配合 `SELECT ... FOR UPDATE SKIP LOCKED`）。
    pub async fn begin_postgres(pool: &PgPool) -> Result<Transaction<'_, Postgres>, StorageError> {
        Ok(pool.begin().await?)
    }
}

fn build_sqlite_options(url: &str) -> Result<SqliteConnectOptions, StorageError> {
    let trimmed = url.trim();
    if trimmed == "sqlite::memory:"
        || trimmed == "sqlite://:memory:"
        || trimmed.contains('?')
    {
        return SqliteConnectOptions::from_str(trimmed)
            .map_err(|e| StorageError::Config(format!("invalid sqlite url: {e}")));
    }
    if let Some(path_part) = trimmed
        .strip_prefix("sqlite://")
        .or_else(|| trimmed.strip_prefix("sqlite:"))
    {
        if !path_part.is_empty() && path_part != ":memory:" {
            return Ok(SqliteConnectOptions::new().filename(path_part));
        }
    }
    SqliteConnectOptions::from_str(trimmed)
        .map_err(|e| StorageError::Config(format!("invalid sqlite url: {e}")))
}

fn ensure_sqlite_parent_dir(url: &str) -> Result<(), StorageError> {
    let without_scheme = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .unwrap_or(url);
    let path_part = without_scheme.split('?').next().unwrap_or("");
    if path_part.is_empty() || path_part == ":memory:" || without_scheme.contains("mode=memory") {
        return Ok(());
    }
    if let Some(parent) = Path::new(path_part).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sqlx::Row;
    use tempfile::TempDir;
    use xh_domain::crypto::{aad, blind_domain, Crypto};
    use xh_domain::time::now_ms;

    use super::*;

    #[tokio::test]
    async fn sqlite_wal_migrations_and_constraints() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("sub/test.db");
        let pool = DbPool::connect(&DatabaseConfig::sqlite_file(&db_path))
            .await
            .unwrap();
        assert_eq!(pool.kind(), DbKind::Sqlite);
        pool.health_check().await.unwrap();

        let sqlite = pool.as_sqlite().unwrap();

        // 1. 验证 WAL 与外键已启用
        let journal: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(sqlite)
            .await
            .unwrap();
        assert_eq!(journal.to_ascii_lowercase(), "wal");
        let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(sqlite)
            .await
            .unwrap();
        assert_eq!(fk, 1);

        // 2. 验证 13 张核心表全部创建
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != '_sqlx_migrations' ORDER BY name",
        )
        .fetch_all(sqlite)
        .await
        .unwrap();
        let expected = vec![
            "accounts",
            "alert_logs",
            "card_groups",
            "card_keys",
            "chat_messages",
            "conversations",
            "delivery_attempts",
            "delivery_bindings",
            "delivery_records",
            "invite_codes",
            "invite_redemptions",
            "items",
            "knowledge_snippets",
            "order_post_actions",
            "reply_rules",
            "system_settings",
            "user_sessions",
            "users",
        ];
        assert_eq!(tables, expected);

        // 3. 验证静态加密写入 + 盲索引去重 + order_id 唯一约束
        let crypto = Crypto::from_master_key(&[42u8; 32]);
        let ts = now_ms();
        let cookie_enc = crypto
            .encrypt_str("cookie2=secret; unb=1001", aad::ACCOUNT_COOKIE)
            .unwrap();

        let acc_id: i64 = sqlx::query_scalar(
            "INSERT INTO accounts (name, cookie_enc, created_at, updated_at) VALUES (?, ?, ?, ?) RETURNING id",
        )
        .bind("shop-a")
        .bind(&cookie_enc)
        .bind(ts)
        .bind(ts)
        .fetch_one(sqlite)
        .await
        .unwrap();

        let stored_cookie: Vec<u8> =
            sqlx::query_scalar("SELECT cookie_enc FROM accounts WHERE id = ?")
                .bind(acc_id)
                .fetch_one(sqlite)
                .await
                .unwrap();
        assert_eq!(
            crypto
                .decrypt_string(&stored_cookie, aad::ACCOUNT_COOKIE)
                .unwrap(),
            "cookie2=secret; unb=1001"
        );

        let group_id: i64 = sqlx::query_scalar(
            "INSERT INTO card_groups (name, created_at, updated_at) VALUES (?, ?, ?) RETURNING id",
        )
        .bind("vip-month")
        .bind(ts)
        .bind(ts)
        .fetch_one(sqlite)
        .await
        .unwrap();

        let secret_enc = crypto
            .encrypt_str("CARD-0001-AAAA", aad::CARD_SECRET)
            .unwrap();
        let secret_hash = crypto.blind_index(blind_domain::CARD_SECRET, b"CARD-0001-AAAA");

        sqlx::query(
            "INSERT INTO card_keys (group_id, secret_enc, secret_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(group_id)
        .bind(&secret_enc)
        .bind(&secret_hash)
        .bind(ts)
        .bind(ts)
        .execute(sqlite)
        .await
        .unwrap();

        // 迁移 0005 后允许同一卡密池写入重复 secret_hash（支持重复导入开关；普通模式在应用层去重）
        let dup_card = sqlx::query(
            "INSERT INTO card_keys (group_id, secret_enc, secret_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(group_id)
        .bind(&secret_enc)
        .bind(&secret_hash)
        .bind(ts)
        .bind(ts)
        .execute(sqlite)
        .await
        .unwrap();
        assert_eq!(dup_card.rows_affected(), 1);

        // 发货流水 order_id 唯一约束
        sqlx::query(
            "INSERT INTO delivery_records (account_id, order_id, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(acc_id)
        .bind("ORDER-999")
        .bind("paid")
        .bind(ts)
        .bind(ts)
        .execute(sqlite)
        .await
        .unwrap();

        let dup_order = sqlx::query(
            "INSERT INTO delivery_records (account_id, order_id, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(acc_id)
        .bind("ORDER-999")
        .bind("paid")
        .bind(ts)
        .bind(ts)
        .execute(sqlite)
        .await
        .unwrap_err();
        assert!(StorageError::Sqlx(dup_order).is_unique_violation());

        // 外键 RESTRICT：有发货流水的账号不可直接删除
        let fk_err = sqlx::query("DELETE FROM accounts WHERE id = ?")
            .bind(acc_id)
            .execute(sqlite)
            .await
            .unwrap_err();
        assert!(StorageError::Sqlx(fk_err).is_foreign_key_violation());

        // 重复调用 migrate 幂等
        pool.migrate().await.unwrap();
        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_immediate_transactions_serialize_concurrent_writers() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("concurrent.db");
        let pool = DbPool::connect(&DatabaseConfig::sqlite_file(&db_path))
            .await
            .unwrap();
        let sqlite = pool.as_sqlite().unwrap().clone();
        let ts = now_ms();

        let acc_id: i64 = sqlx::query_scalar(
            "INSERT INTO accounts (name, created_at, updated_at) VALUES ('acc', ?, ?) RETURNING id",
        )
        .bind(ts)
        .bind(ts)
        .fetch_one(&sqlite)
        .await
        .unwrap();

        // 20 个并发任务竞争插入同一个 order_id：期望恰好 1 个成功，19 个命中唯一约束，0 个 SQLITE_BUSY。
        let mut handles = Vec::new();
        for _ in 0..20 {
            let s = sqlite.clone();
            handles.push(tokio::spawn(async move {
                let mut tx = DbPool::begin_sqlite_immediate(&s).await?;
                let res = sqlx::query(
                    "INSERT INTO delivery_records (account_id, order_id, status, created_at, updated_at) VALUES (?, 'SAME-ORD', 'paid', ?, ?)",
                )
                .bind(acc_id)
                .bind(ts)
                .bind(ts)
                .execute(&mut *tx)
                .await;
                match res {
                    Ok(_) => {
                        tx.commit().await?;
                        Ok::<bool, StorageError>(true)
                    }
                    Err(ref e) if StorageError::is_sqlx_unique_violation(e) => {
                        tx.rollback().await?;
                        Ok(false)
                    }
                    Err(e) => Err(StorageError::Sqlx(e)),
                }
            }));
        }

        let mut winners = 0usize;
        for h in handles {
            if h.await.unwrap().unwrap() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1);

        let row = sqlx::query("SELECT COUNT(*) AS cnt FROM delivery_records WHERE order_id = 'SAME-ORD'")
            .fetch_one(&sqlite)
            .await
            .unwrap();
        assert_eq!(row.get::<i64, _>("cnt"), 1);
    }

    #[tokio::test]
    async fn in_memory_sqlite_works() {
        let pool = DbPool::connect(&DatabaseConfig::sqlite_memory())
            .await
            .unwrap();
        pool.health_check().await.unwrap();
    }

    #[tokio::test]
    async fn sqlite_path_with_spaces_and_unicode_works() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("用户 数据/Xianyu Hub/xianyu-hub.db");
        let pool = DbPool::connect(&DatabaseConfig::sqlite_file(&db_path))
            .await
            .unwrap();
        pool.health_check().await.unwrap();
        pool.close().await;
    }
}
