//! 账号配置加载（含 Cookie / 代理密文解密）与在线状态持久化（SQLite / PostgreSQL）。

use sqlx::Row;
use xh_domain::account::{AccountStatus, DelayRange, ProtocolKind, ProxyConfig};
use xh_domain::crypto::{aad, Crypto};
use xh_domain::ids::{AccountId, XianyuUserId};
use xh_domain::secret::SecretString;
use xh_domain::time::TimestampMs;
use xh_storage::DbPool;

use crate::error::SupervisorError;
use crate::types::AccountRuntimeConfig;

const ACCOUNT_COLS: &str = "id, name, xianyu_user_id, protocol_kind, cookie_enc, proxy_url_enc, \
    enabled, auto_reply_enabled, auto_delivery_enabled, ai_enabled, \
    auto_rate_enabled, auto_rate_delay_secs, auto_rate_content, \
    auto_red_flower_enabled, auto_red_flower_delay_secs, auto_red_flower_trigger, \
    reply_delay_min_ms, reply_delay_max_ms, delivery_delay_min_ms, delivery_delay_max_ms, \
    rate_limit_per_min, manual_takeover_minutes, settings_json";

#[derive(Clone, Debug)]
pub struct AccountRepo {
    pool: DbPool,
    crypto: Crypto,
}

impl AccountRepo {
    pub fn new(pool: DbPool, crypto: Crypto) -> Self {
        Self { pool, crypto }
    }

    pub async fn load_enabled_accounts(&self) -> Result<Vec<AccountRuntimeConfig>, SupervisorError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!("SELECT {ACCOUNT_COLS} FROM accounts WHERE enabled = TRUE ORDER BY id ASC");
                let rows = sqlx::query(&sql).fetch_all(p).await?;
                rows.into_iter()
                    .map(|r| self.decode_sqlite_row(&r))
                    .collect()
            }
            DbPool::Postgres(p) => {
                let sql = format!("SELECT {ACCOUNT_COLS} FROM accounts WHERE enabled = TRUE ORDER BY id ASC");
                let rows = sqlx::query(&sql).fetch_all(p).await?;
                rows.into_iter()
                    .map(|r| self.decode_pg_row(&r))
                    .collect()
            }
        }
    }

    pub async fn load_account(
        &self,
        account_id: AccountId,
    ) -> Result<Option<AccountRuntimeConfig>, SupervisorError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!("SELECT {ACCOUNT_COLS} FROM accounts WHERE id = ?");
                let row = sqlx::query(&sql).bind(account_id.0).fetch_optional(p).await?;
                row.map(|r| self.decode_sqlite_row(&r)).transpose()
            }
            DbPool::Postgres(p) => {
                let sql = format!("SELECT {ACCOUNT_COLS} FROM accounts WHERE id = $1");
                let row = sqlx::query(&sql).bind(account_id.0).fetch_optional(p).await?;
                row.map(|r| self.decode_pg_row(&r)).transpose()
            }
        }
    }

    pub async fn update_status(
        &self,
        account_id: AccountId,
        status: AccountStatus,
        reason: Option<&str>,
        last_online_at: Option<TimestampMs>,
        last_error_at: Option<TimestampMs>,
        now: TimestampMs,
    ) -> Result<(), SupervisorError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "UPDATE accounts SET status = ?, status_reason = ?, \
                     last_online_at = COALESCE(?, last_online_at), \
                     last_error_at = COALESCE(?, last_error_at), \
                     updated_at = ? WHERE id = ?",
                )
                .bind(status.as_str())
                .bind(reason)
                .bind(last_online_at)
                .bind(last_error_at)
                .bind(now)
                .bind(account_id.0)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "UPDATE accounts SET status = $1, status_reason = $2, \
                     last_online_at = COALESCE($3, last_online_at), \
                     last_error_at = COALESCE($4, last_error_at), \
                     updated_at = $5 WHERE id = $6",
                )
                .bind(status.as_str())
                .bind(reason)
                .bind(last_online_at)
                .bind(last_error_at)
                .bind(now)
                .bind(account_id.0)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    /// 将协议层运行期间静默续期或自动合并 `_m_h5_tk` 后的最新 Cookie 加密回写至数据库，避免重启丢失。
    pub async fn persist_refreshed_cookie(
        &self,
        account_id: AccountId,
        raw_cookie: &str,
        now: TimestampMs,
    ) -> Result<(), SupervisorError> {
        let trimmed = raw_cookie.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let enc = self.crypto.encrypt_str(trimmed, aad::ACCOUNT_COOKIE)?;
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "UPDATE accounts SET cookie_enc = ?, cookie_updated_at = ?, updated_at = ? WHERE id = ?",
                )
                .bind(&enc)
                .bind(now)
                .bind(now)
                .bind(account_id.0)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "UPDATE accounts SET cookie_enc = $1, cookie_updated_at = $2, updated_at = $3 WHERE id = $4",
                )
                .bind(&enc)
                .bind(now)
                .bind(now)
                .bind(account_id.0)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    fn decode_sqlite_row(
        &self,
        r: &sqlx::sqlite::SqliteRow,
    ) -> Result<AccountRuntimeConfig, SupervisorError> {
        self.build_config(
            r.try_get("id")?,
            r.try_get("name")?,
            r.try_get("xianyu_user_id")?,
            r.try_get("protocol_kind")?,
            r.try_get("cookie_enc")?,
            r.try_get("proxy_url_enc")?,
            r.try_get("enabled")?,
            r.try_get("auto_reply_enabled")?,
            r.try_get("auto_delivery_enabled")?,
            r.try_get("ai_enabled")?,
            r.try_get("auto_rate_enabled")?,
            r.try_get("auto_rate_delay_secs")?,
            r.try_get("auto_rate_content")?,
            r.try_get("auto_red_flower_enabled")?,
            r.try_get("auto_red_flower_delay_secs")?,
            r.try_get("auto_red_flower_trigger")?,
            r.try_get("reply_delay_min_ms")?,
            r.try_get("reply_delay_max_ms")?,
            r.try_get("delivery_delay_min_ms")?,
            r.try_get("delivery_delay_max_ms")?,
            r.try_get("rate_limit_per_min")?,
            r.try_get("manual_takeover_minutes")?,
            r.try_get("settings_json")?,
        )
    }

    fn decode_pg_row(
        &self,
        r: &sqlx::postgres::PgRow,
    ) -> Result<AccountRuntimeConfig, SupervisorError> {
        self.build_config(
            r.try_get("id")?,
            r.try_get("name")?,
            r.try_get("xianyu_user_id")?,
            r.try_get("protocol_kind")?,
            r.try_get("cookie_enc")?,
            r.try_get("proxy_url_enc")?,
            r.try_get("enabled")?,
            r.try_get("auto_reply_enabled")?,
            r.try_get("auto_delivery_enabled")?,
            r.try_get("ai_enabled")?,
            r.try_get("auto_rate_enabled")?,
            r.try_get("auto_rate_delay_secs")?,
            r.try_get("auto_rate_content")?,
            r.try_get("auto_red_flower_enabled")?,
            r.try_get("auto_red_flower_delay_secs")?,
            r.try_get("auto_red_flower_trigger")?,
            r.try_get("reply_delay_min_ms")?,
            r.try_get("reply_delay_max_ms")?,
            r.try_get("delivery_delay_min_ms")?,
            r.try_get("delivery_delay_max_ms")?,
            r.try_get("rate_limit_per_min")?,
            r.try_get("manual_takeover_minutes")?,
            r.try_get("settings_json")?,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_config(
        &self,
        id: i64,
        name: String,
        xianyu_user_id: Option<String>,
        protocol_kind: String,
        cookie_enc: Option<Vec<u8>>,
        proxy_url_enc: Option<Vec<u8>>,
        enabled: bool,
        auto_reply_enabled: bool,
        auto_delivery_enabled: bool,
        ai_enabled: bool,
        auto_rate_enabled: bool,
        auto_rate_delay_secs: i64,
        auto_rate_content: String,
        auto_red_flower_enabled: bool,
        auto_red_flower_delay_secs: i64,
        auto_red_flower_trigger: String,
        reply_delay_min_ms: i64,
        reply_delay_max_ms: i64,
        delivery_delay_min_ms: i64,
        delivery_delay_max_ms: i64,
        rate_limit_per_min: i64,
        manual_takeover_minutes: i64,
        settings_json: String,
    ) -> Result<AccountRuntimeConfig, SupervisorError> {
        let cookie = match cookie_enc {
            Some(ct) if !ct.is_empty() => {
                SecretString::new(self.crypto.decrypt_string(&ct, aad::ACCOUNT_COOKIE)?)
            }
            _ => SecretString::default(),
        };
        let proxy = match proxy_url_enc {
            Some(ct) if !ct.is_empty() => {
                let raw = self.crypto.decrypt_string(&ct, aad::ACCOUNT_PROXY_URL)?;
                ProxyConfig::parse(&raw)?
            }
            _ => ProxyConfig::direct(),
        };
        let user_agent = serde_json::from_str::<serde_json::Value>(&settings_json)
            .ok()
            .and_then(|v| v.get("user_agent").and_then(|u| u.as_str()).map(str::to_owned));

        Ok(AccountRuntimeConfig {
            account_id: AccountId(id),
            name,
            protocol_kind: protocol_kind.parse::<ProtocolKind>()?,
            xianyu_user_id: xianyu_user_id.map(XianyuUserId::new),
            cookie,
            proxy,
            user_agent,
            enabled,
            auto_reply_enabled,
            auto_delivery_enabled,
            ai_enabled,
            auto_rate_enabled,
            auto_rate_delay_secs: auto_rate_delay_secs.clamp(0, 3600),
            auto_rate_content: if auto_rate_content.trim().is_empty() {
                "感谢您的认可与支持，交易非常愉快，欢迎下次再来~".to_owned()
            } else {
                auto_rate_content
            },
            auto_red_flower_enabled,
            auto_red_flower_delay_secs: auto_red_flower_delay_secs.clamp(0, 3600),
            auto_red_flower_trigger: if auto_red_flower_trigger == "after_confirm" {
                "after_confirm".to_owned()
            } else {
                "after_delivery".to_owned()
            },
            reply_delay: DelayRange::new(
                reply_delay_min_ms.max(0) as u64,
                reply_delay_max_ms.max(0) as u64,
            ),
            delivery_delay: DelayRange::new(
                delivery_delay_min_ms.max(0) as u64,
                delivery_delay_max_ms.max(0) as u64,
            ),
            rate_limit_per_min: rate_limit_per_min.clamp(1, 600) as u32,
            manual_takeover_minutes: manual_takeover_minutes.max(1),
        })
    }
}
