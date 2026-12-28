//! 告警调度中心：去重抑制、多渠道并行分发、数据库审计落库与 `DeliveryAlertSink` 桥接。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use dashmap::DashMap;
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};
use xh_delivery::{DeliveryAlert, DeliveryAlertSink};
use xh_domain::alert::{AlertCategory, AlertLevel};
use xh_domain::ids::AccountId;
use xh_domain::time::{Clock, SystemClock, TimestampMs};
use xh_storage::DbPool;

use crate::channels::{
    BarkChannel, DingtalkChannel, FeishuChannel, GenericWebhookChannel, Notification,
    NotifyChannel, WecomChannel,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NotifierHubConfig {
    /// 同一 `dedup_key` 抑制窗口（毫秒），窗口内重复告警不再次触发外部推送。
    pub dedup_window_ms: i64,
    /// 单次推送超时（毫秒）。
    pub timeout_ms: u64,
}

impl Default for NotifierHubConfig {
    fn default() -> Self {
        Self {
            dedup_window_ms: 300_000,
            timeout_ms: 8_000,
        }
    }
}

/// 单次告警分发结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotifyReport {
    pub suppressed: bool,
    pub succeeded_channels: Vec<String>,
    pub failed_channels: Vec<(String, String)>,
}

/// 统一告警中枢：线程安全、可 Clone，可同时作为 `DeliveryAlertSink` 注入发货引擎。
#[derive(Clone)]
pub struct NotifierHub {
    channels: Arc<Vec<Arc<dyn NotifyChannel>>>,
    pool: Option<DbPool>,
    dedup: Arc<DashMap<String, TimestampMs>>,
    clock: Arc<dyn Clock>,
    cfg: NotifierHubConfig,
}

impl std::fmt::Debug for NotifierHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotifierHub")
            .field("channel_count", &self.channels.len())
            .field("has_db", &self.pool.is_some())
            .field("cfg", &self.cfg)
            .finish()
    }
}

impl NotifierHub {
    pub fn new(channels: Vec<Arc<dyn NotifyChannel>>, cfg: NotifierHubConfig) -> Self {
        Self {
            channels: Arc::new(channels),
            pool: None,
            dedup: Arc::new(DashMap::new()),
            clock: Arc::new(SystemClock),
            cfg,
        }
    }

    /// 根据可选的渠道 URL 组装多渠道中枢（空 URL 自动忽略）。
    pub fn from_urls(
        bark_url: Option<&str>,
        feishu_url: Option<&str>,
        dingtalk_url: Option<&str>,
        wecom_url: Option<&str>,
        generic_url: Option<&str>,
        cfg: NotifierHubConfig,
    ) -> Self {
        let timeout = Duration::from_millis(cfg.timeout_ms.max(500));
        let mut channels: Vec<Arc<dyn NotifyChannel>> = Vec::new();
        if let Some(u) = bark_url.filter(|s| !s.trim().is_empty()) {
            if let Ok(ch) = BarkChannel::new(u, timeout) {
                channels.push(Arc::new(ch));
            }
        }
        if let Some(u) = feishu_url.filter(|s| !s.trim().is_empty()) {
            if let Ok(ch) = FeishuChannel::new(u, timeout) {
                channels.push(Arc::new(ch));
            }
        }
        if let Some(u) = dingtalk_url.filter(|s| !s.trim().is_empty()) {
            if let Ok(ch) = DingtalkChannel::new(u, timeout) {
                channels.push(Arc::new(ch));
            }
        }
        if let Some(u) = wecom_url.filter(|s| !s.trim().is_empty()) {
            if let Ok(ch) = WecomChannel::new(u, timeout) {
                channels.push(Arc::new(ch));
            }
        }
        if let Some(u) = generic_url.filter(|s| !s.trim().is_empty()) {
            if let Ok(ch) = GenericWebhookChannel::new(u, timeout) {
                channels.push(Arc::new(ch));
            }
        }
        Self::new(channels, cfg)
    }

    pub fn with_db(mut self, pool: DbPool) -> Self {
        self.pool = Some(pool);
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn channel_names(&self) -> Vec<&'static str> {
        self.channels.iter().map(|c| c.name()).collect()
    }

    /// 构造并发送一条告警。
    pub async fn emit(
        &self,
        account_id: Option<AccountId>,
        level: AlertLevel,
        category: AlertCategory,
        title: impl Into<String>,
        content: impl Into<String>,
        dedup_key: Option<String>,
    ) -> NotifyReport {
        let msg = Notification {
            account_id,
            level,
            category,
            title: title.into(),
            content: content.into(),
            dedup_key,
            created_at_ms: self.clock.now_ms(),
        };
        self.send(msg).await
    }

    /// 发送告警（含去重抑制、多渠道并发推送、落库 `alert_logs`）。
    pub async fn send(&self, msg: Notification) -> NotifyReport {
        let now = msg.created_at_ms;
        if let Some(key) = msg.dedup_key.as_deref().filter(|k| !k.is_empty()) {
            if self.is_suppressed(key, now) {
                debug!(dedup_key = key, title = %msg.title, "alert suppressed within dedup window");
                return NotifyReport {
                    suppressed: true,
                    ..Default::default()
                };
            }
            self.dedup.insert(key.to_owned(), now);
            // 控制去重表大小，避免长时间运行无限增长
            if self.dedup.len() > 4096 {
                let window = self.cfg.dedup_window_ms;
                self.dedup.retain(|_, ts| now - *ts < window);
            }
        }

        let mut report = NotifyReport::default();
        if !self.channels.is_empty() {
            let futs = self.channels.iter().map(|ch| {
                let ch = ch.clone();
                let m = msg.clone();
                async move { (ch.name(), ch.send(&m).await) }
            });
            for (name, res) in join_all(futs).await {
                match res {
                    Ok(()) => report.succeeded_channels.push(name.to_owned()),
                    Err(e) => {
                        warn!(channel = name, title = %msg.title, error = %e, "alert channel failed");
                        report.failed_channels.push((name.to_owned(), e.to_string()));
                    }
                }
            }
        }

        if let Some(pool) = &self.pool {
            if let Err(e) = persist_alert_log(pool, &msg, &report).await {
                warn!(error = %e, "failed to persist alert log");
            }
        }

        report
    }

    fn is_suppressed(&self, key: &str, now: TimestampMs) -> bool {
        if self.cfg.dedup_window_ms <= 0 {
            return false;
        }
        self.dedup
            .get(key)
            .is_some_and(|last| now - *last < self.cfg.dedup_window_ms)
    }
}

#[async_trait]
impl DeliveryAlertSink for NotifierHub {
    async fn emit(&self, alert: DeliveryAlert) {
        let _ = self
            .emit(
                alert.account_id,
                alert.level,
                alert.category,
                alert.title,
                alert.content,
                alert.dedup_key,
            )
            .await;
    }
}

async fn persist_alert_log(
    pool: &DbPool,
    msg: &Notification,
    report: &NotifyReport,
) -> Result<(), sqlx::Error> {
    let channels_str = report.succeeded_channels.join(",");
    let sent_ok = !report.succeeded_channels.is_empty() || report.failed_channels.is_empty();
    let err_str: Option<String> = if report.failed_channels.is_empty() {
        None
    } else {
        Some(
            report
                .failed_channels
                .iter()
                .map(|(ch, err)| format!("{ch}: {err}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    };
    let acc_id = msg.account_id.map(|a| a.0);

    match pool {
        DbPool::Sqlite(p) => {
            sqlx::query(
                "INSERT INTO alert_logs \
                 (account_id, level, category, title, content, dedup_key, channels, sent_ok, error, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(acc_id)
            .bind(msg.level.as_str())
            .bind(msg.category.as_str())
            .bind(&msg.title)
            .bind(&msg.content)
            .bind(msg.dedup_key.as_deref())
            .bind(&channels_str)
            .bind(sent_ok)
            .bind(err_str.as_deref())
            .bind(msg.created_at_ms)
            .execute(p)
            .await?;
        }
        DbPool::Postgres(p) => {
            sqlx::query(
                "INSERT INTO alert_logs \
                 (account_id, level, category, title, content, dedup_key, channels, sent_ok, error, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(acc_id)
            .bind(msg.level.as_str())
            .bind(msg.category.as_str())
            .bind(&msg.title)
            .bind(&msg.content)
            .bind(msg.dedup_key.as_deref())
            .bind(&channels_str)
            .bind(sent_ok)
            .bind(err_str.as_deref())
            .bind(msg.created_at_ms)
            .execute(p)
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use xh_domain::time::ManualClock;
    use xh_storage::DatabaseConfig;

    use super::*;
    use crate::channels::RecordingChannel;

    #[tokio::test]
    async fn dedup_suppression_and_db_audit() {
        let dir = TempDir::new().unwrap();
        let pool = DbPool::connect(&DatabaseConfig::sqlite_file(&dir.path().join("n.db")))
            .await
            .unwrap();
        let rec = RecordingChannel::new();
        let clock = Arc::new(ManualClock::new(1_000_000));
        let hub = NotifierHub::new(
            vec![Arc::new(rec.clone())],
            NotifierHubConfig {
                dedup_window_ms: 60_000,
                timeout_ms: 2_000,
            },
        )
        .with_db(pool.clone())
        .with_clock(clock.clone());

        let r1 = hub
            .emit(
                None,
                AlertLevel::Critical,
                AlertCategory::Risk,
                "风控触发",
                "账号触发滑块",
                Some("risk:acc1".into()),
            )
            .await;
        assert!(!r1.suppressed);
        assert_eq!(r1.succeeded_channels, vec!["recording"]);

        // 冷却窗口内重复告警被抑制
        clock.advance_ms(30_000);
        let r2 = hub
            .emit(
                None,
                AlertLevel::Critical,
                AlertCategory::Risk,
                "风控触发",
                "账号触发滑块",
                Some("risk:acc1".into()),
            )
            .await;
        assert!(r2.suppressed);
        assert_eq!(rec.messages().len(), 1);

        // 超过冷却窗口后恢复推送
        clock.advance_ms(31_000);
        let r3 = hub
            .emit(
                None,
                AlertLevel::Critical,
                AlertCategory::Risk,
                "风控触发",
                "账号触发滑块",
                Some("risk:acc1".into()),
            )
            .await;
        assert!(!r3.suppressed);
        assert_eq!(rec.messages().len(), 2);

        let db_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alert_logs")
            .fetch_one(pool.as_sqlite().unwrap())
            .await
            .unwrap();
        assert_eq!(db_count, 2);
    }

    #[tokio::test]
    async fn all_five_http_channels_send_valid_json_payloads() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::<(String, serde_json::Value)>::new()));
        let rec_srv = received.clone();

        tokio::spawn(async move {
            for _ in 0..5 {
                let (mut s, _) = listener.accept().await.unwrap();
                let rec = rec_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).await.unwrap();
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
                    let path = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().to_owned();
                    let json: serde_json::Value = serde_json::from_str(body).unwrap();
                    rec.lock().unwrap().push((path, json));
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let base = format!("http://{addr}");
        let hub = NotifierHub::from_urls(
            Some(&format!("{base}/bark")),
            Some(&format!("{base}/feishu")),
            Some(&format!("{base}/dingtalk")),
            Some(&format!("{base}/wecom")),
            Some(&format!("{base}/webhook")),
            NotifierHubConfig::default(),
        );
        assert_eq!(hub.channel_names().len(), 5);

        let rep = hub
            .emit(
                None,
                AlertLevel::Warning,
                AlertCategory::LowStock,
                "库存不足",
                "仅剩 2 张",
                None,
            )
            .await;
        assert_eq!(rep.succeeded_channels.len(), 5);
        assert!(rep.failed_channels.is_empty());

        let got = received.lock().unwrap();
        assert_eq!(got.len(), 5);
        assert!(got.iter().any(|(p, j)| p == "/bark" && j["group"] == "xianyu-hub"));
        assert!(got.iter().any(|(p, j)| p == "/feishu" && j["msg_type"] == "text"));
        assert!(got.iter().any(|(p, j)| p == "/dingtalk" && j["msgtype"] == "markdown"));
        assert!(got.iter().any(|(p, j)| p == "/wecom" && j["msgtype"] == "markdown"));
        assert!(got.iter().any(|(p, j)| p == "/webhook" && j["category"] == "low_stock"));
    }
}
