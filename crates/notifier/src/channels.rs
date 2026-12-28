//! 多渠道告警推送实现：Bark / 飞书 / 钉钉 / 企业微信 / 通用 Webhook / 测试内存通道。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use thiserror::Error;
use xh_domain::alert::{AlertCategory, AlertLevel};
use xh_domain::ids::AccountId;
use xh_domain::time::TimestampMs;

#[derive(Debug, Error)]
pub enum NotifyError {
    #[error("invalid channel config: {0}")]
    Config(String),
    #[error("http send failed: {0}")]
    Http(String),
    #[error("channel rejected notification (HTTP {status}): {body}")]
    Rejected { status: u16, body: String },
}

/// 标准化告警消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub account_id: Option<AccountId>,
    pub level: AlertLevel,
    pub category: AlertCategory,
    pub title: String,
    pub content: String,
    pub dedup_key: Option<String>,
    pub created_at_ms: TimestampMs,
}

impl Notification {
    pub fn level_tag(&self) -> &'static str {
        match self.level {
            AlertLevel::Info => "INFO",
            AlertLevel::Warning => "WARN",
            AlertLevel::Critical => "CRITICAL",
        }
    }
}

/// 告警渠道统一抽象。
#[async_trait]
pub trait NotifyChannel: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    async fn send(&self, msg: &Notification) -> Result<(), NotifyError>;
}

fn build_client(timeout: Duration) -> Result<reqwest::Client, NotifyError> {
    reqwest::Client::builder()
        .timeout(timeout.max(Duration::from_millis(500)))
        .no_proxy()
        .build()
        .map_err(|e| NotifyError::Config(format!("build http client: {e}")))
}

async fn post_json(
    http: &reqwest::Client,
    url: &str,
    payload: &serde_json::Value,
) -> Result<(), NotifyError> {
    let resp = http
        .post(url)
        .json(payload)
        .send()
        .await
        .map_err(|e| NotifyError::Http(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(NotifyError::Rejected {
            status: status.as_u16(),
            body: body.chars().take(300).collect(),
        });
    }
    Ok(())
}

// =========================================================================
// Bark (iOS 推送)
// =========================================================================

pub struct BarkChannel {
    url: String,
    http: reqwest::Client,
}

impl BarkChannel {
    pub fn new(url: impl Into<String>, timeout: Duration) -> Result<Self, NotifyError> {
        let url = url.into().trim().to_owned();
        if url.is_empty() {
            return Err(NotifyError::Config("bark url is empty".into()));
        }
        Ok(Self {
            url,
            http: build_client(timeout)?,
        })
    }
}

#[async_trait]
impl NotifyChannel for BarkChannel {
    fn name(&self) -> &'static str {
        "bark"
    }

    async fn send(&self, msg: &Notification) -> Result<(), NotifyError> {
        let bark_level = match msg.level {
            AlertLevel::Critical => "timeSensitive",
            AlertLevel::Warning => "active",
            AlertLevel::Info => "passive",
        };
        let payload = json!({
            "title": format!("[{}] {}", msg.level_tag(), msg.title),
            "body": msg.content,
            "group": "xianyu-hub",
            "level": bark_level,
        });
        post_json(&self.http, &self.url, &payload).await
    }
}

// =========================================================================
// 飞书自定义机器人 Webhook
// =========================================================================

pub struct FeishuChannel {
    webhook_url: String,
    http: reqwest::Client,
}

impl FeishuChannel {
    pub fn new(webhook_url: impl Into<String>, timeout: Duration) -> Result<Self, NotifyError> {
        let webhook_url = webhook_url.into().trim().to_owned();
        if webhook_url.is_empty() {
            return Err(NotifyError::Config("feishu webhook url is empty".into()));
        }
        Ok(Self {
            webhook_url,
            http: build_client(timeout)?,
        })
    }
}

#[async_trait]
impl NotifyChannel for FeishuChannel {
    fn name(&self) -> &'static str {
        "feishu"
    }

    async fn send(&self, msg: &Notification) -> Result<(), NotifyError> {
        let text = format!("[{}] {}\n{}", msg.level_tag(), msg.title, msg.content);
        let payload = json!({
            "msg_type": "text",
            "content": { "text": text }
        });
        post_json(&self.http, &self.webhook_url, &payload).await
    }
}

// =========================================================================
// 钉钉自定义机器人 Webhook
// =========================================================================

pub struct DingtalkChannel {
    webhook_url: String,
    http: reqwest::Client,
}

impl DingtalkChannel {
    pub fn new(webhook_url: impl Into<String>, timeout: Duration) -> Result<Self, NotifyError> {
        let webhook_url = webhook_url.into().trim().to_owned();
        if webhook_url.is_empty() {
            return Err(NotifyError::Config("dingtalk webhook url is empty".into()));
        }
        Ok(Self {
            webhook_url,
            http: build_client(timeout)?,
        })
    }
}

#[async_trait]
impl NotifyChannel for DingtalkChannel {
    fn name(&self) -> &'static str {
        "dingtalk"
    }

    async fn send(&self, msg: &Notification) -> Result<(), NotifyError> {
        let title = format!("[{}] {}", msg.level_tag(), msg.title);
        let text = format!("### {title}\n\n{}", msg.content);
        let payload = json!({
            "msgtype": "markdown",
            "markdown": {
                "title": title,
                "text": text
            }
        });
        post_json(&self.http, &self.webhook_url, &payload).await
    }
}

// =========================================================================
// 企业微信群机器人 Webhook
// =========================================================================

pub struct WecomChannel {
    webhook_url: String,
    http: reqwest::Client,
}

impl WecomChannel {
    pub fn new(webhook_url: impl Into<String>, timeout: Duration) -> Result<Self, NotifyError> {
        let webhook_url = webhook_url.into().trim().to_owned();
        if webhook_url.is_empty() {
            return Err(NotifyError::Config("wecom webhook url is empty".into()));
        }
        Ok(Self {
            webhook_url,
            http: build_client(timeout)?,
        })
    }
}

#[async_trait]
impl NotifyChannel for WecomChannel {
    fn name(&self) -> &'static str {
        "wecom"
    }

    async fn send(&self, msg: &Notification) -> Result<(), NotifyError> {
        let content = format!(
            "**[{}] {}**\n> {}",
            msg.level_tag(),
            msg.title,
            msg.content.replace('\n', "\n> ")
        );
        let payload = json!({
            "msgtype": "markdown",
            "markdown": { "content": content }
        });
        post_json(&self.http, &self.webhook_url, &payload).await
    }
}

// =========================================================================
// 通用 JSON Webhook
// =========================================================================

pub struct GenericWebhookChannel {
    webhook_url: String,
    http: reqwest::Client,
}

impl GenericWebhookChannel {
    pub fn new(webhook_url: impl Into<String>, timeout: Duration) -> Result<Self, NotifyError> {
        let webhook_url = webhook_url.into().trim().to_owned();
        if webhook_url.is_empty() {
            return Err(NotifyError::Config("generic webhook url is empty".into()));
        }
        Ok(Self {
            webhook_url,
            http: build_client(timeout)?,
        })
    }
}

#[async_trait]
impl NotifyChannel for GenericWebhookChannel {
    fn name(&self) -> &'static str {
        "webhook"
    }

    async fn send(&self, msg: &Notification) -> Result<(), NotifyError> {
        let payload = json!({
            "account_id": msg.account_id.map(|a| a.0),
            "level": msg.level.as_str(),
            "category": msg.category.as_str(),
            "title": msg.title,
            "content": msg.content,
            "dedup_key": msg.dedup_key,
            "timestamp_ms": msg.created_at_ms,
        });
        post_json(&self.http, &self.webhook_url, &payload).await
    }
}

// =========================================================================
// 内存记录通道（测试断言专用）
// =========================================================================

#[derive(Debug, Default, Clone)]
pub struct RecordingChannel {
    sent: Arc<Mutex<Vec<Notification>>>,
}

impl RecordingChannel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn messages(&self) -> Vec<Notification> {
        self.sent
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[async_trait]
impl NotifyChannel for RecordingChannel {
    fn name(&self) -> &'static str {
        "recording"
    }

    async fn send(&self, msg: &Notification) -> Result<(), NotifyError> {
        self.sent
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(msg.clone());
        Ok(())
    }
}
