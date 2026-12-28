//! OpenAI 兼容 LLM 客户端与轻量级 RAG System Prompt 组装器。

use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use xh_domain::secret::SecretString;

use crate::error::ResponderError;
use crate::types::{
    BuyerOrderSnapshot, ChatHistoryEntry, ItemReplyContext, KnowledgeSnippet, LlmClientConfig,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LlmMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct LlmRequest {
    pub model: String,
    pub messages: Vec<LlmMessage>,
    pub max_tokens: u32,
    pub temperature: f32,
}

/// LLM 服务抽象（便于替换为本地模型或单元测试桩）。
#[async_trait]
pub trait LlmProvider: Send + Sync + 'static {
    async fn complete(&self, req: &LlmRequest) -> Result<String, ResponderError>;
}

/// 兼容 OpenAI `/chat/completions` 接口的异步 HTTP 客户端。
pub struct OpenAiCompatibleClient {
    endpoint: String,
    api_key: Option<SecretString>,
    http: reqwest::Client,
}

impl std::fmt::Debug for OpenAiCompatibleClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenAiCompatibleClient")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl OpenAiCompatibleClient {
    pub fn new(cfg: &LlmClientConfig) -> Result<Self, ResponderError> {
        let base = cfg.base_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Err(ResponderError::Config("llm base_url is empty".into()));
        }
        let endpoint = if base.ends_with("/chat/completions") {
            base.to_owned()
        } else {
            format!("{base}/chat/completions")
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(cfg.timeout_ms.max(1_000)))
            .no_proxy()
            .build()
            .map_err(|e| ResponderError::Config(format!("build llm http client: {e}")))?;
        Ok(Self {
            endpoint,
            api_key: cfg.api_key.clone(),
            http,
        })
    }
}

#[derive(Serialize)]
struct OpenAiPayload<'a> {
    model: &'a str,
    messages: &'a [LlmMessage],
    max_tokens: u32,
    temperature: f32,
}

#[derive(Deserialize)]
struct OpenAiResponse {
    choices: Vec<OpenAiChoice>,
}

#[derive(Deserialize)]
struct OpenAiChoice {
    message: OpenAiChoiceMessage,
}

#[derive(Deserialize)]
struct OpenAiChoiceMessage {
    content: Option<String>,
}

#[async_trait]
impl LlmProvider for OpenAiCompatibleClient {
    async fn complete(&self, req: &LlmRequest) -> Result<String, ResponderError> {
        let mut builder = self.http.post(&self.endpoint).json(&OpenAiPayload {
            model: &req.model,
            messages: &req.messages,
            max_tokens: req.max_tokens,
            temperature: req.temperature,
        });
        if let Some(key) = &self.api_key {
            if !key.is_empty() {
                builder = builder.bearer_auth(key.expose());
            }
        }

        let resp = builder
            .send()
            .await
            .map_err(|e| ResponderError::Llm(format!("http error: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ResponderError::Llm(format!(
                "HTTP {}: {}",
                status.as_u16(),
                body.chars().take(300).collect::<String>()
            )));
        }

        let parsed: OpenAiResponse = resp
            .json()
            .await
            .map_err(|e| ResponderError::Llm(format!("decode response: {e}")))?;

        let reply = parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ResponderError::Llm("empty choices/content from LLM".into()))?;

        Ok(reply)
    }
}

/// 轻量级关键词召回：按商品归属与关键词命中打分，选取最相关的前 `limit` 条知识片段。
pub fn select_rag_snippets<'a>(
    query: &str,
    current_item_id: Option<&str>,
    snippets: &'a [KnowledgeSnippet],
    limit: usize,
) -> Vec<&'a KnowledgeSnippet> {
    let q = query.to_lowercase();
    let mut scored: Vec<(i32, &'a KnowledgeSnippet)> = snippets
        .iter()
        .filter(|s| s.enabled)
        .filter_map(|s| {
            let mut score = 0i32;
            if current_item_id.is_some() && s.item_id.as_deref() == current_item_id {
                score += 2;
            }
            if !s.title.trim().is_empty() && q.contains(&s.title.trim().to_lowercase()) {
                score += 3;
            }
            for kw in s.keywords.split([',', '，', ';', '；', ' ']) {
                let kw = kw.trim().to_lowercase();
                if !kw.is_empty() && q.contains(&kw) {
                    score += 4;
                }
            }
            (score > 0).then_some((score, s))
        })
        .collect();

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
    scored.into_iter().take(limit).map(|(_, s)| s).collect()
}

/// 组装完整的 Chat Completions 消息序列（System Prompt + 最近 N 条上下文 + 当前买家消息）。
pub fn build_llm_messages(
    cfg: &LlmClientConfig,
    buyer_nick: &str,
    item: Option<&ItemReplyContext>,
    order: Option<&BuyerOrderSnapshot>,
    rag_snippets: &[&KnowledgeSnippet],
    history: &[ChatHistoryEntry],
    current_user_text: &str,
) -> Vec<LlmMessage> {
    let mut sys = String::new();
    sys.push_str(cfg.system_prompt_prefix.trim());
    sys.push_str("\n\n当前买家昵称：");
    sys.push_str(buyer_nick);

    if let Some(it) = item {
        sys.push_str("\n\n【商品信息】\n标题：");
        sys.push_str(&it.title);
        if let Some(desc) = it.description.as_deref().filter(|s| !s.trim().is_empty()) {
            sys.push_str("\n描述：");
            sys.push_str(desc.trim());
        }
        if let Some(kn) = it.knowledge.as_deref().filter(|s| !s.trim().is_empty()) {
            sys.push_str("\n专属说明：");
            sys.push_str(kn.trim());
        }
    }

    if let Some(ord) = order {
        sys.push_str(&format!(
            "\n\n【买家最近订单】\n订单号：{}，规格：{}，当前状态：{}",
            ord.order_id,
            ord.sku_name.as_deref().unwrap_or("默认"),
            ord.status
        ));
    }

    if !rag_snippets.is_empty() {
        sys.push_str("\n\n【参考知识库】");
        for s in rag_snippets {
            sys.push_str(&format!("\n- {}：{}", s.title.trim(), s.content.trim()));
        }
    }

    let mut messages = Vec::with_capacity(history.len() + 2);
    messages.push(LlmMessage {
        role: "system".into(),
        content: sys,
    });

    for h in history {
        let role = if h.direction == "out" {
            "assistant"
        } else {
            "user"
        };
        messages.push(LlmMessage {
            role: role.into(),
            content: h.content.clone(),
        });
    }

    // 避免历史记录最后一条已经是当前刚落库的同文用户消息导致重复
    let already_last = messages
        .last()
        .is_some_and(|m| m.role == "user" && m.content == current_user_text);
    if !already_last {
        messages.push(LlmMessage {
            role: "user".into(),
            content: current_user_text.to_owned(),
        });
    }

    messages
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn rag_selection_prioritizes_keyword_and_item_match() {
        let snippets = vec![
            KnowledgeSnippet {
                id: 1,
                account_id: None,
                item_id: None,
                title: "退款政策".into(),
                content: "虚拟商品发出不退".into(),
                keywords: "退款,退换".into(),
                enabled: true,
            },
            KnowledgeSnippet {
                id: 2,
                account_id: None,
                item_id: Some("i1".into()),
                title: "兑换教程".into(),
                content: "打开官网输入卡密".into(),
                keywords: "怎么用,激活,兑换".into(),
                enabled: true,
            },
        ];
        let picked = select_rag_snippets("请问怎么激活？", Some("i1"), &snippets, 3);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].id, 2);
    }

    #[tokio::test]
    async fn openai_client_sends_auth_and_parses_choice() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).await.unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]);
            assert!(
                raw.contains("authorization: Bearer sk-test")
                    || raw.contains("Authorization: Bearer sk-test")
            );
            assert!(raw.starts_with("POST /v1/chat/completions HTTP/1.1"));
            let body = r#"{"choices":[{"message":{"role":"assistant","content":"您好，拍下秒发哦！"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        });

        let cfg = LlmClientConfig {
            enabled: true,
            base_url: format!("http://{addr}/v1"),
            model: "gpt-4o-mini".into(),
            api_key: Some(SecretString::new("sk-test")),
            timeout_ms: 5_000,
            ..Default::default()
        };
        let client = OpenAiCompatibleClient::new(&cfg).unwrap();
        let reply = client
            .complete(&LlmRequest {
                model: cfg.model.clone(),
                messages: vec![LlmMessage {
                    role: "user".into(),
                    content: "拍下秒发吗？".into(),
                }],
                max_tokens: 100,
                temperature: 0.3,
            })
            .await
            .unwrap();
        assert_eq!(reply, "您好，拍下秒发哦！");
    }
}
