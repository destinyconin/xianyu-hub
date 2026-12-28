//! # xh-responder
//!
//! 责任链式分层自动回复引擎：
//! 1. 人工接管冷却拦截；
//! 2. 发货确认词拦截（直连 `xh-delivery`）；
//! 3. 商品专属规则；
//! 4. 商品级 / 全局关键词与正则规则（支持动态变量）；
//! 5. AI 智能客服（OpenAI 兼容 API + 轻量 RAG + 会话轮次上限）；
//! 6. 默认兜底回复（带同一买家冷却防刷屏）。

pub mod engine;
pub mod error;
pub mod llm;
pub mod matcher;
pub mod repo;
pub mod types;

pub use engine::ResponderEngine;
pub use error::ResponderError;
pub use llm::{LlmMessage, LlmProvider, LlmRequest, OpenAiCompatibleClient};
pub use matcher::{render_reply_vars, ReplyTemplateVars, RuleMatcher};
pub use repo::ResponderRepo;
pub use types::*;
