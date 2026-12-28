//! 指数退避（Full Jitter），用于 WS 重连、发货补偿重试等场景。

use std::time::Duration;

use rand::Rng;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BackoffPolicy {
    /// 第 1 次重试的基础延迟。
    pub base_ms: u64,
    /// 延迟上限。
    pub max_ms: u64,
    /// 指数因子。
    pub factor: f64,
    /// 是否启用 Full Jitter（[0, cap] 均匀随机），避免多账号同时重连形成"惊群"。
    pub jitter: bool,
    /// 最大尝试次数，`None` 为无限。
    pub max_attempts: Option<u32>,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base_ms: 1_000,
            max_ms: 5 * 60 * 1_000,
            factor: 2.0,
            jitter: true,
            max_attempts: None,
        }
    }
}

impl BackoffPolicy {
    /// 不带抖动的延迟上界（attempt 从 1 开始）。
    pub fn cap_ms(&self, attempt: u32) -> u64 {
        let exp = attempt.saturating_sub(1).min(63) as i32;
        let raw = self.base_ms as f64 * self.factor.max(1.0).powi(exp);
        if !raw.is_finite() || raw >= self.max_ms as f64 {
            self.max_ms
        } else {
            raw as u64
        }
    }

    /// 第 `attempt` 次重试应等待的时长。
    pub fn delay(&self, attempt: u32) -> Duration {
        let cap = self.cap_ms(attempt);
        let ms = if self.jitter && cap > 0 {
            rand::thread_rng().gen_range(cap / 2..=cap)
        } else {
            cap
        };
        Duration::from_millis(ms)
    }

    /// 是否已超过最大尝试次数。
    pub fn exhausted(&self, attempt: u32) -> bool {
        matches!(self.max_attempts, Some(max) if attempt > max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponential_growth_is_capped() {
        let p = BackoffPolicy {
            base_ms: 100,
            max_ms: 1_000,
            factor: 2.0,
            jitter: false,
            max_attempts: Some(3),
        };
        assert_eq!(p.cap_ms(1), 100);
        assert_eq!(p.cap_ms(2), 200);
        assert_eq!(p.cap_ms(4), 800);
        assert_eq!(p.cap_ms(5), 1_000);
        assert_eq!(p.cap_ms(500), 1_000);
        assert_eq!(p.delay(3), Duration::from_millis(400));
        assert!(!p.exhausted(3));
        assert!(p.exhausted(4));
    }

    #[test]
    fn jitter_stays_within_bounds() {
        let p = BackoffPolicy {
            base_ms: 1_000,
            jitter: true,
            ..Default::default()
        };
        for attempt in 1..20 {
            let d = p.delay(attempt).as_millis() as u64;
            let cap = p.cap_ms(attempt);
            assert!(d >= cap / 2 && d <= cap, "attempt {attempt}: {d} not in [{}, {cap}]", cap / 2);
        }
    }
}
