//! 订单发货状态机。
//!
//! ```text
//! Paid ─┬─(RequestConfirmation)─> AwaitingConfirmation ─┐
//!       └───────────────(KeysAllocated)──────────────────┴─> KeyAllocated
//! KeyAllocated ─(MessageSent)─> MessageSent ─(ShipmentConfirmed)─> ShipmentConfirmed ─(Complete)─> Completed
//!
//! 异常分支：
//!   {Paid, AwaitingConfirmation, KeyAllocated, MessageSent, RetryPending} ─(Fail)─> DeliveryFailed
//!   DeliveryFailed ─(ScheduleRetry)─> RetryPending ─(按进度恢复)─> KeyAllocated / MessageSent / ShipmentConfirmed
//!   {Paid, DeliveryFailed, RetryPending} ─(Escalate)─> ManualInterventionRequired
//!   ManualInterventionRequired ─(ManualRetry)─> RetryPending | ─(ManualResolve)─> Completed
//!   任意非终态 / Completed ─(Refund)─> Cancelled(尚未绑定内容) | Refunded(已绑定内容，卡密作废)
//! ```
//!
//! 迁移除了依赖「当前状态 + 事件」，还依赖 [`DeliveryProgress`]（数据库中的进度标记），
//! 保证例如「未绑定卡密就标记已发送」「已绑定卡密再次分配」这类错误在领域层即被拒绝。

use serde::{Deserialize, Serialize};

use crate::error::InvalidTransition;

string_enum! {
    /// 订单发货状态（持久化到 `delivery_records.status`）。
    pub enum DeliveryStatus {
        Paid => "paid",
        AwaitingConfirmation => "awaiting_confirmation",
        KeyAllocated => "key_allocated",
        MessageSent => "message_sent",
        ShipmentConfirmed => "shipment_confirmed",
        Completed => "completed",
        DeliveryFailed => "delivery_failed",
        RetryPending => "retry_pending",
        ManualInterventionRequired => "manual_intervention_required",
        /// 退款且未消耗任何卡密/内容。
        Cancelled => "cancelled",
        /// 已绑定/已发出内容后退款（卡密作废，不回池）。
        Refunded => "refunded",
    }
}

string_enum! {
    /// 驱动状态机的事件。
    pub enum DeliveryEvent {
        RequestConfirmation => "request_confirmation",
        KeysAllocated => "keys_allocated",
        MessageSent => "message_sent",
        ShipmentConfirmed => "shipment_confirmed",
        Complete => "complete",
        Fail => "fail",
        ScheduleRetry => "schedule_retry",
        Escalate => "escalate",
        ManualRetry => "manual_retry",
        ManualResolve => "manual_resolve",
        Refund => "refund",
    }
}

string_enum! {
    /// 发货内容来源。
    pub enum DeliverySourceType {
        /// 卡密池（按数量原子扣减）。
        CardPool => "card_pool",
        /// 固定内容（无限库存）。
        Fixed => "fixed",
        /// 外部 Webhook/API 动态取卡。
        ExternalApi => "external_api",
    }
}

/// 发货进度标记（由 `delivery_records` 的 key_count / message_sent_at / shipment_confirmed_at 推导）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryProgress {
    /// 已绑定发货内容（卡密已扣减 / 固定内容或外部结果已快照）。
    pub content_bound: bool,
    /// 发货消息已成功发送。
    pub message_sent: bool,
    /// 平台侧已确认发货。
    pub shipment_confirmed: bool,
}

impl DeliveryProgress {
    pub const NONE: Self = Self {
        content_bound: false,
        message_sent: false,
        shipment_confirmed: false,
    };
}

impl DeliveryStatus {
    /// 不可再迁移的终态。
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Cancelled | Self::Refunded)
    }

    /// 成功完成（仍允许 Refund）。
    pub fn is_completed(self) -> bool {
        matches!(self, Self::Completed)
    }

    /// 补偿任务（Reconciler）需要关注的「卡住」状态。
    pub fn needs_reconcile(self) -> bool {
        matches!(
            self,
            Self::Paid
                | Self::KeyAllocated
                | Self::MessageSent
                | Self::ShipmentConfirmed
                | Self::DeliveryFailed
                | Self::RetryPending
        )
    }

    /// 计算迁移目标状态。`progress` 为迁移 **之前** 的进度。
    pub fn transition(
        self,
        event: DeliveryEvent,
        progress: DeliveryProgress,
    ) -> Result<DeliveryStatus, InvalidTransition> {
        use DeliveryEvent as E;
        use DeliveryStatus as S;

        let reject = |reason: &'static str| InvalidTransition {
            machine: "delivery",
            from: self.as_str(),
            event: event.as_str(),
            reason,
        };

        if self.is_terminal() {
            return Err(reject("terminal state"));
        }

        match (self, event) {
            (S::Paid, E::RequestConfirmation) => Ok(S::AwaitingConfirmation),

            (S::Paid | S::AwaitingConfirmation | S::RetryPending, E::KeysAllocated) => {
                if progress.content_bound {
                    Err(reject("content already bound; never allocate twice"))
                } else {
                    Ok(S::KeyAllocated)
                }
            }

            (S::KeyAllocated | S::RetryPending, E::MessageSent) => {
                if !progress.content_bound {
                    Err(reject("no content bound yet"))
                } else if progress.message_sent {
                    Err(reject("message already sent"))
                } else {
                    Ok(S::MessageSent)
                }
            }

            (S::MessageSent | S::RetryPending, E::ShipmentConfirmed) => {
                if !progress.message_sent {
                    Err(reject("message not sent yet"))
                } else if progress.shipment_confirmed {
                    Err(reject("shipment already confirmed"))
                } else {
                    Ok(S::ShipmentConfirmed)
                }
            }

            (S::ShipmentConfirmed, E::Complete) => Ok(S::Completed),
            (S::RetryPending, E::Complete) => {
                if progress.message_sent && progress.shipment_confirmed {
                    Ok(S::Completed)
                } else {
                    Err(reject("delivery steps not finished"))
                }
            }

            (
                S::Paid | S::AwaitingConfirmation | S::KeyAllocated | S::MessageSent | S::RetryPending,
                E::Fail,
            ) => Ok(S::DeliveryFailed),

            (S::DeliveryFailed, E::ScheduleRetry) => Ok(S::RetryPending),

            (S::Paid | S::DeliveryFailed | S::RetryPending, E::Escalate) => {
                Ok(S::ManualInterventionRequired)
            }

            (S::ManualInterventionRequired, E::ManualRetry) => Ok(S::RetryPending),
            (S::ManualInterventionRequired, E::ManualResolve) => Ok(S::Completed),

            (S::Completed, E::Refund) => Ok(S::Refunded),
            (_, E::Refund) => {
                if progress.content_bound {
                    Ok(S::Refunded)
                } else {
                    Ok(S::Cancelled)
                }
            }

            _ => Err(reject("transition not allowed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DeliveryEvent as E;
    use super::DeliveryStatus as S;
    use super::*;

    const BOUND: DeliveryProgress = DeliveryProgress {
        content_bound: true,
        message_sent: false,
        shipment_confirmed: false,
    };
    const SENT: DeliveryProgress = DeliveryProgress {
        content_bound: true,
        message_sent: true,
        shipment_confirmed: false,
    };
    const DONE: DeliveryProgress = DeliveryProgress {
        content_bound: true,
        message_sent: true,
        shipment_confirmed: true,
    };

    #[test]
    fn happy_path_direct() {
        let s = S::Paid.transition(E::KeysAllocated, DeliveryProgress::NONE).unwrap();
        assert_eq!(s, S::KeyAllocated);
        let s = s.transition(E::MessageSent, BOUND).unwrap();
        assert_eq!(s, S::MessageSent);
        let s = s.transition(E::ShipmentConfirmed, SENT).unwrap();
        assert_eq!(s, S::ShipmentConfirmed);
        let s = s.transition(E::Complete, DONE).unwrap();
        assert_eq!(s, S::Completed);
    }

    #[test]
    fn happy_path_with_confirmation() {
        let s = S::Paid
            .transition(E::RequestConfirmation, DeliveryProgress::NONE)
            .unwrap();
        assert_eq!(s, S::AwaitingConfirmation);
        assert_eq!(
            s.transition(E::KeysAllocated, DeliveryProgress::NONE).unwrap(),
            S::KeyAllocated
        );
    }

    #[test]
    fn never_allocate_twice() {
        for from in [S::Paid, S::AwaitingConfirmation, S::RetryPending] {
            let err = from.transition(E::KeysAllocated, BOUND).unwrap_err();
            assert!(err.reason.contains("never allocate twice"), "{err}");
        }
        assert!(S::KeyAllocated
            .transition(E::KeysAllocated, DeliveryProgress::NONE)
            .is_err());
    }

    #[test]
    fn cannot_skip_steps() {
        assert!(S::Paid.transition(E::MessageSent, BOUND).is_err());
        assert!(S::KeyAllocated
            .transition(E::MessageSent, DeliveryProgress::NONE)
            .is_err());
        assert!(S::KeyAllocated.transition(E::ShipmentConfirmed, SENT).is_err());
        assert!(S::MessageSent.transition(E::ShipmentConfirmed, BOUND).is_err());
        assert!(S::MessageSent.transition(E::Complete, SENT).is_err());
        assert!(S::AwaitingConfirmation.transition(E::MessageSent, BOUND).is_err());
    }

    #[test]
    fn retry_resumes_from_progress() {
        let s = S::KeyAllocated.transition(E::Fail, BOUND).unwrap();
        assert_eq!(s, S::DeliveryFailed);
        let s = s.transition(E::ScheduleRetry, BOUND).unwrap();
        assert_eq!(s, S::RetryPending);
        // 已绑定 -> 只能重发同一份内容，不能重新分配
        assert!(s.transition(E::KeysAllocated, BOUND).is_err());
        assert_eq!(s.transition(E::MessageSent, BOUND).unwrap(), S::MessageSent);
        // 已发送 -> 直接补确认发货
        assert_eq!(
            S::RetryPending.transition(E::ShipmentConfirmed, SENT).unwrap(),
            S::ShipmentConfirmed
        );
        assert_eq!(S::RetryPending.transition(E::Complete, DONE).unwrap(), S::Completed);
        assert!(S::RetryPending.transition(E::Complete, SENT).is_err());
        // 未绑定 -> 允许首次分配
        assert_eq!(
            S::RetryPending
                .transition(E::KeysAllocated, DeliveryProgress::NONE)
                .unwrap(),
            S::KeyAllocated
        );
    }

    #[test]
    fn escalation_and_manual_handling() {
        for from in [S::Paid, S::DeliveryFailed, S::RetryPending] {
            assert_eq!(
                from.transition(E::Escalate, BOUND).unwrap(),
                S::ManualInterventionRequired
            );
        }
        let m = S::ManualInterventionRequired;
        assert_eq!(m.transition(E::ManualRetry, BOUND).unwrap(), S::RetryPending);
        assert_eq!(m.transition(E::ManualResolve, BOUND).unwrap(), S::Completed);
        assert!(S::KeyAllocated.transition(E::ManualResolve, BOUND).is_err());
    }

    #[test]
    fn refund_branches_on_progress() {
        assert_eq!(
            S::Paid.transition(E::Refund, DeliveryProgress::NONE).unwrap(),
            S::Cancelled
        );
        assert_eq!(
            S::AwaitingConfirmation
                .transition(E::Refund, DeliveryProgress::NONE)
                .unwrap(),
            S::Cancelled
        );
        assert_eq!(S::KeyAllocated.transition(E::Refund, BOUND).unwrap(), S::Refunded);
        assert_eq!(S::DeliveryFailed.transition(E::Refund, BOUND).unwrap(), S::Refunded);
        assert_eq!(S::Completed.transition(E::Refund, DONE).unwrap(), S::Refunded);
    }

    #[test]
    fn terminal_states_reject_everything() {
        for from in [S::Cancelled, S::Refunded] {
            for ev in E::ALL {
                for p in [DeliveryProgress::NONE, BOUND, SENT, DONE] {
                    assert!(from.transition(*ev, p).is_err(), "{from} --{ev}--> must fail");
                }
            }
        }
    }

    #[test]
    fn completed_only_allows_refund() {
        for ev in E::ALL {
            let r = S::Completed.transition(*ev, DONE);
            if *ev == E::Refund {
                assert!(r.is_ok());
            } else {
                assert!(r.is_err(), "completed --{ev}--> must fail");
            }
        }
    }

    #[test]
    fn string_roundtrip() {
        for s in S::ALL {
            assert_eq!(s.as_str().parse::<S>().unwrap(), *s);
            let json = serde_json::to_string(s).unwrap();
            assert_eq!(serde_json::from_str::<S>(&json).unwrap(), *s);
        }
        for t in DeliverySourceType::ALL {
            assert_eq!(t.as_str().parse::<DeliverySourceType>().unwrap(), *t);
        }
        assert!("bogus".parse::<S>().is_err());
    }
}
