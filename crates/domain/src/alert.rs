//! 告警分级与分类。

string_enum! {
    pub enum AlertLevel {
        Info => "info",
        Warning => "warning",
        Critical => "critical",
    }
}

string_enum! {
    pub enum AlertCategory {
        /// 风控熔断（滑块 / 人脸 / Cookie 失效）。
        Risk => "risk",
        /// 卡密低库存。
        LowStock => "low_stock",
        /// 发货失败（仍在自动重试中）。
        DeliveryFailed => "delivery_failed",
        /// 超过重试上限，需人工处理。
        ManualIntervention => "manual_intervention",
        /// 登录态 / 会话保活相关。
        Session => "session",
        /// 系统级事件（启动、停机、数据库异常）。
        System => "system",
    }
}
